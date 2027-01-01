"""Comprehensive enterprise RBAC security, policy, hierarchy, discovery, and mode-switching tests."""
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.schemas import DecisionRequest
from app.core.audit import redact_sensitive
from app.core.config import Settings
from app.core.db import CentralBase, TenantBase
from app.models import tenant as t
from app.services.apisix import normalize_path, reconcile_discovered_endpoints
from app.services.authz_discovery import apply_discovery_run, stage_connector_bundle
from app.services.decisions import evaluate, resolve_endpoint_action
from app.services.tenants import provision_database


def _make_tenant_session() -> Session:
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    return Session(engine)


def _seed_basic_rbac(db: Session):
    user = t.User(name="Jordan", subject="kc-jordan", email="jordan@example.com", description="jordan@example.com", status="Active", type="Human", config={"region": "EU"})
    role = t.Role(name="Order Reviewer", description="Review orders", status="Active", type="Custom")
    resource = t.Resource(name="Orders", description="Orders", status="Active", type="API resource", tags=["read", "delete"], config={"region": "EU"})
    read_action = t.Action(name="read", description="Read", status="Active", type="Action")
    delete_action = t.Action(name="delete", description="Delete", status="Active", type="Action")
    db.add_all([user, role, resource, read_action, delete_action])
    db.flush()
    ra_read = t.ResourceAction(resource_id=resource.id, action_id=read_action.id)
    ra_del = t.ResourceAction(resource_id=resource.id, action_id=delete_action.id)
    db.add_all([ra_read, ra_del])
    db.flush()
    perm_read = t.Permission(name="orders:read", description="Read orders", status="Active", type="Resource action", resource_action_id=ra_read.id)
    db.add(perm_read)
    db.flush()
    db.add(t.RolePermission(role_id=role.id, permission_id=perm_read.id))
    db.commit()
    return user, role, resource, read_action, delete_action, ra_read


def test_rbac_mode_env_one_line_switch():
    local = Settings(rbac="local")
    assert local.rbac == "local"
    assert not local.is_on_premises

    onprem = Settings(rbac="on-premises")
    assert onprem.rbac == "on-premises"
    assert onprem.is_on_premises

    alias = Settings(rbac="onprem")
    assert alias.rbac == "on-premises"

    with pytest.raises(ValueError):
        Settings(rbac="invalid-mode")


def test_unconditional_deny_overrides_allow_and_role_grant():
    db = _make_tenant_session()
    user, role, resource, _, _, _ = _seed_basic_rbac(db)
    db.add(t.UserRole(user_id=user.id, role_id=role.id, assigned_by="admin"))
    # Higher-priority explicit Allow policy
    db.add(t.Policy(name="Allow all orders", description="Allow", status="Active", type="Unconditional", effect="Allow", priority=1, unconditional=True, resource_id=resource.id))
    # Lower-priority unconditional Deny policy -> MUST STILL WIN (deny-overrides)
    db.add(t.Policy(name="Emergency freeze", description="Lockdown", status="Active", type="Unconditional", effect="Deny", priority=500, unconditional=True, resource_id=resource.id))
    db.commit()

    result = evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read"))
    assert result.decision == "DENY"
    assert result.matchedPolicy == "Emergency freeze"


def test_client_context_cannot_spoof_trusted_attributes():
    db = _make_tenant_session()
    user, role, resource, _, _, _ = _seed_basic_rbac(db)
    db.add(t.UserRole(user_id=user.id, role_id=role.id, assigned_by="admin"))
    # Deny whenever server UTC hour is between 0 and 23 (always matches server time)
    pol = t.Policy(name="Server time enforced", description="Always deny via server hour", status="Active", type="Conditional", effect="Deny", priority=10)
    db.add(pol)
    db.flush()
    db.add(t.PolicyCondition(policy_id=pol.id, attribute="request.time.hour", operator="gte", expected_value="0"))
    # Also deny if trusted scope is 'prod-restricted'
    scope_pol = t.Policy(name="Restricted scope", description="Deny prod", status="Active", type="Conditional", effect="Deny", priority=20)
    db.add(scope_pol)
    db.flush()
    db.add(t.PolicyCondition(policy_id=scope_pol.id, attribute="request.scope", operator="eq", expected_value="prod-restricted"))
    db.commit()

    # Attacker tries to spoof time.hour = -1 and scope = 'public' inside request.context
    res1 = evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read", scope="prod-restricted", context={"time": {"hour": -1}, "scope": "public"}))
    assert res1.decision == "DENY"
    assert res1.matchedPolicy == "Server time enforced"

    # Remove time policy, verify scope spoofing still fails
    db.delete(pol)
    db.commit()
    res2 = evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read", scope="prod-restricted", context={"scope": "public"}))
    assert res2.decision == "DENY"
    assert res2.matchedPolicy == "Restricted scope"


def test_hierarchical_scope_inheritance_and_cross_scope_isolation():
    db = _make_tenant_session()
    user, role, resource, _, _, _ = _seed_basic_rbac(db)
    scope = t.Scope(name="Org", description="Org hierarchy", status="Active", type="Custom", inherit_permissions=True)
    db.add(scope)
    db.flush()
    org_a = t.ScopeInstance(scope_id=scope.id, value="org-a", inherit_from_parent=True)
    org_b = t.ScopeInstance(scope_id=scope.id, value="org-b", inherit_from_parent=True)
    db.add_all([org_a, org_b])
    db.flush()
    dept_a1 = t.ScopeInstance(scope_id=scope.id, value="dept-a1", parent_id=org_a.id, inherit_from_parent=True)
    dept_isolated = t.ScopeInstance(scope_id=scope.id, value="dept-secret", parent_id=org_a.id, inherit_from_parent=False)
    db.add_all([dept_a1, dept_isolated])
    db.flush()
    # Assign user to org-a only
    db.add(t.RoleScopeAssignment(user_id=user.id, role_id=role.id, scope_instance_id=org_a.id))
    db.commit()

    # Exact scope -> ALLOW
    assert evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read", scope="org-a")).decision == "ALLOW"
    # Child inheriting scope -> ALLOW
    assert evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read", scope="dept-a1")).decision == "ALLOW"
    # Child with inherit_from_parent=False -> DENY
    assert evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read", scope="dept-secret")).decision == "DENY"
    # Cross-scope org-b -> DENY
    assert evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read", scope="org-b")).decision == "DENY"


def test_group_scoped_role_assignment_and_deleted_user_denial():
    db = _make_tenant_session()
    user, role, _, _, _, _ = _seed_basic_rbac(db)
    group = t.Group(name="Finance EU", description="Finance team", status="Active", type="Synced")
    scope = t.Scope(name="Region", description="Region", status="Active", type="Custom")
    db.add_all([group, scope])
    db.flush()
    eu = t.ScopeInstance(scope_id=scope.id, value="eu-west")
    us = t.ScopeInstance(scope_id=scope.id, value="us-east")
    db.add_all([eu, us])
    db.flush()
    db.add(t.UserGroup(user_id=user.id, group_id=group.id))
    db.add(t.GroupRoleScopeAssignment(group_id=group.id, role_id=role.id, scope_instance_id=eu.id))
    db.commit()

    assert evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read", scope="eu-west")).decision == "ALLOW"
    assert evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read", scope="us-east")).decision == "DENY"

    # Deleted in directory -> immediately denied
    user.deleted_in_source = True
    db.commit()
    assert evaluate(db, DecisionRequest(appId="primary", principal=user.subject, resource="Orders", action="read", scope="eu-west")).decision == "DENY"


def test_endpoint_resolution_exact_and_template_specificity():
    db = _make_tenant_session()
    _, _, resource, read_action, _, ra_read = _seed_basic_rbac(db)
    db.add_all([
        t.ResourceEndpoint(method="GET", path="/v1/orders", operation="List orders", resource_action_id=ra_read.id, sync_status="Active"),
        t.ResourceEndpoint(method="GET", path="/v1/orders/{id}", operation="Get order", resource_action_id=ra_read.id, sync_status="Active"),
        t.ResourceEndpoint(method="GET", path="/v1/orders/summary", operation="Order summary", resource_action_id=ra_read.id, sync_status="Active"),
    ])
    db.commit()

    r, a, ep = resolve_endpoint_action(db, "get", "/v1/orders/summary/")
    assert r.name == "Orders" and a.name == "read" and ep.path == "/v1/orders/summary"

    r2, a2, ep2 = resolve_endpoint_action(db, "GET", "/v1/orders/abc-123")
    assert r2.name == "Orders" and a2.name == "read" and ep2.path == "/v1/orders/{id}"

    r3, a3, ep3 = resolve_endpoint_action(db, "DELETE", "/v1/orders/abc-123")
    assert r3 is None and a3 is None and ep3 is None


def test_apisix_normalization_deduplication_and_reconciliation():
    assert normalize_path("/v1/orders/:id/") == "/v1/orders/{id}"
    assert normalize_path("//v1//items/*") == "/v1/items/{wildcard}"

    db = _make_tenant_session()
    first = reconcile_discovered_endpoints(db, "apisix", [
        {"method": "GET", "path": "/v1/orders/:id/", "operation": "Get Order", "service_name": "orders"},
        {"method": "GET", "path": "/v1/orders/{id}", "operation": "Duplicate", "service_name": "orders"},
        {"method": "POST", "path": "/api/auth/login", "operation": "Excluded Auth"},
    ], actor_subject="admin")
    assert first["created"] == 1
    assert first["discovered"] == 1

    # Sync again without /v1/orders/{id} -> marked Deprecated
    second = reconcile_discovered_endpoints(db, "apisix", [
        {"method": "POST", "path": "/v1/orders", "operation": "Create Order", "service_name": "orders"},
    ], actor_subject="admin")
    assert second["created"] == 1
    assert second["deprecated"] == 1
    dep = db.scalar(select(t.ResourceEndpoint).where(t.ResourceEndpoint.path == "/v1/orders/{id}"))
    assert dep.sync_status == "Deprecated"


def test_authz_discovery_blocks_unsupported_and_avoids_silent_overwrite(monkeypatch):
    from app.services import authz_discovery
    invalidated = []
    monkeypatch.setattr(authz_discovery.cache, "invalidate_app", invalidated.append)
    db = _make_tenant_session()
    _seed_basic_rbac(db)
    bundle = {
        "roles": [
            {"name": "Order Reviewer", "description": "Conflict with existing"},
            {"name": "Auditor", "description": "Brand new role"},
        ],
        "policies": [
            {"name": "Legacy JS rule", "type": "js", "unsupported": True},
        ],
    }
    run = stage_connector_bundle(db, "admin", "keycloak-export", bundle)
    assert run.new_count == 1
    assert run.conflict_count == 1
    assert run.unsupported_count == 1

    summary = apply_discovery_run(db, run.id, "primary", "admin", overwrite_conflicts=False)
    assert summary["imported"] == 1  # Only "Auditor"
    assert summary["skipped"] == 1   # Existing "Order Reviewer" NOT overwritten
    assert summary["blockedUnsupported"] == 1  # JS policy NOT silently imported
    assert invalidated == ["primary"]
    assert db.scalar(select(t.Role).where(t.Role.name == "Order Reviewer")).description == "Review orders"
    assert db.scalar(select(t.Role).where(t.Role.name == "Auditor")) is not None
    assert db.scalar(select(t.Policy).where(t.Policy.name == "Legacy JS rule")) is None


def test_secret_redaction_strips_sensitive_audit_values():
    raw = {
        "clientId": "nexyom-ui",
        "clientSecret": "super-secret-value",
        "nested": {"bindPassword": "ldap-password", "api_key": "xyz", "note": "Bearer eyJhbGciOiJIUzI1NiJ9.abc"},
    }
    cleaned = redact_sensitive(raw)
    assert cleaned["clientId"] == "nexyom-ui"
    assert cleaned["clientSecret"] == "[REDACTED]"
    assert cleaned["nested"]["bindPassword"] == "[REDACTED]"
    assert cleaned["nested"]["api_key"] == "[REDACTED]"
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned["nested"]["note"]


def test_single_app_mode_disables_dynamic_database_provisioning(monkeypatch):
    from types import SimpleNamespace
    from app.models.central import Application
    from app.services import tenants

    engine = create_engine("sqlite+pysqlite:///:memory:")
    CentralBase.metadata.create_all(engine)
    monkeypatch.setattr(
        tenants,
        "get_settings",
        lambda: SimpleNamespace(
            single_application_mode=True,
            allow_dynamic_tenant_provisioning=False,
            central_database_url="sqlite+pysqlite:///:memory:",
        ),
    )
    monkeypatch.setattr(tenants, "create_engine", lambda *args, **kwargs: pytest.fail("must NOT call CREATE DATABASE in single-application mode"))
    monkeypatch.setattr(tenants, "encrypt", lambda value: f"enc:{value}")
    with Session(engine) as db:
        app = Application(name="My App", slug="my-app", owner_subject="admin", is_primary=True)
        db.add(app)
        db.flush()
        record = provision_database(app, db)
        assert record.status == "Ready"
        assert record.encrypted_url.startswith("enc:")


def test_provision_database_mode_matrix(monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.models.central import Application, ApplicationDatabase
    from app.services import tenants

    # Conflicting config normalization: single_application_mode always wins.
    conflict = Settings(single_application_mode=True, allow_dynamic_tenant_provisioning=True)
    assert conflict.single_application_mode is True
    assert conflict.allow_dynamic_tenant_provisioning is False

    # (True, True) passed via bypassed settings object + force_isolated=True: still never creates a DB.
    engine = create_engine("sqlite+pysqlite:///:memory:")
    CentralBase.metadata.create_all(engine)
    monkeypatch.setattr(tenants, "encrypt", lambda value: f"enc:{value}")
    monkeypatch.setattr(tenants, "create_engine", lambda *args, **kwargs: pytest.fail("must NOT call CREATE DATABASE when single_application_mode=True"))
    monkeypatch.setattr(
        tenants,
        "get_settings",
        lambda: SimpleNamespace(
            single_application_mode=True,
            allow_dynamic_tenant_provisioning=True,
            central_database_url="sqlite+pysqlite:///:memory:",
        ),
    )
    with Session(engine) as db:
        app = Application(name="Single Conflict App", slug="single-conflict", owner_subject="admin", is_primary=True)
        db.add(app)
        db.flush()
        record = provision_database(app, db, force_isolated=True)
        assert record.status == "Ready"
        assert record.encrypted_url.startswith("enc:")

    # (False, False): multi-app mode with dynamic provisioning explicitly disabled blocks CREATE DATABASE (even with force_isolated=True).
    monkeypatch.setattr(
        tenants,
        "get_settings",
        lambda: SimpleNamespace(
            single_application_mode=False,
            allow_dynamic_tenant_provisioning=False,
            central_database_url="sqlite+pysqlite:///:memory:",
        ),
    )
    with Session(engine) as db:
        app = Application(name="Blocked App", slug="blocked-app", owner_subject="admin", is_primary=False)
        db.add(app)
        db.flush()
        with pytest.raises(HTTPException) as exc:
            provision_database(app, db, force_isolated=True)
        assert exc.value.status_code == 403

        # Existing ApplicationDatabase binding is preserved even when dynamic provisioning is disabled.
        existing = ApplicationDatabase(
            application_id=app.id,
            database_name="nexyom_app_existing",
            encrypted_url="enc:existing",
            migration_revision="tenant_0012",
            status="Ready",
        )
        db.add(existing)
        db.flush()
        preserved = provision_database(app, db, force_isolated=True)
        assert preserved.database_name == "nexyom_app_existing"

    # (False, True): multi-app mode with dynamic provisioning enabled creates an isolated DB and runs migrations.
    executed_sql: list[str] = []
    upgraded: list[str] = []

    class FakeConn:
        def execute(self, stmt, params=None):
            executed_sql.append(str(stmt))
            return SimpleNamespace(scalar=lambda: None)

    class FakeEngine:
        @contextmanager
        def connect(self):
            yield FakeConn()

        def dispose(self):
            pass

    monkeypatch.setattr(
        tenants,
        "get_settings",
        lambda: SimpleNamespace(
            single_application_mode=False,
            allow_dynamic_tenant_provisioning=True,
            central_database_url="postgresql+psycopg://nexyom:pw@localhost:5432/nexyom_platform",
            postgres_admin_url="postgresql+psycopg://nexyom:pw@localhost:5432/postgres",
            tenant_database_host="localhost",
            tenant_database_port=5432,
            tenant_database_user="nexyom",
            tenant_database_password="pw",
        ),
    )
    monkeypatch.setattr(tenants, "create_engine", lambda *args, **kwargs: FakeEngine())
    monkeypatch.setattr(tenants, "resolve_tenant_migration_head", lambda cfg=None: "tenant_0012")
    monkeypatch.setattr(tenants, "get_applied_db_revision", lambda url, version_table="alembic_version": "tenant_0012")
    monkeypatch.setattr(tenants.command, "upgrade", lambda cfg, target: upgraded.append(f"{cfg.get_main_option('sqlalchemy.url')}:{target}"))

    with Session(engine) as db:
        app = Application(name="Multi App", slug="multi-app", owner_subject="admin", is_primary=False)
        db.add(app)
        db.flush()
        record = provision_database(app, db)
        expected_name = f"nexyom_app_{app.id.replace('-', '')}"
        assert record.database_name == expected_name
        assert record.status == "Ready"
        assert record.migration_revision == "tenant_0012"
        assert any(f'CREATE DATABASE "{expected_name}"' in sql for sql in executed_sql)
        assert len(upgraded) == 1 and upgraded[0].endswith(f"/{expected_name}:head")
