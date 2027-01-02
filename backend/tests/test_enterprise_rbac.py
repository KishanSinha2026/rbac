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


# --- Consolidated from test_role_scope_toggles.py ---

from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.models.tenant import (
    Action,
    Permission,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    RoleScope,
    Scope,
    User,
    UserRole,
)
from app.services.decisions import evaluate as evaluate_decision


def _seed_env():
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)

    user = User(subject="alice", name="Alice", status="Active", type="Human")
    res = Resource(name="orders", description="Orders", status="Active", type="API resource")
    act = Action(name="read", description="Read", status="Active", type="Standard")
    role = Role(name="OrderReader", description="Reads orders", status="Active", type="Custom")
    org_scope = Scope(name="Organization", description="Org scope", status="Active", type="Custom")
    billing_scope = Scope(name="Billing", description="Billing scope", status="Active", type="Custom")
    db.add_all([user, res, act, role, org_scope, billing_scope])
    db.flush()

    link = ResourceAction(resource_id=res.id, action_id=act.id)
    db.add(link)
    db.flush()
    perm = Permission(name="orders:read", description="Read orders", resource_action_id=link.id, status="Active", type="Resource action")
    db.add(perm)
    db.flush()

    db.add(RolePermission(role_id=role.id, permission_id=perm.id))
    db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by="admin"))
    db.commit()
    return db, role, org_scope, billing_scope


def test_role_scope_toggles_preserve_default_and_enforce_restrictions():
    db, role, org_scope, billing_scope = _seed_env()

    # 1. No role_scopes rows -> existing unrestricted flow preserved
    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="Organization")).decision == "ALLOW"
    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="Billing")).decision == "ALLOW"

    # 2. Restrict OrderReader to ONLY Organization via role_scopes toggle
    db.add(RoleScope(role_id=role.id, scope_id=org_scope.id))
    db.commit()

    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="Organization")).decision == "ALLOW"
    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="Billing")).decision == "DENY"
    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="")).decision == "DENY"


# --- Consolidated from test_security_policy_removal.py ---

"""Removed policy controls must not be exposed or pushed to Keycloak."""
from types import SimpleNamespace

from app.api import identity
from app.core.security import Principal


def _actor():
    return Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})


def _settings():
    return SimpleNamespace(is_on_premises=False, ldap_ad_managed_policies=False, rbac="local", keycloak_admin_client_secret="")


def test_legacy_pkce_and_password_policy_are_not_returned(monkeypatch):
    row = SimpleNamespace(
        policy_json={"pkceEnabled": False, "pkceMethod": "S256", "passwordPolicy": {"minLength": 6}, "mfaRequired": True},
        last_synced_at=None, last_sync_status=None, last_sync_message=None,
    )
    central = SimpleNamespace(scalar=lambda *_: row)
    monkeypatch.setattr(identity, "get_settings", _settings)

    response = identity.get_security_policies(central, _actor())

    assert response["policy"]["mfaRequired"] is True
    assert "pkceEnabled" not in response["policy"]
    assert "pkceMethod" not in response["policy"]
    assert "passwordPolicy" not in response["policy"]


def test_policy_save_never_pushes_password_settings_to_keycloak(monkeypatch):
    row = SimpleNamespace(
        policy_json={"passwordPolicy": {"minLength": 6}, "pkceEnabled": False},
        last_synced_at=None, last_sync_status=None, last_sync_message=None,
    )
    central = SimpleNamespace(scalar=lambda *_: row, add=lambda *_: None, commit=lambda: None)
    sent = []
    monkeypatch.setattr(identity, "get_settings", _settings)
    monkeypatch.setattr(identity, "KeycloakAdminClient", lambda: SimpleNamespace(update_realm_security_policies=lambda payload: sent.append(payload)))
    body = identity.SecurityPolicyPayload.model_validate({
        "pkceEnabled": False, "passwordPolicy": {"minLength": 6},
        "clientCredentialsEnabled": False, "applyToKeycloak": True,
    })

    response = identity.update_security_policies(body, central, _actor())

    assert sent and "passwordPolicy" not in sent[0] and "bruteForceProtected" not in sent[0]
    assert response["policy"]["clientCredentialsEnabled"] is False
    assert "passwordPolicy" not in response["policy"]
    assert "pkceEnabled" not in response["policy"]
    assert row.policy_json["passwordPolicy"] == {"minLength": 6}


def test_provider_pkce_setting_is_discarded():
    clean, secrets = identity._extract_secrets({"url": "https://example.test", "pkceEnabled": False, "clientSecret": "secret"})
    assert clean == {"url": "https://example.test"}
    assert secrets == {"client_secret": "secret"}
    for template in identity.PROVIDER_TEMPLATES.values():
        assert "pkceEnabled" not in template["fields"]


# --- Consolidated from test_cleanup_validations.py ---

"""Targeted verification tests for legacy cleanup, dynamic actions, dynamic Alembic head, and prod config guard."""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api import rbac
from app.core.config import Settings
from app.core.db import TenantBase
from app.models import tenant as t
from app.services import catalog, tenants


def test_dead_scope_tier_symbols_removed():
    assert not hasattr(rbac, "_ROLE_SETTINGS_CATALOG")
    assert not hasattr(rbac, "_TIER_RANK")
    assert not hasattr(rbac, "_level_to_tier")


def test_dynamic_permission_accepts_custom_action_and_rejects_unsupported():
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)

    res = t.Resource(name="invoices", status="Active", type="API resource")
    act_custom = t.Action(name="export", status="Active", type="Action")
    act_other = t.Action(name="purge", status="Active", type="Action")
    db.add_all([res, act_custom, act_other])
    db.flush()
    db.add(t.ResourceAction(resource_id=res.id, action_id=act_custom.id))
    db.flush()

    # Supported custom action succeeds
    perm_ok = t.Permission(name="invoices:export", detail="export", config={"mapping": "invoices"}, status="Active", type="Resource action")
    db.add(perm_ok)
    db.flush()
    catalog._sync_permission(db, perm_ok)
    assert perm_ok.name == "invoices:export"

    # Unsupported resource-action combination is rejected (422)
    perm_bad = t.Permission(name="invoices:purge", detail="purge", config={"mapping": "invoices"}, status="Active", type="Resource action")
    db.add(perm_bad)
    db.flush()
    with pytest.raises(HTTPException) as exc:
        catalog._sync_permission(db, perm_bad)
    assert exc.value.status_code == 422


def test_provai_nomenclature_tables_valid_from_assignable_allowlist_and_last_holder(monkeypatch):
    """Verify tenant_0017 nomenclature: renamed tables, valid_from/valid_until, permission.assignable,
    nullable external_role_mappings.role_id, in-use role delete block, and protectLastHolder guard."""
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.api.rbac import _assignment_effective_status, _ensure_not_last_protected_holder
    from app.services import decisions, provisioning as provisioning_svc
    from app.services.provisioning import provision_user_on_login
    monkeypatch.setattr(provisioning_svc.cache, "invalidate_app", lambda _app_id: None)

    assert t.Role.__tablename__ == "application_access_roles"
    assert t.RoleScopeAssignment.__tablename__ == "user_role_assignments"
    assert t.ProvisioningRule.__tablename__ == "external_role_mappings"
    assert "valid_until" in t.RoleScopeAssignment.__table__.columns
    assert "valid_from" in t.RoleScopeAssignment.__table__.columns
    assert "assignable" in t.Permission.__table__.columns
    assert t.ProvisioningRule.__table__.columns["role_id"].nullable is True

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    t.TenantBase.metadata.create_all(engine)
    db = sessionmaker(bind=engine, expire_on_commit=False)()
    try:
        now = datetime.now(timezone.utc)
        res = t.Resource(name="dashboard", status="Active", type="API resource")
        act = t.Action(name="read", status="Active", type="Action")
        scope = t.Scope(name="project", status="Active", type="Resource")
        db.add_all([res, act, scope])
        db.flush()
        inst = t.ScopeInstance(scope_id=scope.id, value="proj-12", display_name="Project 12")
        ra = t.ResourceAction(resource_id=res.id, action_id=act.id)
        db.add_all([inst, ra])
        db.flush()
        perm_ok = t.Permission(name="dashboard:read", status="Active", type="Resource action", resource_action_id=ra.id, assignable=True)
        perm_locked = t.Permission(name="org:manage", status="Active", type="Resource action", assignable=False)
        owner_role = t.Role(name="project_owner", status="Active", type="Custom", assignment_settings={"protectLastHolder": True})
        alice = t.User(subject="alice", name="Alice", email="alice@test.example", status="Active", type="Human")
        bob = t.User(subject="bob", name="Bob", email="bob@test.example", status="Active", type="Human")
        db.add_all([perm_ok, perm_locked, owner_role, alice, bob])
        db.flush()

        # Non-assignable permission rejected on custom role.
        with pytest.raises(HTTPException) as exc:
            catalog._sync_role_grants(db, owner_role, ["dashboard:read", "org:manage"])
        assert exc.value.status_code == 422

        # Assignable permission succeeds.
        catalog._sync_role_grants(db, owner_role, ["dashboard:read"])

        # Future valid_from is Scheduled and DENYs access.
        future_rsa = t.RoleScopeAssignment(
            user_id=alice.id,
            role_id=owner_role.id,
            scope_instance_id=inst.id,
            valid_from=now + timedelta(hours=1),
            valid_until=now + timedelta(hours=2),
            status="Active",
        )
        db.add(future_rsa)
        db.commit()
        assert _assignment_effective_status(future_rsa, now) == "Scheduled"
        assert decisions._assignment_active(future_rsa, now) is False
        resp = decisions.evaluate(db, DecisionRequest(appId="provai", principal="alice", resource="dashboard", action="read", scope="proj-12"))
        assert resp.decision == "DENY"

        # Active window [valid_from, valid_until) ALLOWs access and protects last holder.
        future_rsa.valid_from = now - timedelta(minutes=5)
        db.commit()
        assert _assignment_effective_status(future_rsa, now) == "Active"
        resp = decisions.evaluate(db, DecisionRequest(appId="provai", principal="alice", resource="dashboard", action="read", scope="proj-12"))
        assert resp.decision == "ALLOW"

        with pytest.raises(HTTPException) as exc:
            _ensure_not_last_protected_holder(db, owner_role, future_rsa, "user-scoped")
        assert exc.value.status_code == 409

        # Once a second active holder exists, removing the first is allowed.
        bob_rsa = t.RoleScopeAssignment(user_id=bob.id, role_id=owner_role.id, scope_instance_id=inst.id, status="Active")
        db.add(bob_rsa)
        db.commit()
        _ensure_not_last_protected_holder(db, owner_role, future_rsa, "user-scoped")

        # Nullable role_id allowlist-only external_role_mappings rule allows sign-in with no role assigned.
        allowlist = t.ProvisioningRule(
            name="provAI Users Allowlist",
            status="Active",
            type="Conditional",
            directory_group="provai-users",
            role_id=None,
            priority=10,
        )
        db.add(allowlist)
        db.commit()
        out = provision_user_on_login(db, app_id="provai", subject="new-user", email="new@test.example", groups=["provai-users"])
        assert out["provisioned"] is True
        assert out["allowlistOnly"] is True
        assert out["roleId"] is None
        new_user = db.scalar(select(t.User).where(t.User.subject == "new-user"))
        assert new_user is not None
        assert db.scalar(select(t.UserRole).where(t.UserRole.user_id == new_user.id)) is None
    finally:
        db.close()
        engine.dispose()


def test_resolve_tenant_migration_head_and_error_guards(monkeypatch):
    head = tenants.resolve_tenant_migration_head()
    assert head == "tenant_0017"

    monkeypatch.setattr(tenants.ScriptDirectory, "from_config", lambda _cfg: SimpleNamespace(get_heads=lambda: []))
    with pytest.raises(RuntimeError, match="No tenant Alembic migration head"):
        tenants.resolve_tenant_migration_head()

    monkeypatch.setattr(tenants.ScriptDirectory, "from_config", lambda _cfg: SimpleNamespace(get_heads=lambda: ["h1", "h2"]))
    with pytest.raises(RuntimeError, match="Multiple tenant Alembic migration heads"):
        tenants.resolve_tenant_migration_head()


def test_production_config_rejects_dev_defaults_and_accepts_prod_values():
    with pytest.raises(ValidationError, match="Invalid production configuration"):
        Settings(environment="production", _env_file=None)

    ok = Settings(
        environment="production",
        _env_file=None,
        central_database_url="postgresql+psycopg://app:strong-secret@rds.internal:5432/nexyom",
        tenant_database_password="strong-secret-password",
        redis_url="rediss://redis.internal:6379/0",
        fernet_key="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
        keycloak_url="https://auth.example.com",
        keycloak_issuer_url="https://auth.example.com",
        cors_origins="https://rbac.example.com",
    )
    assert ok.environment == "production"


# --- Consolidated from test_enterprise_rbac_refinements.py ---

"""Security & regression tests for Enterprise RBAC refinements (Section 13)."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api import rbac
from app.api.schemas import DecisionRequest
from app.core.db import TenantBase, get_central_db
from app.core.security import Principal, current_principal, get_actor_authority, require_admin
from app.main import app
from app.models import tenant as t
from app.services.decisions import evaluate


def _make_db() -> Session:
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    return Session(engine, expire_on_commit=False)


def _seed_base(db: Session):
    # Dynamic 1-indexed hierarchy: Region (#1, top) -> Team (#2)
    st_top = t.ScopeType(name="Region", resolver_key="region", hierarchy_order=1, inherit_permissions=True, status="Active", type="Dynamic")
    db.add(st_top)
    db.flush()
    st_child = t.ScopeType(name="Team", resolver_key="team", parent_id=st_top.id, hierarchy_order=2, inherit_permissions=True, status="Active", type="Dynamic")
    db.add(st_child)
    db.flush()
    sc_top = t.Scope(name="Region", scope_type_id=st_top.id, inherit_permissions=True, status="Active", type="Custom")
    sc_child = t.Scope(name="Team", scope_type_id=st_child.id, inherit_permissions=True, status="Active", type="Custom")
    db.add_all([sc_top, sc_child])
    db.flush()
    inst_top = t.ScopeInstance(scope_id=sc_top.id, value="us-east", display_name="US East")
    inst_child = t.ScopeInstance(scope_id=sc_child.id, value="team-alpha", display_name="Team Alpha", parent_id=None)
    db.add_all([inst_top, inst_child])
    db.flush()

    res = t.Resource(name="reports", description="Reports", status="Active", type="API resource")
    act_r = t.Action(name="read", description="Read", status="Active", type="Action")
    act_w = t.Action(name="write", description="Write", status="Active", type="Action")
    db.add_all([res, act_r, act_w])
    db.flush()
    ra_r = t.ResourceAction(resource_id=res.id, action_id=act_r.id)
    ra_w = t.ResourceAction(resource_id=res.id, action_id=act_w.id)
    db.add_all([ra_r, ra_w])
    db.flush()
    p_r = t.Permission(name="reports:read", description="Read reports", status="Active", type="Resource action", resource_action_id=ra_r.id)
    p_w = t.Permission(name="reports:write", description="Write reports", status="Active", type="Resource action", resource_action_id=ra_w.id)
    db.add_all([p_r, p_w])
    db.flush()

    # Completely custom role name (no hardcoded Admin/Manager/Viewer logic)
    reader = t.Role(name="telemetry_observer", description="Read only", status="Active", type="Custom", scope_access_mode="scoped")
    writer = t.Role(name="telemetry_operator", description="Read/Write", status="Active", type="Custom", scope_access_mode="global")
    sys_role = t.Role(name="core_locked", description="Protected", status="Active", type="System", scope_access_mode="global")
    db.add_all([reader, writer, sys_role])
    db.flush()
    db.add(t.RolePermission(role_id=reader.id, permission_id=p_r.id))
    db.add_all([t.RolePermission(role_id=writer.id, permission_id=p_r.id), t.RolePermission(role_id=writer.id, permission_id=p_w.id)])

    user = t.User(subject="u-viewer", name="Vera", email="vera@test.local", status="Active", type="Human")
    db.add(user)
    db.commit()
    return SimpleNamespace(
        st_top=st_top, st_child=st_child, sc_top=sc_top, sc_child=sc_child,
        inst_top=inst_top, inst_child=inst_child, res=res, p_r=p_r, p_w=p_w,
        reader=reader, writer=writer, sys_role=sys_role, user=user,
    )


def test_top_scope_role_gets_zero_admin_capabilities_and_empty_scoped_denies():
    db = _make_db()
    s = _seed_base(db)

    # Assign telemetry_observer at the HIGHEST scope (#1 Region)
    db.add(t.RoleScope(role_id=s.reader.id, scope_id=s.sc_top.id))
    db.add(t.RoleScopeAssignment(user_id=s.user.id, role_id=s.reader.id, scope_instance_id=s.inst_top.id, assigned_by="admin"))
    db.commit()

    # Must receive ZERO administrative capabilities despite being at Top Level (#1)
    principal = Principal(subject="u-viewer", email="vera@test.local", client_id=None, platform_admin=False, claims={})
    auth = get_actor_authority(db, principal)
    assert auth["isPlatformAdmin"] is False
    assert auth["capabilities"] == set()
    assert auth["permissions"] == {"reports:read"}

    # Remove all role_scopes while staying scope_access_mode='scoped' -> EMPTY selection MUST DENY!
    db.query(t.RoleScope).filter(t.RoleScope.role_id == s.reader.id).delete()
    db.commit()
    denied_empty = evaluate(db, DecisionRequest(appId="primary", principal="u-viewer", resource="reports", action="read", scope="us-east"))
    assert denied_empty.decision == "DENY"

    # Explicit scope_access_mode='none' also DENIES even with global assignment
    s.writer.scope_access_mode = "none"
    db.add(t.UserRole(user_id=s.user.id, role_id=s.writer.id, assigned_by="admin"))
    db.commit()
    assert evaluate(db, DecisionRequest(appId="primary", principal="u-viewer", resource="reports", action="write", scope="")).decision == "DENY"


def test_expired_and_revoked_assignments_stop_granting_access():
    db = _make_db()
    s = _seed_base(db)
    now = datetime.now(timezone.utc)

    # Active grant -> ALLOW
    ur = t.UserRole(user_id=s.user.id, role_id=s.writer.id, assigned_by="admin", status="Active", expires_at=now + timedelta(hours=1))
    db.add(ur)
    db.commit()
    assert evaluate(db, DecisionRequest(appId="primary", principal="u-viewer", resource="reports", action="write")).decision == "ALLOW"

    # Expire it -> DENY
    ur.expires_at = now - timedelta(seconds=10)
    db.commit()
    assert evaluate(db, DecisionRequest(appId="primary", principal="u-viewer", resource="reports", action="write")).decision == "DENY"

    # Extend expiry but soft-revoke -> DENY
    ur.expires_at = now + timedelta(hours=2)
    ur.status = "Revoked"
    ur.revoked_at = now
    ur.revoked_by = "admin"
    db.commit()
    assert evaluate(db, DecisionRequest(appId="primary", principal="u-viewer", resource="reports", action="write")).decision == "DENY"


def test_delegated_admin_anti_escalation_and_external_group_lock(monkeypatch):
    db = _make_db()
    s = _seed_base(db)

    # Grant Vera delegated 'roles:assign' ONLY (she only holds reports:read, NOT reports:write)
    pol = t.Policy(name="roles_assign", description="Assign roles", type="Delegated", effect="Allow", priority=50, unconditional=True, status="Active", oauth_scopes=["roles:assign"])
    db.add(pol)
    db.flush()
    db.add(t.RolePolicy(role_id=s.reader.id, policy_id=pol.id, attached_by="admin"))
    db.add(t.RoleScope(role_id=s.reader.id, scope_id=s.sc_top.id))
    db.add(t.UserRole(user_id=s.user.id, role_id=s.reader.id, assigned_by="admin"))

    target_user = t.User(subject="u-bob", name="Bob", email="bob@test.local", status="Active", type="Human")
    ext_group = t.Group(name="AD-Finance", type="Synced", status="Active", external_source="active_directory")
    manual_group = t.Group(name="Local-Team", type="Managed", status="Active", external_source=None)
    db.add_all([target_user, ext_group, manual_group])
    db.commit()

    @contextmanager
    def scoped_db(app_id, central):
        yield db

    monkeypatch.setattr(rbac, "tenant_db", scoped_db)
    monkeypatch.setattr(rbac, "resolve_target_application", lambda *args, **kwargs: SimpleNamespace(id="primary", name="Primary"))
    monkeypatch.setattr(rbac.cache, "invalidate_app", lambda app_id: None)
    monkeypatch.setattr("app.services.tenants.tenant_db", scoped_db)
    monkeypatch.setattr("app.services.tenants.ensure_primary_application", lambda central, *args: SimpleNamespace(id="primary", name="Primary"))
    monkeypatch.setattr("app.core.db.CentralSession", lambda: scoped_db("primary", db))

    delegated = Principal(subject="u-viewer", email="vera@test.local", client_id=None, platform_admin=False, claims={})
    admin = Principal(subject="admin-1", email="admin@test.local", client_id=None, platform_admin=True, claims={})

    # 1. Delegated admin trying to assign writer (has reports:write she does NOT hold) -> 403!
    with pytest.raises(HTTPException) as exc:
        rbac._validate_assignment_boundaries(db, s.writer, None, None, delegated, "user")
    assert exc.value.status_code == 403

    # 2. Delegated admin assigning reader (within her boundary + valid scope) -> allowed!
    inst = rbac._validate_assignment_boundaries(db, s.reader, s.inst_top.id, None, delegated, "user")
    assert inst.id == s.inst_top.id

    # 3. Delegated admin trying to assign scoped role globally (no scope instance) -> 422!
    with pytest.raises(HTTPException) as exc_sc:
        rbac._validate_assignment_boundaries(db, s.reader, None, None, delegated, "user")
    assert exc_sc.value.status_code == 422

    # 4. External directory group membership modification blocked with 403; manual group allowed!
    app.dependency_overrides[current_principal] = lambda: admin
    app.dependency_overrides[require_admin] = lambda: admin
    app.dependency_overrides[get_central_db] = lambda: db
    try:
        client = TestClient(app)
        blocked_ext = client.post("/api/v1/group-memberships", json={"userId": target_user.id, "groupId": ext_group.id})
        assert blocked_ext.status_code == 403

        ok_local = client.post("/api/v1/group-memberships", json={"userId": target_user.id, "groupId": manual_group.id})
        assert ok_local.status_code == 201

        # 5. Detail & effective access endpoints return real structured data
        r_detail = client.get(f"/api/v1/roles/{s.reader.id}/detail")
        assert r_detail.status_code == 200
        assert r_detail.json()["privilegeEscalationPrevention"]["mandatory"] is True
        assert r_detail.json()["privilegeEscalationPrevention"]["configurable"] is False

        # Empty scope on a 'scoped' role MUST DENY; matching scope 'us-east' MUST ALLOW!
        u_detail_empty = client.get(f"/api/v1/users/{s.user.id}/detail")
        assert u_detail_empty.status_code == 200
        assert all(p["decision"] == "DENY" for p in u_detail_empty.json()["effectivePermissions"])

        u_detail = client.get(f"/api/v1/users/{s.user.id}/detail?scope=us-east")
        assert u_detail.status_code == 200
        assert any(p["permission"] == "reports:read" and p["decision"] == "ALLOW" for p in u_detail.json()["effectivePermissions"])

        g_detail = client.get(f"/api/v1/groups/{ext_group.id}/detail")
        assert g_detail.status_code == 200
        assert g_detail.json()["group"]["localMembershipEditable"] is False
        assert g_detail.json()["group"]["groupSourceType"] == "External directory"

        # 6. Role settings rejects System role edit (403)
        sys_edit = client.put(f"/api/v1/roles/{s.sys_role.id}/settings", json={"description": "hacked"})
        assert sys_edit.status_code == 403

        # 7. role_settings_matrix reports zero hardcoded scope-depth admin authority
        matrix = client.get("/api/v1/roles/settings-matrix")
        assert matrix.status_code == 200
        row_writer = next(r for r in matrix.json()["roles"] if r["id"] == s.writer.id)
        assert row_writer["delegatedCapabilities"] == []
        assert "availableOptionKeys" not in row_writer
    finally:
        app.dependency_overrides.clear()


# --- Consolidated from test_system_locks.py ---

from contextlib import contextmanager
from fastapi import HTTPException
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.schemas import RecordPatch
from app.core.db import TenantBase
from app.core.security import Principal
from app.models.tenant import Policy, Role, Scope
from app.services import catalog


def _make_lock_db():
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    return Session(engine, expire_on_commit=False)


def test_system_role_scope_and_policy_cannot_be_updated_or_deleted(monkeypatch):
    db = _make_lock_db()
    actor = Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})

    @contextmanager
    def scoped_db(app_id, central):
        yield db

    monkeypatch.setattr(catalog, "tenant_db", scoped_db)
    monkeypatch.setattr(catalog, "_effective_app_id", lambda app_id, central: "app-1")
    monkeypatch.setattr(catalog.cache, "invalidate_app", lambda app_id: None)

    sys_role = Role(name="sys-role", description="Locked role", type="System", status="Active")
    sys_scope = Scope(name="sys-scope", description="Locked scope", type="System", status="Active")
    sys_policy = Policy(name="sys-policy", description="Locked policy", type="System", effect="Deny", status="Active")
    custom_policy = Policy(name="custom-policy", description="Editable policy", type="Scope", effect="Allow", status="Active")
    db.add_all([sys_role, sys_scope, sys_policy, custom_policy])
    db.commit()

    for kind, row in [("roles", sys_role), ("scopes", sys_scope), ("policies", sys_policy)]:
        with pytest.raises(HTTPException) as upd_exc:
            catalog.update_record(kind, row.id, RecordPatch(description="hacked"), "app-1", db, actor)
        assert upd_exc.value.status_code == 403

        with pytest.raises(HTTPException) as del_exc:
            catalog.delete_record(kind, row.id, "app-1", db, actor)
        assert del_exc.value.status_code == 403

    # Non-system policy can still be deleted
    catalog.delete_record("policies", custom_policy.id, "app-1", db, actor)
    assert db.get(Policy, custom_policy.id) is None
