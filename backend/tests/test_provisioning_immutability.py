"""Security tests for First-Time User Provisioning & Immutable Role-Scope Assignment."""
from contextlib import contextmanager
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api import rbac
from app.api.schemas import DecisionRequest, RecordWrite
from app.core.db import TenantBase, get_central_db
from app.core.security import Principal, current_principal, require_admin
from app.main import app
from app.models import tenant as t
from app.services import catalog, provisioning
from app.services.decisions import evaluate


def _session() -> Session:
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    return Session(engine, expire_on_commit=False)


def _seed(db: Session):
    role_eng = t.Role(name="Engineer", description="Engineering role", status="Active", type="Custom")
    role_viewer = t.Role(name="Viewer", description="Read-only role", status="Active", type="Custom")
    resource = t.Resource(name="Projects", description="Projects", status="Active", type="API resource", tags=["read"])
    action = t.Action(name="read", description="Read", status="Active", type="Action")
    scope = t.Scope(name="Department", description="Dept scope", status="Active", type="Custom")
    db.add_all([role_eng, role_viewer, resource, action, scope])
    db.flush()
    link = t.ResourceAction(resource_id=resource.id, action_id=action.id)
    inst_eng = t.ScopeInstance(scope_id=scope.id, value="dept-eng", display_name="Engineering")
    inst_fin = t.ScopeInstance(scope_id=scope.id, value="dept-fin", display_name="Finance")
    db.add_all([link, inst_eng, inst_fin])
    db.flush()
    perm = t.Permission(name="projects:read", description="Read projects", status="Active", type="Resource action", resource_action_id=link.id)
    db.add(perm)
    db.flush()
    db.add_all([
        t.RolePermission(role_id=role_eng.id, permission_id=perm.id),
        t.RolePermission(role_id=role_viewer.id, permission_id=perm.id),
    ])
    db.commit()
    return role_eng, role_viewer, resource, scope, inst_eng, inst_fin


def test_denies_login_when_no_provisioning_rule_exists(monkeypatch):
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda app_id: None)
    db = _session()
    _seed(db)

    with pytest.raises(HTTPException) as exc:
        provisioning.provision_user_on_login(db, "primary", subject="new-user", email="new@example.com")
    assert exc.value.status_code == 403
    assert db.scalar(select(t.User).where(t.User.subject == "new-user")) is None
    assert db.scalar(select(t.AuditEvent).where(t.AuditEvent.action == "provisioning:denied-no-rule")) is not None


def test_first_time_provisioning_is_idempotent_immutable_and_never_overwritten(monkeypatch):
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda app_id: None)
    db = _session()
    role_eng, role_viewer, _, _, inst_eng, inst_fin = _seed(db)

    # Rule 1 (priority 10): corporate-ad + Engineering group -> Engineer @ dept-eng
    rule_eng = t.ProvisioningRule(
        name="Engineering Auto-Provision",
        priority=10,
        status="Active",
        identity_provider_alias="corporate-ad",
        directory_group="Eng-Team",
        attribute_key="department",
        attribute_operator="eq",
        attribute_value="Engineering",
        role_id=role_eng.id,
        scope_instance_id=inst_eng.id,
    )
    # Rule 2 (default fallback): Viewer @ dept-fin
    rule_default = t.ProvisioningRule(
        name="Default Fallback",
        priority=500,
        is_default=True,
        status="Active",
        role_id=role_viewer.id,
        scope_instance_id=inst_fin.id,
    )
    db.add_all([rule_eng, rule_default])
    db.commit()

    first = provisioning.provision_user_on_login(
        db, "primary",
        subject="alice-sub",
        email="alice@example.com",
        display_name="Alice",
        idp_alias="corporate-ad",
        groups=["Eng-Team"],
        attributes={"department": "Engineering"},
    )
    assert first["provisioned"] is True
    assert first["roleName"] == "Engineer"
    assert first["scopeValue"] == "dept-eng"
    assert first["immutable"] is True
    assert first["managedBy"] == "System"

    rsa = db.scalar(select(t.RoleScopeAssignment).where(t.RoleScopeAssignment.user_id == first["userId"]))
    assert rsa.is_immutable is True
    assert rsa.managed_by == "System"

    # Subsequent login with completely different groups/attributes -> MUST NOT overwrite initial assignment
    second = provisioning.provision_user_on_login(
        db, "primary",
        subject="alice-sub",
        email="alice@example.com",
        idp_alias="other-idp",
        groups=["Finance"],
        attributes={"department": "Finance"},
    )
    assert second["provisioned"] is False
    assert second["alreadyProvisioned"] is True
    all_rsa = db.scalars(select(t.RoleScopeAssignment).where(t.RoleScopeAssignment.user_id == first["userId"])).all()
    assert len(all_rsa) == 1
    assert all_rsa[0].role_id == role_eng.id
    assert all_rsa[0].scope_instance_id == inst_eng.id

    # Alice can access dept-eng, NOT dept-fin
    assert evaluate(db, DecisionRequest(appId="primary", principal="alice-sub", resource="Projects", action="read", scope="dept-eng")).decision == "ALLOW"
    assert evaluate(db, DecisionRequest(appId="primary", principal="alice-sub", resource="Projects", action="read", scope="dept-fin")).decision == "DENY"


def test_immutable_assignment_and_referenced_role_scope_cannot_be_deleted(monkeypatch):
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda app_id: None)
    db = _session()
    role_eng, _, _, scope, inst_eng, _ = _seed(db)
    rule = t.ProvisioningRule(name="Default Eng", is_default=True, status="Active", role_id=role_eng.id, scope_instance_id=inst_eng.id)
    db.add(rule)
    db.commit()

    res = provisioning.provision_user_on_login(db, "primary", subject="bob-sub", email="bob@example.com")
    rsa = db.scalar(select(t.RoleScopeAssignment).where(t.RoleScopeAssignment.user_id == res["userId"]))

    @contextmanager
    def scoped_db(app_id, central):
        yield db

    admin = Principal(subject="admin-1", email=None, client_id=None, platform_admin=True, claims={})
    monkeypatch.setattr(rbac, "tenant_db", scoped_db)
    monkeypatch.setattr(rbac, "resolve_target_application", lambda *args, **kwargs: SimpleNamespace(id="primary"))
    monkeypatch.setattr(catalog, "tenant_db", scoped_db)
    monkeypatch.setattr(catalog, "_effective_app_id", lambda app_id, central: "primary")

    app.dependency_overrides[require_admin] = lambda: admin
    app.dependency_overrides[current_principal] = lambda: admin
    app.dependency_overrides[get_central_db] = lambda: db
    try:
        client = TestClient(app)
        # Attempt to delete immutable assignment -> 403 + audit event
        del_assign = client.delete(f"/api/v1/assignments/user-scoped/{rsa.id}")
        assert del_assign.status_code == 403
        assert db.get(t.RoleScopeAssignment, rsa.id) is not None
        assert db.scalar(select(t.AuditEvent).where(t.AuditEvent.action == "assignment:immutable-modify-blocked")) is not None

        # Attempt to delete referenced scope instance -> 409 + audit event
        del_inst = client.delete(f"/api/v1/scope-instances/{inst_eng.id}")
        assert del_inst.status_code == 409
        assert db.scalar(select(t.AuditEvent).where(t.AuditEvent.action == "scope-instance:delete-blocked-immutable")) is not None
    finally:
        app.dependency_overrides.clear()

    # Attempt to delete referenced role via catalog service -> 409
    with pytest.raises(HTTPException) as role_err:
        catalog.delete_record("roles", role_eng.id, "primary", db, admin)
    assert role_err.value.status_code == 409

    # Attempt to delete referenced scope via catalog service -> 409
    with pytest.raises(HTTPException) as scope_err:
        catalog.delete_record("scopes", scope.id, "primary", db, admin)
    assert scope_err.value.status_code == 409


def test_revocation_deactivation_and_emergency_deny_override_immutability(monkeypatch):
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda app_id: None)
    db = _session()
    role_eng, _, resource, _, inst_eng, _ = _seed(db)
    db.add(t.ProvisioningRule(name="Default", is_default=True, status="Active", role_id=role_eng.id, scope_instance_id=inst_eng.id))
    db.commit()

    res = provisioning.provision_user_on_login(db, "primary", subject="carol-sub", email="carol@example.com")
    user = db.get(t.User, res["userId"])

    # Initially allowed
    assert evaluate(db, DecisionRequest(appId="primary", principal="carol-sub", resource="Projects", action="read", scope="dept-eng")).decision == "ALLOW"

    # 1. Emergency unconditional Deny policy overrides immutable grant
    pol = t.Policy(name="Emergency lockdown", description="Freeze", status="Active", type="Unconditional", effect="Deny", priority=1, unconditional=True, resource_id=resource.id)
    db.add(pol)
    db.commit()
    assert evaluate(db, DecisionRequest(appId="primary", principal="carol-sub", resource="Projects", action="read", scope="dept-eng")).decision == "DENY"
    db.delete(pol)
    db.commit()

    # 2. Explicit access revocation overrides immutable grant
    user.access_revoked = True
    db.commit()
    assert evaluate(db, DecisionRequest(appId="primary", principal="carol-sub", resource="Projects", action="read", scope="dept-eng")).decision == "DENY"
    # Revoked user also cannot re-provision on login
    with pytest.raises(HTTPException) as exc:
        provisioning.provision_user_on_login(db, "primary", subject="carol-sub", email="carol@example.com")
    assert exc.value.status_code == 403

    # 3. User deactivation (Paused) overrides immutable grant
    user.access_revoked = False
    user.status = "Paused"
    db.commit()
    assert evaluate(db, DecisionRequest(appId="primary", principal="carol-sub", resource="Projects", action="read", scope="dept-eng")).decision == "DENY"
