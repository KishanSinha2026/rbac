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
    monkeypatch.setattr(rbac, "ensure_primary_application", lambda central, *args: SimpleNamespace(id="primary", name="Primary"))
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
