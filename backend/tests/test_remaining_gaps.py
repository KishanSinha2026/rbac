"""Regression tests for remaining RBAC hardening gaps:
- Valid-but-unauthorized scope spoofing
- Cross-scope delegation & group membership escalation
- Dynamic middleware Disabled / Shadow / Enforced / 503 outage behavior
- Synthetic 10,000-user & 100-group directory sync (zero truncation, zero duplicates)
- Server-side GET /assignments search, filtering, and pagination
- Effective access explanation & user offboarding reviewSummary
"""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.api import access, directory, rbac
from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.core.security import Principal
from app.models.tenant import (
    Action,
    Group,
    GroupRoleMapping,
    GroupRoleScopeAssignment,
    Permission,
    Policy,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    RolePolicy,
    RoleScope,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    User,
    UserGroup,
    UserRole,
)
from app.services import decisions


@pytest.fixture
def tenant_session():
    engine = create_engine("sqlite:///:memory:")
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as session:
        yield session
    engine.dispose()


def _seed_orgs(db):
    res = Resource(name="projects", status="Active", type="Domain")
    act_read = Action(name="read", status="Active", type="Standard")
    act_del = Action(name="delete", status="Active", type="Standard")
    scope_org = Scope(name="Organization", status="Active", type="Custom", inherit_permissions=True)
    scope_prj = Scope(name="Project", status="Active", type="Custom", inherit_permissions=True)
    db.add_all([res, act_read, act_del, scope_org, scope_prj])
    db.flush()
    link_read = ResourceAction(resource_id=res.id, action_id=act_read.id)
    link_del = ResourceAction(resource_id=res.id, action_id=act_del.id)
    db.add_all([link_read, link_del])
    db.flush()
    perm_read = Permission(name="projects:read", resource_action_id=link_read.id, status="Active", type="Action")
    perm_del = Permission(name="projects:delete", resource_action_id=link_del.id, status="Active", type="Action")
    db.add_all([perm_read, perm_del])
    db.flush()

    role_reader = Role(name="org-reader", status="Active", type="Custom", scope_access_mode="scoped")
    role_admin = Role(name="org-power", status="Active", type="Custom", scope_access_mode="scoped")
    db.add_all([role_reader, role_admin])
    db.flush()
    db.add(RolePermission(role_id=role_reader.id, permission_id=perm_read.id))
    db.add(RolePermission(role_id=role_admin.id, permission_id=perm_read.id))
    db.add(RolePermission(role_id=role_admin.id, permission_id=perm_del.id))
    db.add_all([
        RoleScope(role_id=role_reader.id, scope_id=scope_org.id),
        RoleScope(role_id=role_reader.id, scope_id=scope_prj.id),
        RoleScope(role_id=role_admin.id, scope_id=scope_org.id),
        RoleScope(role_id=role_admin.id, scope_id=scope_prj.id),
    ])

    inst_a = ScopeInstance(scope_id=scope_org.id, value="org-a", display_name="Org A", inherit_from_parent=True)
    inst_b = ScopeInstance(scope_id=scope_org.id, value="org-b", display_name="Org B", inherit_from_parent=True)
    db.add_all([inst_a, inst_b])
    db.flush()
    inst_a1 = ScopeInstance(scope_id=scope_prj.id, value="prj-a1", display_name="Prj A1", parent_id=inst_a.id, inherit_from_parent=True)
    db.add(inst_a1)
    db.flush()
    return role_reader, role_admin, inst_a, inst_a1, inst_b


def test_valid_but_unauthorized_scope_spoofing_denied(tenant_session):
    role_reader, _role_admin, inst_a, _inst_a1, inst_b = _seed_orgs(tenant_session)
    user = User(subject="u-orga", name="Org A User", email="a@test", status="Active", type="Human")
    tenant_session.add(user)
    tenant_session.flush()
    tenant_session.add(RoleScopeAssignment(user_id=user.id, role_id=role_reader.id, scope_instance_id=inst_a.id, status="Active"))
    tenant_session.commit()

    # Valid scope org-b exists in DB, so header guard rejects path mismatch on org-a...
    err_mismatch = access._validate_untrusted_scope_header(tenant_session, "/api/orgs/org-a/projects", "org-b")
    assert err_mismatch is not None and "conflicts" in err_mismatch.lower()

    # ...and even if caller sends valid scope org-b matching path /api/orgs/org-b, evaluator DENIES org-a user!
    assert decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-orga", resource="projects", action="read", scope="org-a")).decision == "ALLOW"
    dec_spoof = decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-orga", resource="projects", action="read", scope="org-b"))
    assert dec_spoof.decision == "DENY"


def test_group_membership_escalation_and_cross_scope_delegation_blocked(tenant_session):
    role_reader, role_admin, inst_a, _inst_a1, inst_b = _seed_orgs(tenant_session)
    pol_members = Policy(name="members_manage", effect="Allow", type="Delegated", status="Active", priority=50, unconditional=True, oauth_scopes=["members:manage"])
    delegated = User(subject="del-mgr", name="Delegated Mgr", email="mgr@test", status="Active", type="Human")
    target = User(subject="u-target", name="Target User", email="t@test", status="Active", type="Human")
    grp_power = Group(name="power-group", status="Active", type="Manual")
    grp_other_scope = Group(name="orgb-group", status="Active", type="Manual")
    grp_allowed = Group(name="orga-readers", status="Active", type="Manual")
    tenant_session.add_all([pol_members, delegated, target, grp_power, grp_other_scope, grp_allowed])
    tenant_session.flush()

    tenant_session.add(RolePolicy(role_id=role_reader.id, policy_id=pol_members.id))
    tenant_session.add(RoleScopeAssignment(user_id=delegated.id, role_id=role_reader.id, scope_instance_id=inst_a.id, status="Active"))
    # power-group has higher permission (projects:delete)
    tenant_session.add(GroupRoleScopeAssignment(group_id=grp_power.id, role_id=role_admin.id, scope_instance_id=inst_a.id, status="Active"))
    # orgb-group has same role but in unauthorized sibling scope org-b
    tenant_session.add(GroupRoleScopeAssignment(group_id=grp_other_scope.id, role_id=role_reader.id, scope_instance_id=inst_b.id, status="Active"))
    # orga-readers matches delegated admin's exact role & scope
    tenant_session.add(GroupRoleScopeAssignment(group_id=grp_allowed.id, role_id=role_reader.id, scope_instance_id=inst_a.id, status="Active"))
    tenant_session.commit()

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield tenant_session

    actor = Principal(subject="del-mgr", email="mgr@test", client_id=None, platform_admin=False, claims={})
    with patch("app.api.rbac.ensure_primary_application", return_value=SimpleNamespace(id="app-1")), \
         patch("app.api.rbac.tenant_db", side_effect=fake_tdb), \
         patch("app.api.rbac.cache.invalidate_app"):
        # Blocked: adding user to a group carrying higher permissions (projects:delete)
        with pytest.raises(HTTPException) as exc_priv:
            rbac.add_group_membership(rbac.GroupMembershipWrite(userId=target.id, groupId=grp_power.id), central=None, actor=actor)
        assert exc_priv.value.status_code == 403

        # Blocked: adding user to a group mapped to unauthorized sibling scope org-b
        with pytest.raises(HTTPException) as exc_scope:
            rbac.add_group_membership(rbac.GroupMembershipWrite(userId=target.id, groupId=grp_other_scope.id), central=None, actor=actor)
        assert exc_scope.value.status_code == 403

        # Allowed: adding user to a group within delegated admin's exact boundary
        res = rbac.add_group_membership(rbac.GroupMembershipWrite(userId=target.id, groupId=grp_allowed.id), central=None, actor=actor)
        assert res["added"] is True


def test_dynamic_middleware_modes_and_outage():
    mw_path = Path(__file__).resolve().parents[2] / "integration-kit" / "nexyomai-backend" / "nexyom_rbac_middleware.py"
    spec = importlib.util.spec_from_file_location("nexyom_rbac_middleware_test", mw_path)
    mw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mw)
    mw.RBAC_APP_ID = "app-test"

    test_app = FastAPI()
    test_app.add_middleware(mw.NexyomControlPlaneRBACMiddleware)

    @test_app.get("/api/projects")
    def list_projects():
        return {"ok": True}

    client = TestClient(test_app)
    claims = {"sub": "user-1", "application_id": "app-test"}

    def _mock_resp(status_code: int, payload: dict):
        r = MagicMock()
        r.status_code = status_code
        r.json.return_value = payload
        return r

    with patch.object(mw, "_verify_bearer_token", return_value=claims):
        # 1. Disabled mode allows
        with patch.object(mw.httpx, "post", return_value=_mock_resp(200, {"decision": "DENY", "enforcementMode": "Disabled"})):
            res = client.get("/api/projects", headers={"Authorization": "Bearer tok"})
            assert res.status_code == 200
            assert "X-RBAC-Shadow-Decision" not in res.headers

        # 2. Shadow mode allows DENY with audit header
        with patch.object(mw.httpx, "post", return_value=_mock_resp(200, {"decision": "DENY", "enforcementMode": "Shadow", "reason": "Unmapped"})):
            res = client.get("/api/projects", headers={"Authorization": "Bearer tok"})
            assert res.status_code == 200
            assert res.headers.get("X-RBAC-Shadow-Decision") == "DENY"

        # 3. Enforced mode returns 403 on DENY/unmapped
        with patch.object(mw.httpx, "post", return_value=_mock_resp(200, {"decision": "DENY", "enforcementMode": "Enforced", "reason": "Default deny"})):
            res = client.get("/api/projects", headers={"Authorization": "Bearer tok"})
            assert res.status_code == 403

        # 4. Outage returns 503 fail-closed (never silently allows)
        with patch.object(mw.httpx, "post", side_effect=httpx.ConnectError("RBAC down")):
            res = client.get("/api/projects", headers={"Authorization": "Bearer tok"})
            assert res.status_code == 503


def test_directory_sync_10000_users_and_100_groups_no_duplicates(tenant_session):
    num_groups = 100
    num_users = 10000
    groups = [{"id": f"grp-{g}", "name": f"Group {g}"} for g in range(num_groups)]
    members_by_group = {
        f"grp-{g}": [
            {
                "id": f"usr-{g * 100 + i}",
                "username": f"user_{g * 100 + i}",
                "email": f"user_{g * 100 + i}@corp.test",
                "firstName": "User",
                "lastName": str(g * 100 + i),
                "enabled": True,
            }
            for i in range(100)
        ]
        for g in range(num_groups)
    }

    summary1 = directory.sync_selected_groups(tenant_session, groups, members_by_group, source_name="keycloak")
    tenant_session.commit()
    assert summary1 == (num_groups, num_users)
    assert tenant_session.scalar(select(func.count(Group.id))) == num_groups
    assert tenant_session.scalar(select(func.count(User.id))) == num_users
    assert tenant_session.scalar(select(func.count(UserGroup.id))) == num_users

    # Repeating sync must produce zero duplicates
    directory.sync_selected_groups(tenant_session, groups, members_by_group, source_name="keycloak")
    tenant_session.commit()
    assert tenant_session.scalar(select(func.count(Group.id))) == num_groups
    assert tenant_session.scalar(select(func.count(User.id))) == num_users
    assert tenant_session.scalar(select(func.count(UserGroup.id))) == num_users


def test_assignments_server_side_search_filter_pagination(tenant_session):
    role_reader, role_admin, inst_a, _inst_a1, _inst_b = _seed_orgs(tenant_session)
    now = datetime.now(timezone.utc)
    u1 = User(subject="s1", name="Alice One", email="a1@test", status="Active", type="Human")
    u2 = User(subject="s2", name="Bob Two", email="b2@test", status="Active", type="Human")
    g1 = Group(name="Gamma Group", status="Active", type="Manual")
    tenant_session.add_all([u1, u2, g1])
    tenant_session.flush()
    tenant_session.add(UserRole(user_id=u1.id, role_id=role_reader.id, assigned_by="adm", status="Active"))
    tenant_session.add(RoleScopeAssignment(user_id=u2.id, role_id=role_admin.id, scope_instance_id=inst_a.id, status="Active", expires_at=now - timedelta(days=1)))
    tenant_session.add(GroupRoleMapping(group_id=g1.id, role_id=role_reader.id, status="Revoked"))
    tenant_session.commit()

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield tenant_session

    admin = Principal(subject="adm", email=None, client_id=None, platform_admin=True, claims={})
    with patch("app.api.rbac.ensure_primary_application", return_value=SimpleNamespace(id="app-1")), \
         patch("app.api.rbac.tenant_db", side_effect=fake_tdb):
        res_search = rbac.list_assignments(search="alice", status="", kind="", page=1, page_size=10, central=None, actor=admin)
        assert res_search["total"] == 1
        assert res_search["userAssignments"][0]["userName"] == "Alice One"

        res_expired = rbac.list_assignments(search="", status="Expired", kind="", page=1, page_size=10, central=None, actor=admin)
        assert res_expired["total"] == 1
        assert res_expired["userAssignments"][0]["status"] == "Expired"

        res_group = rbac.list_assignments(search="", status="", kind="group-global", page=1, page_size=10, central=None, actor=admin)
        assert res_group["total"] == 1
        assert res_group["groupAssignments"][0]["status"] == "Revoked"

        res_page = rbac.list_assignments(search="", status="", kind="", page=2, page_size=1, central=None, actor=admin)
        assert res_page["total"] == 3
        assert len(res_page["userAssignments"]) + len(res_page["groupAssignments"]) == 1


def test_effective_access_explanations_and_user_review_summary(tenant_session):
    role_reader, role_admin, inst_a, inst_a1, _inst_b = _seed_orgs(tenant_session)
    now = datetime.now(timezone.utc)
    user = User(subject="u-eff", name="Eff User", email="eff@test", status="Active", type="Human")
    grp = Group(name="Eff Group", status="Active", type="Manual")
    tenant_session.add_all([user, grp])
    tenant_session.flush()
    tenant_session.add(UserGroup(user_id=user.id, group_id=grp.id))
    # Active scoped grant on parent org-a -> inherits to child prj-a1
    tenant_session.add(RoleScopeAssignment(user_id=user.id, role_id=role_reader.id, scope_instance_id=inst_a.id, status="Active"))
    # Expired direct grant of projects:delete -> MUST NOT allow
    tenant_session.add(RoleScopeAssignment(user_id=user.id, role_id=role_admin.id, scope_instance_id=inst_a.id, status="Active", expires_at=now - timedelta(hours=1)))
    # Revoked group grant
    tenant_session.add(GroupRoleMapping(group_id=grp.id, role_id=role_admin.id, status="Revoked"))
    # Explicit Deny policy on projects:delete
    deny_pol = Policy(name="deny-delete", effect="Deny", type="Scope", status="Active", priority=10, unconditional=True)
    tenant_session.add(deny_pol)
    tenant_session.commit()

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield tenant_session

    admin = Principal(subject="adm", email=None, client_id=None, platform_admin=True, claims={})
    with patch("app.api.rbac.ensure_primary_application", return_value=SimpleNamespace(id="app-1")), \
         patch("app.api.rbac.tenant_db", side_effect=fake_tdb):
        detail = rbac.get_user_detail(user.id, scope="prj-a1", central=None, actor=admin)

    assert detail["reviewSummary"] == {
        "activeAssignments": 1,
        "expiredAssignments": 1,
        "revokedAssignments": 1,
        "directAssignments": 2,
        "inheritedAssignments": 1,
    }
    by_perm = {p["permission"]: p for p in detail["effectivePermissions"]}
    assert by_perm["projects:delete"]["decision"] == "DENY"
    assert by_perm["projects:delete"]["reason"]
    # Inherited allow on child prj-a1 only if deny_pol does not match unconditionally
    assert by_perm["projects:read"]["decision"] == "DENY"
    assert "deny" in by_perm["projects:read"]["reason"].lower()

    # Without unconditional deny, child scope prj-a1 ALLOWS read via inheritance from org-a
    tenant_session.delete(deny_pol)
    tenant_session.commit()
    dec_inherit = decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-eff", resource="projects", action="read", scope="prj-a1"))
    assert dec_inherit.decision == "ALLOW"
    dec_del = decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-eff", resource="projects", action="delete", scope="org-a"))
    assert dec_del.decision == "DENY"
