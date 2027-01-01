"""Regression tests covering P0/P1/P2 audit hardening fixes."""
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.api import access, directory, rbac
from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.core.security import Principal, get_actor_authority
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
from app.services.directory_connectors import validate_kerberos_config
from app.services.keycloak import KeycloakAdminClient


@pytest.fixture
def tenant_session():
    engine = create_engine("sqlite:///:memory:")
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as session:
        yield session
    engine.dispose()


def _seed_basic(db):
    res = Resource(name="projects", status="Active", type="Domain")
    act = Action(name="read", status="Active", type="Standard")
    scope_org = Scope(name="Organization", status="Active", type="Custom", inherit_permissions=True)
    scope_prj = Scope(name="Project", status="Active", type="Custom", inherit_permissions=True)
    db.add_all([res, act, scope_org, scope_prj])
    db.flush()
    link = ResourceAction(resource_id=res.id, action_id=act.id)
    db.add(link)
    db.flush()
    perm = Permission(name="projects:read", resource_action_id=link.id, status="Active", type="Action")
    db.add(perm)
    db.flush()
    role = Role(name="reader", status="Active", type="Custom", scope_access_mode="scoped")
    db.add(role)
    db.flush()
    db.add(RolePermission(role_id=role.id, permission_id=perm.id))
    db.add(RoleScope(role_id=role.id, scope_id=scope_org.id))
    db.add(RoleScope(role_id=role.id, scope_id=scope_prj.id))
    inst_a = ScopeInstance(scope_id=scope_org.id, value="org-a", display_name="Org A", inherit_from_parent=True)
    inst_a1 = ScopeInstance(scope_id=scope_prj.id, value="prj-a1", display_name="Prj A1", inherit_from_parent=True)
    inst_b = ScopeInstance(scope_id=scope_org.id, value="org-b", display_name="Org B", inherit_from_parent=True)
    db.add_all([inst_a, inst_b])
    db.flush()
    inst_a1.parent_id = inst_a.id
    db.add(inst_a1)
    db.flush()
    return perm, role, inst_a, inst_a1, inst_b


def test_inactive_paused_and_deleted_groups_do_not_grant_permissions_or_capabilities(tenant_session):
    _perm, role, _inst_a, _inst_a1, _inst_b = _seed_basic(tenant_session)
    role.scope_access_mode = "global"
    pol = Policy(name="roles_assign", effect="Allow", type="Delegated", status="Active", priority=50, unconditional=True, oauth_scopes=["roles:assign"])
    user = User(subject="u-grp", name="Grp User", email="u@test", status="Active", type="Human")
    grp = Group(name="eng", status="Active", type="Manual", deleted_in_source=False)
    tenant_session.add_all([pol, user, grp])
    tenant_session.flush()
    tenant_session.add(RolePolicy(role_id=role.id, policy_id=pol.id))
    tenant_session.add(GroupRoleMapping(group_id=grp.id, role_id=role.id))
    tenant_session.add(UserGroup(user_id=user.id, group_id=grp.id))
    tenant_session.commit()

    principal = Principal(subject="u-grp", email="u@test", client_id=None, platform_admin=False, claims={})
    # Active group grants both permission and delegated capability
    assert decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-grp", resource="projects", action="read")).decision == "ALLOW"
    assert "roles:assign" in get_actor_authority(tenant_session, principal)["capabilities"]

    # Paused group immediately stops granting both
    grp.status = "Paused"
    tenant_session.commit()
    assert decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-grp", resource="projects", action="read")).decision == "DENY"
    assert "roles:assign" not in get_actor_authority(tenant_session, principal)["capabilities"]

    # Deleted-in-source group also stops granting both even if status is Active
    grp.status = "Active"
    grp.deleted_in_source = True
    tenant_session.commit()
    assert decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-grp", resource="projects", action="read")).decision == "DENY"
    assert "roles:assign" not in get_actor_authority(tenant_session, principal)["capabilities"]


def test_delegated_admin_cross_scope_boundary_enforced(tenant_session):
    _perm, role, inst_a, inst_a1, inst_b = _seed_basic(tenant_session)
    pol = Policy(name="roles_assign", effect="Allow", type="Delegated", status="Active", priority=50, unconditional=True, oauth_scopes=["roles:assign"])
    delegated = User(subject="del-a", name="Delegated A", email="dela@test", status="Active", type="Human")
    tenant_session.add_all([pol, delegated])
    tenant_session.flush()
    tenant_session.add(RolePolicy(role_id=role.id, policy_id=pol.id))
    tenant_session.add(RoleScopeAssignment(user_id=delegated.id, role_id=role.id, scope_instance_id=inst_a.id, status="Active"))
    tenant_session.commit()

    actor = Principal(subject="del-a", email="dela@test", client_id=None, platform_admin=False, claims={})

    # Allowed inside assigned scope and inheriting child
    rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_a.id, "assign")
    rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_a1.id, "assign")
    rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_a1.id, "revoke")

    # Blocked on sibling scope or global scope
    with pytest.raises(HTTPException) as exc_other:
        rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_b.id, "assign")
    assert exc_other.value.status_code == 403

    with pytest.raises(HTTPException) as exc_revoke:
        rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_b.id, "revoke")
    assert exc_revoke.value.status_code == 403

    with pytest.raises(HTTPException) as exc_global:
        rbac._assert_actor_assignment_boundary(tenant_session, actor, role, None, "assign")
    assert exc_global.value.status_code == 403


def test_untrusted_scope_header_guard(tenant_session):
    _seed_basic(tenant_session)
    org_scope = tenant_session.scalar(select(Scope).where(Scope.name == "Organization"))
    # Valid matching scope instance
    assert access._validate_untrusted_scope_header(tenant_session, "/api/orgs/org-a", "org-a") is None
    # Valid registered Scope.name and Scope.id must be accepted (regression test for scalars vs execute)
    assert access._validate_untrusted_scope_header(tenant_session, "/api/orgs", "Organization") is None
    assert access._validate_untrusted_scope_header(tenant_session, "/api/orgs", org_scope.id) is None
    # Empty header allowed (handled by default-deny for scoped roles)
    assert access._validate_untrusted_scope_header(tenant_session, "/api/orgs/org-a", "") is None
    # Unknown/spoofed scope rejected
    err_unknown = access._validate_untrusted_scope_header(tenant_session, "/api/orgs/org-a", "fake-scope")
    assert err_unknown and "untrusted" in err_unknown.lower()
    # Conflicting path vs header rejected
    err_conflict = access._validate_untrusted_scope_header(tenant_session, "/api/orgs/org-b", "org-a")
    assert err_conflict and "conflicts" in err_conflict.lower()


def test_inactive_global_role_never_grants_global_scope_authority(tenant_session):
    _perm, active_scoped_role, inst_a, inst_a1, inst_b = _seed_basic(tenant_session)
    paused_global_role = Role(name="old-global", status="Paused", type="Custom", scope_access_mode="global")
    user = User(subject="u-mixed", name="Mixed User", email="m@test", status="Active", type="Human")
    tenant_session.add_all([paused_global_role, user])
    tenant_session.flush()
    tenant_session.add(UserRole(user_id=user.id, role_id=paused_global_role.id, assigned_by="adm", status="Active"))
    tenant_session.add(RoleScopeAssignment(user_id=user.id, role_id=active_scoped_role.id, scope_instance_id=inst_a.id, status="Active"))
    tenant_session.commit()

    principal = Principal(subject="u-mixed", email="m@test", client_id=None, platform_admin=False, claims={})
    auth = get_actor_authority(tenant_session, principal)
    assert auth["hasGlobalScope"] is False
    assert auth["allowedScopeInstanceIds"] == {inst_a.id, inst_a1.id}
    assert inst_b.id not in auth["allowedScopeInstanceIds"]


def test_sync_safety_preserves_memberships_and_blocks_partial_reconcile(tenant_session):
    user = User(subject="u-1", name="Alice", email="a@test", status="Active", type="Human", external_source="keycloak")
    grp = Group(name="Team", external_id="g-1", status="Active", type="Synced", external_source="keycloak")
    tenant_session.add_all([user, grp])
    tenant_session.flush()
    tenant_session.add(UserGroup(user_id=user.id, group_id=grp.id))
    tenant_session.commit()

    # Failed membership fetch for g-1 MUST preserve Alice's existing membership
    directory.sync_selected_groups(
        tenant_session,
        [{"id": "g-1", "name": "Team"}],
        {},
        source_name="keycloak",
        failed_group_ids={"g-1"},
    )
    tenant_session.commit()
    assert tenant_session.scalars(select(UserGroup).where(UserGroup.group_id == grp.id)).all()

    # Incomplete or empty reconcile MUST NOT deactivate Alice
    assert directory._reconcile_deleted_users(tenant_session, "keycloak", {"u-other"}, complete=False) == 0
    assert directory._reconcile_deleted_users(tenant_session, "keycloak", set(), complete=True) == 0
    tenant_session.refresh(user)
    assert user.status == "Active" and not user.deleted_in_source

    # Complete non-empty reconcile disables missing user
    assert directory._reconcile_deleted_users(tenant_session, "keycloak", {"u-other"}, complete=True) == 1
    tenant_session.commit()
    tenant_session.refresh(user)
    assert user.status == "Paused" and user.deleted_in_source is True

    # Incomplete LDAP group pause does nothing
    lgrp = Group(name="LTeam", external_id="lg-1", status="Active", type="Synced", external_source="ldap")
    tenant_session.add(lgrp)
    tenant_session.commit()
    assert directory._pause_unselected_ldap_groups(tenant_session, {"lg-2"}, complete=False) == 0
    tenant_session.refresh(lgrp)
    assert lgrp.status == "Active"


def test_keycloak_pagination_exceeds_5000_limit():
    client = KeycloakAdminClient(url="http://kc.test", realm="nexyom", client_id="admin", client_secret="secret")
    total_records = 10250

    def fake_get(url, headers=None, params=None):
        first = params["first"]
        mx = params["max"]
        batch = [{"id": f"u-{i}"} for i in range(first, min(first + mx, total_records))]
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = batch
        resp.raise_for_status.return_value = None
        return resp

    with patch.object(client, "_token", return_value="tok"), patch("httpx.Client") as hc:
        hc.return_value.__enter__.return_value.get.side_effect = fake_get
        rows = client.list_items("users")
    assert len(rows) == total_records


def test_dynamic_middleware_has_no_hardcoded_route_map():
    mw_path = Path(__file__).resolve().parents[2] / "integration-kit" / "nexyomai-backend" / "nexyom_rbac_middleware.py"
    src = mw_path.read_text(encoding="utf-8")
    assert "ROUTE_PERMISSIONS" not in src
    assert "/decisions/check-endpoint" in src
    assert "Shadow" in src and "Disabled" in src and "Enforced" in src


def test_kerberos_validation_distinguishes_config_only():
    res = validate_kerberos_config({"kerberosRealm": "CORP.LOCAL", "kdcHost": "kdc.corp.local", "servicePrincipal": "HTTP/app@CORP.LOCAL"})
    assert res["success"] is True
    assert res["configOnly"] is True
    assert "not live-verified" in res["message"].lower()


def test_role_impact_preview_is_read_only(tenant_session):
    _perm, role, inst_a, _inst_a1, _inst_b = _seed_basic(tenant_session)
    u = User(subject="u-imp", name="Impact User", email="imp@test", status="Active", type="Human")
    tenant_session.add(u)
    tenant_session.flush()
    tenant_session.add(RoleScopeAssignment(user_id=u.id, role_id=role.id, scope_instance_id=inst_a.id, status="Active"))
    tenant_session.commit()

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield tenant_session

    admin = Principal(subject="adm", email=None, client_id=None, platform_admin=True, claims={})
    with patch("app.api.rbac.ensure_primary_application", return_value=SimpleNamespace(id="app-1")), \
         patch("app.api.rbac.tenant_db", side_effect=fake_tdb):
        preview = rbac.preview_role_impact(
            role.id,
            rbac.RoleSettingsUpdate(scopeAccessMode="global", permissions=["projects:read", "projects:write"], scopeIds=[]),
            central=None,
            actor=admin,
        )
    assert preview["mutated"] is False
    assert preview["affectedUserCount"] == 1
    assert preview["permissionsAdded"] == ["projects:write"]
    assert preview["proposedScopeAccessMode"] == "global"
    tenant_session.refresh(role)
    assert role.scope_access_mode == "scoped"


def test_disabled_mode_writes_observational_decision_and_audit(tenant_session):
    from starlette.requests import Request
    from app.models.tenant import AuditEvent, AuthorizationDecision

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield tenant_session

    fake_app = SimpleNamespace(id="app-1", enforcement_mode="Disabled")
    actor = Principal(subject="u-obs", email="obs@test", client_id=None, platform_admin=True, claims={})
    req = Request({"type": "http", "method": "POST", "path": "/api/v1/decisions/check-endpoint", "headers": [], "client": ("127.0.0.1", 12345)})

    with patch("app.api.access.ensure_primary_application", return_value=fake_app), \
         patch("app.api.access.tenant_db", side_effect=fake_tdb):
        res_ep = access.decide_endpoint(
            access.EndpointDecisionRequest(appId="app-1", principal="u-obs", method="GET", path="/api/orgs", scope="Organization"),
            req,
            central=None,
            actor=actor,
        )
        res_gw = access.apisix_forward_auth(req, central=None, actor=actor)

    assert res_ep.decision == "ALLOW" and res_ep.enforcementMode == "Disabled"
    assert res_gw["decision"] == "ALLOW" and res_gw["mode"] == "Disabled"
    decs = tenant_session.scalars(select(AuthorizationDecision)).all()
    audits = tenant_session.scalars(select(AuditEvent)).all()
    assert len(decs) == 2 and all(d.enforcement_mode == "Disabled" for d in decs)
    assert len(audits) == 2 and all(a.metadata_json.get("observedOnly") is True for a in audits)
