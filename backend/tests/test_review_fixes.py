"""Regression tests for the pre-onboarding RBAC review fixes (commit 75cc527)."""
from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import access, directory, identity, operations, provisioning, rbac, scim
from app.api.schemas import DecisionRequest, RecordPatch, RecordWrite
from app.core.config import get_settings
from app.core.db import CentralBase, TenantBase
from app.core.security import (
    Principal,
    assert_actor_authority,
    assert_actor_can_manage_user,
    decode_token,
    get_actor_authority_for_scope,
)
from app.models.central import Application, PlatformAuditLog
from app.models.tenant import (
    Action,
    AuditEvent,
    Group,
    GroupRoleMapping,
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
    ScopeType,
    ServiceAccount,
    User,
    UserGroup,
    UserRole,
)
from app.services import catalog, decisions, platform_reset
from app.services.apisix import infer_resource_from_path
from app.services.delegated_tokens import mint_delegated_token
from app.services.identity_brokering import IdentityBroker


@pytest.fixture()
def tenant_db_session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


@pytest.fixture()
def central_db_session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


def _seed_two_orgs(db):
    res = Resource(name="projects", description="Projects", status="Active", type="API")
    act_r = Action(name="read", description="Read", status="Active", type="Action")
    act_w = Action(name="write", description="Write", status="Active", type="Action")
    st_org = ScopeType(name="Organization", resolver_key="org_id", hierarchy_order=1, inherit_permissions=True, type="Custom")
    db.add_all([res, act_r, act_w, st_org])
    db.flush()

    ra_r = ResourceAction(resource_id=res.id, action_id=act_r.id)
    ra_w = ResourceAction(resource_id=res.id, action_id=act_w.id)
    scope_org = Scope(name="Organization", scope_type_id=st_org.id, inherit_permissions=True, type="Custom")
    db.add_all([ra_r, ra_w, scope_org])
    db.flush()

    perm_r = Permission(name="projects:read", resource_action_id=ra_r.id, status="Active", type="Action")
    perm_w = Permission(name="projects:write", resource_action_id=ra_w.id, status="Active", type="Action")
    inst_a = ScopeInstance(scope_id=scope_org.id, value="org-a", display_name="Org A", inherit_from_parent=True)
    inst_b = ScopeInstance(scope_id=scope_org.id, value="org-b", display_name="Org B", inherit_from_parent=True)

    admin_role = Role(name="org-admin", status="Active", type="Custom", scope_access_mode="scoped")
    member_role = Role(name="org-member", status="Active", type="Custom", scope_access_mode="scoped")
    global_member_role = Role(name="global-member", status="Active", type="Custom", scope_access_mode="global")
    pol_admin = Policy(
        name="org_admin_caps",
        effect="Allow",
        type="Delegated",
        status="Active",
        priority=50,
        unconditional=True,
        oauth_scopes=["roles:assign", "policies:manage", "users:revoke", "users:add", "groups:manage", "roles:create"],
    )
    db.add_all([perm_r, perm_w, inst_a, inst_b, admin_role, member_role, global_member_role, pol_admin])
    db.flush()

    db.add_all([
        RoleScope(role_id=admin_role.id, scope_id=scope_org.id),
        RoleScope(role_id=member_role.id, scope_id=scope_org.id),
        RolePermission(role_id=admin_role.id, permission_id=perm_r.id),
        RolePermission(role_id=admin_role.id, permission_id=perm_w.id),
        RolePermission(role_id=member_role.id, permission_id=perm_r.id),
        RolePermission(role_id=global_member_role.id, permission_id=perm_r.id),
        RolePolicy(role_id=admin_role.id, policy_id=pol_admin.id),
    ])
    actor_user = User(subject="actor-ab", name="Admin A Member B", email="ab@test", status="Active", type="Human")
    target_b = User(subject="target-b", name="Target B", email="tb@test", status="Active", type="Human")
    target_a = User(subject="target-a", name="Target A", email="ta@test", status="Active", type="Human")
    db.add_all([actor_user, target_b, target_a])
    db.flush()

    # Admin in org A, plain member in org B.
    db.add_all([
        RoleScopeAssignment(user_id=actor_user.id, role_id=admin_role.id, scope_instance_id=inst_a.id, status="Active"),
        RoleScopeAssignment(user_id=actor_user.id, role_id=member_role.id, scope_instance_id=inst_b.id, status="Active"),
        RoleScopeAssignment(user_id=target_a.id, role_id=member_role.id, scope_instance_id=inst_a.id, status="Active"),
        RoleScopeAssignment(user_id=target_b.id, role_id=member_role.id, scope_instance_id=inst_b.id, status="Active"),
    ])
    db.commit()
    return {
        "actor": Principal(subject="actor-ab", email="ab@test", client_id=None, platform_admin=False, claims={}),
        "actor_user": actor_user,
        "target_a": target_a,
        "target_b": target_b,
        "inst_a": inst_a,
        "inst_b": inst_b,
        "scope_org": scope_org,
        "admin_role": admin_role,
        "member_role": member_role,
        "global_member_role": global_member_role,
        "res": res,
        "act_r": act_r,
    }


def test_admin_in_org_a_member_in_org_b_cannot_escalate_in_org_b_or_global(tenant_db_session):
    """Lead's #1 priority test: admin in org A, plain member in org B."""
    ctx = _seed_two_orgs(tenant_db_session)
    actor = ctx["actor"]

    # Inside org A: allowed to assign admin_role, manage policies, revoke target_a.
    assert_actor_authority(tenant_db_session, actor, required_capabilities="roles:assign", target_scope_instance_id=ctx["inst_a"].id, target_role=ctx["admin_role"])
    assert_actor_authority(tenant_db_session, actor, required_capabilities="policies:manage", target_scope_instance_id=ctx["inst_a"].id)
    assert_actor_can_manage_user(tenant_db_session, actor, ctx["target_a"].id, required_capability="users:revoke")

    # Inside org B (only plain member there): MUST be blocked!
    auth_b = get_actor_authority_for_scope(tenant_db_session, actor, ctx["inst_b"].id)
    assert auth_b["capabilities"] == set()
    assert auth_b["permissions"] == {"projects:read"}

    with pytest.raises(HTTPException) as exc1:
        assert_actor_authority(tenant_db_session, actor, required_capabilities="roles:assign", target_scope_instance_id=ctx["inst_b"].id, target_role=ctx["admin_role"])
    assert exc1.value.status_code == 403

    with pytest.raises(HTTPException) as exc2:
        assert_actor_authority(tenant_db_session, actor, required_capabilities="policies:manage", target_scope_instance_id=ctx["inst_b"].id)
    assert exc2.value.status_code == 403

    with pytest.raises(HTTPException) as exc3:
        assert_actor_can_manage_user(tenant_db_session, actor, ctx["target_b"].id, required_capability="users:revoke")
    assert exc3.value.status_code == 403

    # Even adding a plain global role MUST NOT let org A admin assign admin_role globally!
    tenant_db_session.add(UserRole(user_id=ctx["actor_user"].id, role_id=ctx["global_member_role"].id, assigned_by="admin", status="Active"))
    tenant_db_session.commit()

    with pytest.raises(HTTPException) as exc4:
        assert_actor_authority(tenant_db_session, actor, required_capabilities="roles:assign", target_scope_instance_id=None, target_role=ctx["admin_role"])
    assert exc4.value.status_code == 403


def test_records_user_description_edit_preserves_roles_and_blocks_escalation(tenant_db_session, monkeypatch):
    ctx = _seed_two_orgs(tenant_db_session)
    admin = Principal(subject="super-admin", email="sa@test", client_id=None, platform_admin=True, claims={})

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db_session

    monkeypatch.setattr(catalog, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(catalog, "resolve_app_id", lambda app_id, central: "app-1")
    monkeypatch.setattr(catalog.cache, "invalidate_app", lambda app_id: None)

    # Give target_a a global role via UserRole.
    tenant_db_session.add(UserRole(user_id=ctx["target_a"].id, role_id=ctx["global_member_role"].id, assigned_by="super-admin"))
    ctx["target_a"].config = {"owner": ctx["member_role"].name}
    tenant_db_session.commit()

    # Editing ONLY description must NOT replace/wipe target_a's existing global_member_role!
    catalog.update_record(
        "users",
        ctx["target_a"].id,
        RecordPatch(description="updated bio only"),
        "app-1",
        tenant_db_session,
        admin,
    )
    remaining = tenant_db_session.scalars(select(UserRole).where(UserRole.user_id == ctx["target_a"].id)).all()
    assert len(remaining) == 1
    assert remaining[0].role_id == ctx["global_member_role"].id

    # Org A admin MUST NOT be able to assign a role globally via /records/users!
    with pytest.raises(HTTPException) as exc:
        catalog.update_record(
            "users",
            ctx["target_b"].id,
            RecordPatch(config={"owner": ctx["admin_role"].name}),
            "app-1",
            tenant_db_session,
            ctx["actor"],
        )
    assert exc.value.status_code == 403


def test_policy_rejects_unknown_references(tenant_db_session):
    _seed_two_orgs(tenant_db_session)
    pol = Policy(name="typo-test", effect="Allow", status="Active", type="Conditional", detail="user.type = Human", config={
        "effect": "Allow",
        "role": "nonexistent-role",
    })
    tenant_db_session.add(pol)
    tenant_db_session.flush()
    with pytest.raises(HTTPException) as exc:
        catalog._sync_policy(tenant_db_session, pol)
    assert exc.value.status_code == 422

    pol.config = {"effect": "Allow", "action": "typo-action"}
    with pytest.raises(HTTPException) as exc2:
        catalog._sync_policy(tenant_db_session, pol)
    assert exc2.value.status_code == 422

    pol.config = {"effect": "Allow", "group": "typo-group"}
    with pytest.raises(HTTPException) as exc3:
        catalog._sync_policy(tenant_db_session, pol)
    assert exc3.value.status_code == 422

    pol.config = {"effect": "Allow", "scopeInstance": "typo-org"}
    with pytest.raises(HTTPException) as exc4:
        catalog._sync_policy(tenant_db_session, pol)
    assert exc4.value.status_code == 422


def test_delete_scope_instance_blocked_when_policy_references_it(tenant_db_session, monkeypatch):
    ctx = _seed_two_orgs(tenant_db_session)
    pol = Policy(name="org-a-only", effect="Allow", status="Active", type="Scope", scope_id=ctx["scope_org"].id, scope_instance_id=ctx["inst_a"].id)
    tenant_db_session.add(pol)
    tenant_db_session.commit()

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db_session

    monkeypatch.setattr(rbac, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1"))
    monkeypatch.setattr(rbac, "tenant_db", fake_tenant_db)
    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})

    with pytest.raises(HTTPException) as exc:
        rbac.delete_scope_instance(ctx["inst_a"].id, central=None, actor=admin)
    assert exc.value.status_code == 409


def test_verified_oauth_scopes_override_untrusted_request_context(tenant_db_session):
    ctx = _seed_two_orgs(tenant_db_session)
    user = User(subject="u-oauth", name="OAuth User", email="o@test", status="Active", type="Human")
    tenant_db_session.add(user)
    tenant_db_session.flush()
    tenant_db_session.add(UserRole(user_id=user.id, role_id=ctx["global_member_role"].id, assigned_by="admin", status="Active"))
    deny_pol = Policy(
        name="deny-export-scope",
        effect="Deny",
        status="Active",
        type="Policy",
        priority=10,
        unconditional=True,
        resource_id=ctx["res"].id,
        action_id=ctx["act_r"].id,
        oauth_scopes=["restricted:scope"],
    )
    tenant_db_session.add(deny_pol)
    tenant_db_session.commit()

    # Caller tries to hide the scope in request.context, but verified token has restricted:scope -> DENY!
    res = decisions.evaluate(
        tenant_db_session,
        DecisionRequest(appId="primary", principal="u-oauth", resource="projects", action="read", context={"oauth_scopes": []}),
        verified_oauth_scopes={"restricted:scope"},
    )
    assert res.decision == "DENY"


def test_revoke_user_succeeds_even_when_keycloak_down_and_invalidates_after_commit(tenant_db_session, monkeypatch):
    ctx = _seed_two_orgs(tenant_db_session)
    order: list[str] = []

    orig_commit = tenant_db_session.commit
    def tracked_commit():
        order.append("commit")
        orig_commit()

    monkeypatch.setattr(tenant_db_session, "commit", tracked_commit)
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda app_id: order.append("invalidate"))
    monkeypatch.setattr(provisioning, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1"))

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db_session

    monkeypatch.setattr(provisioning, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(provisioning, "get_settings", lambda: SimpleNamespace(is_on_premises=False, keycloak_admin_client_secret="secret"))

    class BrokenKC:
        def logout_user_sessions(self, subject):
            order.append("keycloak")
            raise RuntimeError("Keycloak down")

    monkeypatch.setattr(provisioning, "KeycloakAdminClient", BrokenKC)
    monkeypatch.setattr(provisioning, "dispatch_lifecycle_event", lambda *a, **kw: order.append("webhook"))

    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})
    resp = provisioning.revoke_user_access(
        ctx["target_a"].id,
        provisioning.RevokeAccessRequest(reason="compromised"),
        central=None,
        actor=admin,
    )
    assert resp["revoked"] is True
    assert resp["upstreamLogout"]["ok"] is False
    assert order.index("commit") < order.index("invalidate") < order.index("keycloak")
    tenant_db_session.refresh(ctx["target_a"])
    assert ctx["target_a"].access_revoked is True and ctx["target_a"].status == "Paused"


def test_scim_bool_string_reenable_no_email_merge_and_group_filter_remove_replace(tenant_db_session, monkeypatch):
    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db_session

    monkeypatch.setattr(scim, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1"))
    monkeypatch.setattr(scim, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(scim.cache, "invalidate_app", lambda app_id: None)
    actor = Principal(subject="scim:idp", email=None, client_id="idp", platform_admin=True, claims={"application_id": "app-1"})

    # Existing user with same email MUST NOT be merged by email.
    existing = User(subject="orig-sub", name="Orig", email="shared@test", status="Active", type="Human")
    tenant_db_session.add(existing)
    tenant_db_session.commit()

    created = scim.create_scim_user(
        {"externalId": "new-sub", "userName": "new-sub", "emails": [{"value": "shared@test"}], "active": "False"},
        central=None,
        actor=actor,
    )
    assert created["id"] != existing.id
    assert created["active"] is False

    # Re-enabling a SCIM-deactivated user restores active status!
    reenabled = scim.patch_scim_user(
        created["id"],
        scim.SCIMPatchOp(Operations=[{"op": "replace", "path": "active", "value": "true"}]),
        central=None,
        actor=actor,
    )
    assert reenabled["active"] is True

    # Group filter remove & replace
    u2 = scim.create_scim_user({"externalId": "u2-sub", "userName": "u2", "active": True}, central=None, actor=actor)
    grp = scim.create_scim_group({"displayName": "SCIM Team", "members": [{"value": created["id"]}, {"value": u2["id"]}]}, central=None, actor=actor)
    assert len(grp["members"]) == 2

    # Remove via RFC 7644 filter path
    after_remove = scim.patch_scim_group(
        grp["id"],
        scim.SCIMPatchOp(Operations=[{"op": "remove", "path": f'members[value eq "{created["id"]}"]'}]),
        central=None,
        actor=actor,
    )
    assert [m["value"] for m in after_remove["members"]] == [u2["id"]]

    # Replace members removes old members not listed
    after_replace = scim.patch_scim_group(
        grp["id"],
        scim.SCIMPatchOp(Operations=[{"op": "replace", "path": "members", "value": [{"value": created["id"]}]}]),
        central=None,
        actor=actor,
    )
    assert [m["value"] for m in after_replace["members"]] == [created["id"]]


def test_audit_records_are_append_only_and_default_retention_is_365_days(tenant_db_session, central_db_session):
    ev = AuditEvent(actor="a", action="test:op", target="t", result="Allowed", source="Test", category="RBAC")
    tenant_db_session.add(ev)
    tenant_db_session.commit()

    ev.result = "Denied"
    with pytest.raises(RuntimeError, match="append-only"):
        tenant_db_session.flush()
    tenant_db_session.rollback()

    tenant_db_session.delete(ev)
    with pytest.raises(RuntimeError, match="append-only"):
        tenant_db_session.flush()
    tenant_db_session.rollback()

    pev = PlatformAuditLog(actor_subject="a", action="idp:update", target="entra", result="Changed")
    central_db_session.add(pev)
    central_db_session.commit()
    central_db_session.delete(pev)
    with pytest.raises(RuntimeError, match="append-only"):
        central_db_session.flush()
    central_db_session.rollback()

    admin = Principal(subject="a", email=None, client_id=None, platform_admin=True, claims={})
    assert operations.get_platform_settings(central=central_db_session, actor=admin)["auditRetention"] == "365 days"


def test_service_account_token_accepted_by_decode_token(tenant_db_session, monkeypatch):
    import hashlib
    sa = ServiceAccount(
        name="SVC",
        client_id="svc-test",
        client_secret_hash=hashlib.sha256(b"s").hexdigest(),
        allowed_audiences=[get_settings().keycloak_audience],
        oauth_scopes=["decisions:check"],
        status="Active",
    )
    tenant_db_session.add(sa)
    tenant_db_session.commit()

    token, _ = mint_delegated_token(
        subject="svc-test",
        audience=get_settings().keycloak_audience,
        scopes=["decisions:check"],
        token_type="service-account-token",
        extra_claims={"service_account": True, "application_id": "app-1"},
    )

    @contextmanager
    def fake_central():
        yield None

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db_session

    monkeypatch.setattr("app.core.db.CentralSession", fake_central)
    monkeypatch.setattr("app.services.tenants.ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1"))
    monkeypatch.setattr("app.services.tenants.resolve_app_id", lambda app_id, central: app_id)
    monkeypatch.setattr("app.services.tenants.tenant_db", fake_tenant_db)

    principal = decode_token(token)
    assert principal.subject == "svc-test"
    assert principal.platform_admin is False
    assert principal.claims.get("service_account") is True


def test_infer_resource_from_path_specific_segment():
    assert infer_resource_from_path("/api/orgs/{org_id}/members/{member_id}") == "members"
    assert infer_resource_from_path("/api/orgs/{org_id}/connectors/{id}") == "connectors"
    assert infer_resource_from_path("/api/orgs/{org_id}/api-keys/{id}") == "api_keys"
    assert infer_resource_from_path("/v1/orders/{id}") == "orders"


def test_saml_metadata_only_keeps_signature_validation_enabled():
    rep, _, _ = IdentityBroker(admin=SimpleNamespace()).prepare_saml(
        alias="corp-saml",
        name="Corp SAML",
        config={"metadataUrl": "https://idp.example.com/metadata.xml"},
        status="Active",
    )
    assert rep["config"]["validateSignature"] == "true"


def test_incremental_sync_preserves_unchanged_group_members(tenant_db_session):
    u1 = User(subject="u-1", name="Alice", email="a@test", status="Active", type="Human", external_source="ldap")
    u2 = User(subject="u-2", name="Bob", email="b@test", status="Active", type="Human", external_source="ldap")
    g = Group(external_id="g-1", name="Eng", status="Active", type="Synced", external_source="ldap")
    tenant_db_session.add_all([u1, u2, g])
    tenant_db_session.flush()
    from app.models.tenant import UserIdentity
    tenant_db_session.add_all([
        UserIdentity(user_id=u1.id, provider_alias="ldap", external_id="u-1"),
        UserIdentity(user_id=u2.id, provider_alias="ldap", external_id="u-2"),
        UserGroup(user_id=u1.id, group_id=g.id),
        UserGroup(user_id=u2.id, group_id=g.id),
    ])
    tenant_db_session.commit()

    directory.sync_selected_groups(
        tenant_db_session,
        [{"id": "g-1", "name": "Eng"}],
        {"g-1": [{"id": "u-1", "name": "Alice", "email": "a@test", "enabled": True}]},
        source_name="ldap",
        preserve_missing_members=True,
    )
    tenant_db_session.commit()
    remaining = tenant_db_session.scalars(select(UserGroup.user_id).where(UserGroup.group_id == g.id)).all()
    assert set(remaining) == {u1.id, u2.id}


def test_gateway_blocks_untrusted_scope_header_without_path_or_claim(tenant_db_session, monkeypatch):
    ctx = _seed_two_orgs(tenant_db_session)
    from starlette.requests import Request

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db_session

    monkeypatch.setattr(access, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1", enforcement_mode="Enforced"))
    monkeypatch.setattr(access, "tenant_db", fake_tenant_db)

    req = Request({
        "type": "http",
        "method": "GET",
        "path": "/gateway/apisix/authorize",
        "headers": [
            (b"x-forwarded-method", b"GET"),
            (b"x-forwarded-uri", b"/api/projects"),
            (b"x-rbac-scope", b"org-a"),
        ],
        "client": ("127.0.0.1", 12345),
    })
    with pytest.raises(HTTPException) as exc:
        access.apisix_forward_auth(req, central=None, actor=ctx["actor"])
    assert exc.value.status_code == 403


def test_entra_test_connection_succeeds_without_organization_permission(monkeypatch):
    from app.services.directory_connectors import EntraIDConnector

    connector = EntraIDConnector(config={"tenantId": "test-tenant-id", "clientId": "client-123"}, client_secret="secret")
    monkeypatch.setattr(connector, "_get_token", lambda client: "fake-token")

    class FakeResp:
        def __init__(self, status_code, payload=None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self):
            return self._payload

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url, headers=None):
            if "/users" in url:
                return FakeResp(200, {"value": [{"id": "u-1"}]})
            if "/groups" in url:
                return FakeResp(200, {"value": [{"id": "g-1"}]})
            if "/organization" in url:
                return FakeResp(403)
            return FakeResp(404)

    monkeypatch.setattr("app.services.directory_connectors._client", lambda verify_tls=True: FakeClient())
    result = connector.test_connection()
    assert result["success"] is True
    assert "skipped" in result["message"].lower()


def test_entra_synced_user_correlates_by_oid_not_pairwise_sub(tenant_db_session):
    from app.services.identity_correlation import find_correlated_user, link_verified_identity

    ctx = _seed_two_orgs(tenant_db_session)
    entra_oid = "11111111-2222-3333-4444-555555555555"
    pairwise_sub = "pairwise-sub-for-separate-sso-app"
    entra_iss = "https://login.microsoftonline.com/test-tenant/v2.0"

    synced_user = User(subject=entra_oid, name="Entra Test User", email="entra@test", status="Active", type="Human", external_source="entra_id")
    tenant_db_session.add(synced_user)
    tenant_db_session.flush()
    link_verified_identity(tenant_db_session, synced_user, provider_alias="entra_id", tenant_id="test-tenant", external_id=entra_oid)
    tenant_db_session.add(UserRole(user_id=synced_user.id, role_id=ctx["global_member_role"].id, assigned_by="admin", status="Active"))
    tenant_db_session.commit()

    # Login correlation finds the SAME synced user via oid even though sub differs!
    found = find_correlated_user(
        tenant_db_session,
        subject=pairwise_sub,
        issuer=entra_iss,
        external_id=entra_oid,
        provider_alias="entra_id",
    )
    assert found is not None and found.id == synced_user.id

    # Decision evaluation resolves the synced user via verified_external_id (oid) and allows access!
    res = decisions.evaluate(
        tenant_db_session,
        DecisionRequest(appId="primary", principal=pairwise_sub, resource="projects", action="read"),
        verified_issuer=entra_iss,
        verified_external_id=entra_oid,
    )
    assert res.decision == "ALLOW"


def test_http_routes_enforce_org_a_admin_vs_org_b_member(tenant_db_session, central_db_session, monkeypatch):
    """Real FastAPI TestClient HTTP route tests proving every write route passes the right target scope."""
    from app.core.db import get_central_db
    from app.core.security import current_principal
    from app.main import app as fastapi_app

    ctx = _seed_two_orgs(tenant_db_session)
    actor = ctx["actor"]
    fake_app = SimpleNamespace(id="app-1", slug="primary-app", name="Primary App", enforcement_mode="Enforced")

    # Seed one existing policy in org B so delete test exercises the org B boundary.
    pol_b = Policy(name="org-b-pol", effect="Allow", status="Active", type="Scope", scope_id=ctx["scope_org"].id, scope_instance_id=ctx["inst_b"].id)
    tenant_db_session.add(pol_b)
    tenant_db_session.commit()

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db_session

    monkeypatch.setattr("app.services.tenants.ensure_primary_application", lambda central, subject=None: fake_app)
    monkeypatch.setattr("app.services.tenants.tenant_db", fake_tenant_db)
    monkeypatch.setattr(rbac, "ensure_primary_application", lambda central, subject=None: fake_app)
    monkeypatch.setattr(rbac, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(provisioning, "ensure_primary_application", lambda central, subject=None: fake_app)
    monkeypatch.setattr(provisioning, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(catalog, "resolve_app_id", lambda app_id, central: fake_app.id)
    monkeypatch.setattr(catalog, "tenant_db", fake_tenant_db)
    monkeypatch.setattr("app.core.db.CentralSession", lambda: _DummyCM(central_db_session))
    monkeypatch.setattr("app.core.security._is_platform_admin_in_db", lambda subject, issuer=None: False)
    monkeypatch.setattr(rbac.cache, "invalidate_app", lambda app_id: None)
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda app_id: None)
    monkeypatch.setattr(catalog.cache, "invalidate_app", lambda app_id: None)

    class _DummyCM:
        def __init__(self, s):
            self._s = s
        def __enter__(self):
            return self._s
        def __exit__(self, *args):
            pass

    bound_actor = Principal(
        subject=actor.subject,
        email=actor.email,
        client_id=actor.client_id,
        platform_admin=actor.platform_admin,
        claims={**(actor.claims or {}), "application_id": fake_app.id},
    )
    fastapi_app.dependency_overrides[current_principal] = lambda: bound_actor
    fastapi_app.dependency_overrides[get_central_db] = lambda: central_db_session
    client = TestClient(fastapi_app, headers={"X-Nexyom-App-Id": fake_app.id})
    try:
        # 1. Assignments: allowed in org A, forbidden in org B and globally.
        r_ok = client.post("/api/v1/assignments/users", json={"userId": ctx["target_a"].id, "roleId": ctx["admin_role"].id, "scopeInstanceId": ctx["inst_a"].id})
        assert r_ok.status_code == 201, r_ok.text
        r_b = client.post("/api/v1/assignments/users", json={"userId": ctx["target_b"].id, "roleId": ctx["admin_role"].id, "scopeInstanceId": ctx["inst_b"].id})
        assert r_b.status_code == 403, r_b.text
        r_g = client.post("/api/v1/assignments/users", json={"userId": ctx["target_a"].id, "roleId": ctx["global_member_role"].id, "scopeInstanceId": None})
        assert r_g.status_code == 403, r_g.text

        # 2. Scope policy create/delete: allowed in org A, forbidden in org B.
        rp_ok = client.post(f"/api/v1/scopes/{ctx['scope_org'].id}/policies", json={"name": "allow-a", "effect": "Allow", "scopeInstanceId": ctx["inst_a"].id})
        assert rp_ok.status_code == 201, rp_ok.text
        rp_b = client.post(f"/api/v1/scopes/{ctx['scope_org'].id}/policies", json={"name": "allow-b", "effect": "Allow", "scopeInstanceId": ctx["inst_b"].id})
        assert rp_b.status_code == 403, rp_b.text
        rd_b = client.delete(f"/api/v1/scopes/{ctx['scope_org'].id}/policies/{pol_b.id}")
        assert rd_b.status_code == 403, rd_b.text

        # 3. Role settings edit (global): forbidden for org A admin.
        rr = client.put(f"/api/v1/roles/{ctx['member_role'].id}/settings", json={"description": "hijacked"})
        assert rr.status_code == 403, rr.text

        # 4. Revoke / restore user: allowed for org A user, forbidden for org B user.
        rv_ok = client.post(f"/api/v1/users/{ctx['target_a'].id}/revoke-access", json={"reason": "test"})
        assert rv_ok.status_code == 200, rv_ok.text
        rst_ok = client.post(f"/api/v1/users/{ctx['target_a'].id}/restore-access")
        assert rst_ok.status_code == 200, rst_ok.text
        rv_b = client.post(f"/api/v1/users/{ctx['target_b'].id}/revoke-access", json={"reason": "test"})
        assert rv_b.status_code == 403, rv_b.text
        rst_b = client.post(f"/api/v1/users/{ctx['target_b'].id}/restore-access")
        assert rst_b.status_code == 403, rst_b.text

        # 5. /records/users and /records/policies enforce org boundaries.
        rec_u = client.patch(f"/api/v1/records/users/{ctx['target_b'].id}?appId=app-1", json={"config": {"owner": ctx["admin_role"].name}})
        assert rec_u.status_code == 403, rec_u.text
        rec_pb = client.post("/api/v1/records/policies", json={
            "appId": "app-1",
            "name": "rec-pol-b",
            "type": "Unconditional",
            "status": "Active",
            "config": {"effect": "Allow", "unconditional": "true", "scopeInstance": "org-b"},
        })
        assert rec_pb.status_code == 403, rec_pb.text
        rec_pg = client.post("/api/v1/records/policies", json={
            "appId": "app-1",
            "name": "rec-pol-global",
            "type": "Unconditional",
            "status": "Active",
            "config": {"effect": "Allow", "unconditional": "true"},
        })
        assert rec_pg.status_code == 403, rec_pg.text
        rec_pa = client.post("/api/v1/records/policies", json={
            "appId": "app-1",
            "name": "rec-pol-a",
            "type": "Unconditional",
            "status": "Active",
            "config": {"effect": "Allow", "unconditional": "true", "scopeInstance": "org-a"},
        })
        assert rec_pa.status_code == 201, rec_pa.text
    finally:
        fastapi_app.dependency_overrides.pop(current_principal, None)
        fastapi_app.dependency_overrides.pop(get_central_db, None)


def test_gateway_rejects_scope_header_even_when_matching_caller_token_claim(tenant_db_session, monkeypatch):
    from starlette.requests import Request

    ctx = _seed_two_orgs(tenant_db_session)
    # Caller HAS org-a in their own token claim, yet URL /api/projects has no scope -> still MUST be rejected!
    actor_with_claim = Principal(
        subject="actor-ab",
        email="ab@test",
        client_id=None,
        platform_admin=False,
        claims={"org_id": "org-a"},
        tenant_id="org-a",
    )

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db_session

    monkeypatch.setattr(access, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1", enforcement_mode="Enforced"))
    monkeypatch.setattr(access, "tenant_db", fake_tenant_db)

    req = Request({
        "type": "http",
        "method": "GET",
        "path": "/gateway/apisix/authorize",
        "headers": [
            (b"x-forwarded-method", b"GET"),
            (b"x-forwarded-uri", b"/api/projects"),
            (b"x-rbac-scope", b"org-a"),
        ],
        "client": ("127.0.0.1", 12345),
    })
    with pytest.raises(HTTPException) as exc:
        access.apisix_forward_auth(req, central=None, actor=actor_with_claim)
    assert exc.value.status_code == 403


def test_revoke_user_retries_keycloak_and_audits_failure(tenant_db_session, monkeypatch):
    ctx = _seed_two_orgs(tenant_db_session)
    attempts = 0

    class FailingKC:
        def logout_user_sessions(self, subject):
            nonlocal attempts
            attempts += 1
            raise RuntimeError("KC timeout")

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db_session

    monkeypatch.setattr(provisioning, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1"))
    monkeypatch.setattr(provisioning, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(provisioning, "get_settings", lambda: SimpleNamespace(is_on_premises=False, keycloak_admin_client_secret="secret"))
    monkeypatch.setattr(provisioning, "KeycloakAdminClient", FailingKC)
    monkeypatch.setattr(provisioning, "dispatch_lifecycle_event", lambda *a, **kw: None)
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda app_id: None)

    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})
    resp = provisioning.revoke_user_access(ctx["target_a"].id, provisioning.RevokeAccessRequest(reason="compromised"), central=None, actor=admin)
    assert resp["revoked"] is True
    assert attempts == 3
    assert resp["upstreamLogout"]["attempts"] == 3
    failed_audit = tenant_db_session.scalar(select(AuditEvent).where(AuditEvent.action == "user:upstream-logout-failed"))
    assert failed_audit is not None


def test_stored_90_day_retention_upgraded_and_enforced(central_db_session):
    from app.api.schemas import SettingsWrite
    from app.models.central import PlatformSetting

    central_db_session.add(PlatformSetting(key="platform", value={"organization": "Nexyom", "region": "US East", "defaultDecision": "Deny", "sessionMinutes": 60, "syncFrequency": "Hourly", "emailAlerts": True, "auditRetention": "90 days"}))
    central_db_session.commit()

    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})
    assert operations.get_platform_settings(central=central_db_session, actor=admin)["auditRetention"] == "365 days"

    with pytest.raises(HTTPException) as exc:
        operations.update_platform_settings(
            SettingsWrite(organization="Nexyom", region="US East", defaultDecision="Deny", sessionMinutes=60, syncFrequency="Hourly", emailAlerts=True, auditRetention="90 days"),
            central=central_db_session,
            actor=admin,
        )
    assert exc.value.status_code == 422


def test_directory_record_sync_invalidates_cache_after_commit(tenant_db_session, monkeypatch):
    order: list[str] = []
    orig_commit = tenant_db_session.commit
    monkeypatch.setattr(tenant_db_session, "commit", lambda: (order.append("commit"), orig_commit()))
    monkeypatch.setattr(directory.cache, "invalidate_app", lambda app_id: order.append("invalidate"))
    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})

    directory.record_sync(tenant_db_session, admin, "app-1", 1, 2, "directory:sync")
    assert order == ["commit", "invalidate"]
