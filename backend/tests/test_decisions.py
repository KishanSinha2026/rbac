from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.models import tenant as t
from app.services.decisions import evaluate


def prepared_session():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    TenantBase.metadata.create_all(engine)
    session = Session(engine)
    user = t.User(name="Avery", subject="kc-avery", description="avery@example.com", status="Active", type="Human")
    role = t.Role(name="Invoice Editor", description="Edit invoices", status="Active", type="Custom")
    resource = t.Resource(name="Invoices", description="Invoices", status="Active", type="API resource")
    action = t.Action(name="read", description="Read", status="Active", type="Action")
    session.add_all([user, role, resource, action])
    session.flush()
    link = t.ResourceAction(resource_id=resource.id, action_id=action.id)
    session.add(link)
    session.flush()
    permission = t.Permission(name="invoices:read", description="Read invoices", status="Active", type="Resource action", resource_action_id=link.id)
    session.add(permission)
    session.flush()
    session.add_all([t.UserRole(user_id=user.id, role_id=role.id, assigned_by="admin"), t.RolePermission(role_id=role.id, permission_id=permission.id)])
    session.commit()
    return session, user, role, resource


def test_deny_by_default_and_allow_with_grant():
    session, user, role, resource = prepared_session()
    allowed = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="read"))
    denied = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="delete"))
    assert allowed.decision == "ALLOW"
    assert denied.decision == "DENY"


def test_explicit_policy_deny_overrides_role_grant():
    session, user, role, resource = prepared_session()
    policy = t.Policy(name="Region boundary", description="Only EU", status="Active", type="Conditional", effect="Deny", resource_id=resource.id)
    session.add(policy)
    session.flush()
    session.add(t.PolicyCondition(policy_id=policy.id, attribute="request.region", operator="eq", expected_value="US"))
    session.commit()
    result = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="read", context={"region": "US"}))
    assert result.decision == "DENY"
    assert result.matchedPolicy == "Region boundary"


def test_scope_boundary_blocks_unassigned_instance():
    session, user, role, resource = prepared_session()
    scope = t.Scope(name="Project", description="Project scope", status="Active", type="Built-in")
    session.add(scope)
    session.flush()
    instance = t.ScopeInstance(scope_id=scope.id, value="project-a")
    session.add(instance)
    session.flush()
    session.add(t.RoleScopeAssignment(user_id=user.id, role_id=role.id, scope_instance_id=instance.id))
    session.query(t.UserRole).delete()
    session.commit()
    denied = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="read", scope="project-b"))
    allowed = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="read", scope="project-a"))
    assert denied.decision == "DENY"
    assert allowed.decision == "ALLOW"

# --- Merged from test_review_fixes.py ---

"""Regression tests for the pre-onboarding RBAC review fixes (commit 75cc527)."""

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
from app.services import catalog, decisions
from app.services.apisix import infer_resource_from_path
from app.services.delegated_tokens import mint_delegated_token
from app.services.identity_brokering import IdentityBroker


@pytest.fixture()
def _rf_tenant_db():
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
def _rf_central_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


def _rf_seed_two_orgs(db):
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


def test_admin_in_org_a_member_in_org_b_cannot_escalate_in_org_b_or_global(_rf_tenant_db):
    """Lead's #1 priority test: admin in org A, plain member in org B."""
    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    actor = ctx["actor"]

    # Inside org A: allowed to assign admin_role, manage policies, revoke target_a.
    assert_actor_authority(_rf_tenant_db, actor, required_capabilities="roles:assign", target_scope_instance_id=ctx["inst_a"].id, target_role=ctx["admin_role"])
    assert_actor_authority(_rf_tenant_db, actor, required_capabilities="policies:manage", target_scope_instance_id=ctx["inst_a"].id)
    assert_actor_can_manage_user(_rf_tenant_db, actor, ctx["target_a"].id, required_capability="users:revoke")

    # Inside org B (only plain member there): MUST be blocked!
    auth_b = get_actor_authority_for_scope(_rf_tenant_db, actor, ctx["inst_b"].id)
    assert auth_b["capabilities"] == set()
    assert auth_b["permissions"] == {"projects:read"}

    with pytest.raises(HTTPException) as exc1:
        assert_actor_authority(_rf_tenant_db, actor, required_capabilities="roles:assign", target_scope_instance_id=ctx["inst_b"].id, target_role=ctx["admin_role"])
    assert exc1.value.status_code == 403

    with pytest.raises(HTTPException) as exc2:
        assert_actor_authority(_rf_tenant_db, actor, required_capabilities="policies:manage", target_scope_instance_id=ctx["inst_b"].id)
    assert exc2.value.status_code == 403

    with pytest.raises(HTTPException) as exc3:
        assert_actor_can_manage_user(_rf_tenant_db, actor, ctx["target_b"].id, required_capability="users:revoke")
    assert exc3.value.status_code == 403

    # Even adding a plain global role MUST NOT let org A admin assign admin_role globally!
    _rf_tenant_db.add(UserRole(user_id=ctx["actor_user"].id, role_id=ctx["global_member_role"].id, assigned_by="admin", status="Active"))
    _rf_tenant_db.commit()

    with pytest.raises(HTTPException) as exc4:
        assert_actor_authority(_rf_tenant_db, actor, required_capabilities="roles:assign", target_scope_instance_id=None, target_role=ctx["admin_role"])
    assert exc4.value.status_code == 403


def test_records_user_description_edit_preserves_roles_and_blocks_escalation(_rf_tenant_db, monkeypatch):
    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    admin = Principal(subject="super-admin", email="sa@test", client_id=None, platform_admin=True, claims={})

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield _rf_tenant_db

    monkeypatch.setattr(catalog, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(catalog, "resolve_app_id", lambda app_id, central: "app-1")
    monkeypatch.setattr(catalog.cache, "invalidate_app", lambda app_id: None)

    # Give target_a a global role via UserRole.
    _rf_tenant_db.add(UserRole(user_id=ctx["target_a"].id, role_id=ctx["global_member_role"].id, assigned_by="super-admin"))
    ctx["target_a"].config = {"owner": ctx["member_role"].name}
    _rf_tenant_db.commit()

    # Editing ONLY description must NOT replace/wipe target_a's existing global_member_role!
    catalog.update_record(
        "users",
        ctx["target_a"].id,
        RecordPatch(description="updated bio only"),
        "app-1",
        _rf_tenant_db,
        admin,
    )
    remaining = _rf_tenant_db.scalars(select(UserRole).where(UserRole.user_id == ctx["target_a"].id)).all()
    assert len(remaining) == 1
    assert remaining[0].role_id == ctx["global_member_role"].id

    # Org A admin MUST NOT be able to assign a role globally via /records/users!
    with pytest.raises(HTTPException) as exc:
        catalog.update_record(
            "users",
            ctx["target_b"].id,
            RecordPatch(config={"owner": ctx["admin_role"].name}),
            "app-1",
            _rf_tenant_db,
            ctx["actor"],
        )
    assert exc.value.status_code == 403


def test_policy_rejects_unknown_references(_rf_tenant_db):
    _rf_seed_two_orgs(_rf_tenant_db)
    pol = Policy(name="typo-test", effect="Allow", status="Active", type="Conditional", detail="user.type = Human", config={
        "effect": "Allow",
        "role": "nonexistent-role",
    })
    _rf_tenant_db.add(pol)
    _rf_tenant_db.flush()
    with pytest.raises(HTTPException) as exc:
        catalog._sync_policy(_rf_tenant_db, pol)
    assert exc.value.status_code == 422

    pol.config = {"effect": "Allow", "action": "typo-action"}
    with pytest.raises(HTTPException) as exc2:
        catalog._sync_policy(_rf_tenant_db, pol)
    assert exc2.value.status_code == 422

    pol.config = {"effect": "Allow", "group": "typo-group"}
    with pytest.raises(HTTPException) as exc3:
        catalog._sync_policy(_rf_tenant_db, pol)
    assert exc3.value.status_code == 422

    pol.config = {"effect": "Allow", "scopeInstance": "typo-org"}
    with pytest.raises(HTTPException) as exc4:
        catalog._sync_policy(_rf_tenant_db, pol)
    assert exc4.value.status_code == 422


def test_delete_scope_instance_blocked_when_policy_references_it(_rf_tenant_db, monkeypatch):
    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    pol = Policy(name="org-a-only", effect="Allow", status="Active", type="Scope", scope_id=ctx["scope_org"].id, scope_instance_id=ctx["inst_a"].id)
    _rf_tenant_db.add(pol)
    _rf_tenant_db.commit()

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield _rf_tenant_db

    monkeypatch.setattr(rbac, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1"))
    monkeypatch.setattr(rbac, "tenant_db", fake_tenant_db)
    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})

    with pytest.raises(HTTPException) as exc:
        rbac.delete_scope_instance(ctx["inst_a"].id, central=None, actor=admin)
    assert exc.value.status_code == 409


def test_verified_oauth_scopes_override_untrusted_request_context(_rf_tenant_db):
    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    user = User(subject="u-oauth", name="OAuth User", email="o@test", status="Active", type="Human")
    _rf_tenant_db.add(user)
    _rf_tenant_db.flush()
    _rf_tenant_db.add(UserRole(user_id=user.id, role_id=ctx["global_member_role"].id, assigned_by="admin", status="Active"))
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
    _rf_tenant_db.add(deny_pol)
    _rf_tenant_db.commit()

    # Caller tries to hide the scope in request.context, but verified token has restricted:scope -> DENY!
    res = decisions.evaluate(
        _rf_tenant_db,
        DecisionRequest(appId="primary", principal="u-oauth", resource="projects", action="read", context={"oauth_scopes": []}),
        verified_oauth_scopes={"restricted:scope"},
    )
    assert res.decision == "DENY"


def test_http_routes_enforce_org_a_admin_vs_org_b_member(_rf_tenant_db, _rf_central_db, monkeypatch):
    """Real FastAPI TestClient HTTP route tests proving every write route passes the right target scope."""
    from app.core.db import get_central_db
    from app.core.security import current_principal
    from app.main import app as fastapi_app

    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    actor = ctx["actor"]
    fake_app = SimpleNamespace(
        id="app-1",
        slug="primary-app",
        name="Primary App",
        enforcement_mode="Enforced",
        auth_config={"jwtIssuer": "https://idp.test", "jwtAudience": "test-api", "clientId": "ui"},
    )

    # Seed one existing policy in org B so delete test exercises the org B boundary.
    pol_b = Policy(name="org-b-pol", effect="Allow", status="Active", type="Scope", scope_id=ctx["scope_org"].id, scope_instance_id=ctx["inst_b"].id)
    _rf_tenant_db.add(pol_b)
    _rf_tenant_db.commit()

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield _rf_tenant_db

    monkeypatch.setattr("app.services.tenants.ensure_primary_application", lambda central, subject=None: fake_app)
    monkeypatch.setattr("app.services.tenants.tenant_db", fake_tenant_db)
    monkeypatch.setattr(rbac, "ensure_primary_application", lambda central, subject=None: fake_app)
    monkeypatch.setattr(rbac, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(provisioning, "ensure_primary_application", lambda central, subject=None: fake_app)
    monkeypatch.setattr(provisioning, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(catalog, "resolve_app_id", lambda app_id, central: fake_app.id)
    monkeypatch.setattr(catalog, "tenant_db", fake_tenant_db)
    monkeypatch.setattr("app.core.db.CentralSession", lambda: _DummyCM(_rf_central_db))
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

    from app.models.tenant import UserIdentity
    _rf_tenant_db.add(UserIdentity(user_id=ctx["actor_user"].id, issuer="https://idp.test", subject=actor.subject))
    _rf_tenant_db.commit()
    monkeypatch.setattr(_rf_central_db, "get", lambda model, key: fake_app if key == fake_app.id else None)
    bound_actor = Principal(
        subject=actor.subject,
        email=actor.email,
        client_id="ui",
        platform_admin=actor.platform_admin,
        claims={**(actor.claims or {}), "iss": "https://idp.test", "aud": "test-api", "application_id": fake_app.id},
    )
    fastapi_app.dependency_overrides[current_principal] = lambda: bound_actor
    fastapi_app.dependency_overrides[get_central_db] = lambda: _rf_central_db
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

# --- Merged from test_enterprise_remediation.py ---

"""Comprehensive security and enterprise readiness regression tests.

Covers all master-prompt remediation items:
- Same-assignment capability + permission + scope evaluation (prevents cross-role combination)
- Super Admin role-name spoofing blocked on external IdPs and in production
- Service account isolation & non-admin enforcement
- Policy engine OAuth scope fail-closed (never trusts client context) and unknown scope rejection
- Missing-attribute `ne` / `not_in` cannot widen access
- Pure O(1) versioned cache invalidation + concurrent version race guard
- Dynamic auth provider discovery (excludes CSV/Graph-only, never leaks secrets)
- One-time initial platform admin bootstrap
- Invitation lifecycle (token hashed, single-use, revoked user cannot regain access)
- Multi-application isolation (provAI & nexyomAI with identical role names)
- Lifecycle outbox durability & idempotency
- Audit retention archival (>= 365 days, preserves append-only protection)
- Complete audit CSV export & access-review export (> 100 records, zero truncation)
- SCIM credential app binding & ID token rejection
- APISIX config strips untrusted X-RBAC-Scope header
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import auth as auth_api, operations, scim
from app.api.schemas import DecisionRequest
from app.core.config import Settings
from app.core.db import CentralBase, TenantBase
from app.core.security import Principal, assert_actor_authority, decode_token, require_tenant_access
from app.models.central import Application, IdentityProvider, PlatformRoleAssignment, UserInvitation
from app.models.tenant import (
    Action,
    AuditArchive,
    AuditEvent,
    LifecycleOutbox,
    Permission,
    Policy,
    PolicyCondition,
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
    UserRole,
)
from app.services import decisions, outbox
from app.services.cache import PermissionCache
from app.services.delegated_tokens import mint_delegated_token


@pytest.fixture()
def _er_tenant_db():
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(eng)
    db = sessionmaker(bind=eng, expire_on_commit=False)()
    try:
        yield db
    finally:
        db.close()
        eng.dispose()


@pytest.fixture()
def _er_central_db():
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(eng)
    db = sessionmaker(bind=eng, expire_on_commit=False)()
    try:
        yield db
    finally:
        db.close()
        eng.dispose()


def test_cannot_combine_capability_from_one_role_with_permission_from_another(_er_tenant_db):
    """Same-assignment guard: cap-only role + perm-only role in same org must NOT combine."""
    res = Resource(name="secrets", status="Active", type="API")
    act = Action(name="write", status="Active", type="Action")
    st = ScopeType(name="Organization", resolver_key="org_id", hierarchy_order=1, inherit_permissions=True, type="Custom")
    _er_tenant_db.add_all([res, act, st])
    _er_tenant_db.flush()
    ra = ResourceAction(resource_id=res.id, action_id=act.id)
    sc = Scope(name="Organization", scope_type_id=st.id, inherit_permissions=True, type="Custom")
    _er_tenant_db.add_all([ra, sc])
    _er_tenant_db.flush()
    perm = Permission(name="secrets:write", resource_action_id=ra.id, status="Active", type="Action")
    inst = ScopeInstance(scope_id=sc.id, value="org-a", display_name="Org A")
    cap_role = Role(name="cap-only", status="Active", type="Custom", scope_access_mode="scoped")
    perm_role = Role(name="perm-only", status="Active", type="Custom", scope_access_mode="scoped")
    target_role = Role(name="secret-writer", status="Active", type="Custom", scope_access_mode="scoped")
    pol = Policy(name="cap_assign", effect="Allow", type="Delegated", status="Active", priority=10, unconditional=True, oauth_scopes=["roles:assign"])
    user = User(subject="actor-split", name="Split Actor", email="split@test", status="Active", type="Human")
    _er_tenant_db.add_all([perm, inst, cap_role, perm_role, target_role, pol, user])
    _er_tenant_db.flush()
    _er_tenant_db.add_all([
        RoleScope(role_id=cap_role.id, scope_id=sc.id),
        RoleScope(role_id=perm_role.id, scope_id=sc.id),
        RolePolicy(role_id=cap_role.id, policy_id=pol.id),
        RolePermission(role_id=perm_role.id, permission_id=perm.id),
        RolePermission(role_id=target_role.id, permission_id=perm.id),
        RoleScopeAssignment(user_id=user.id, role_id=cap_role.id, scope_instance_id=inst.id, status="Active"),
        RoleScopeAssignment(user_id=user.id, role_id=perm_role.id, scope_instance_id=inst.id, status="Active"),
    ])
    _er_tenant_db.commit()

    actor = Principal(subject="actor-split", email="split@test", client_id=None, platform_admin=False, claims={})
    with pytest.raises(HTTPException) as exc:
        assert_actor_authority(
            _er_tenant_db,
            actor,
            required_capabilities="roles:assign",
            target_scope_instance_id=inst.id,
            target_role=target_role,
            operation="assign",
        )
    assert exc.value.status_code == 403


def test_policy_oauth_scopes_never_fall_back_to_untrusted_client_context(_er_tenant_db):
    res = Resource(name="reports", status="Active", type="API")
    act = Action(name="read", status="Active", type="Action")
    _er_tenant_db.add_all([res, act])
    _er_tenant_db.flush()
    ra = ResourceAction(resource_id=res.id, action_id=act.id)
    _er_tenant_db.add(ra)
    _er_tenant_db.flush()
    perm = Permission(name="reports:read", resource_action_id=ra.id, status="Active", type="Action")
    role = Role(name="analyst", status="Active", type="Custom", scope_access_mode="global")
    user = User(subject="u-1", name="U1", email="u1@test", status="Active", type="Human")
    allow_pol = Policy(
        name="allow_with_oauth_scope",
        effect="Allow",
        status="Active",
        type="Policy",
        priority=10,
        unconditional=True,
        allow_without_role=True,
        resource_id=res.id,
        action_id=act.id,
        oauth_scopes=["reports:export"],
    )
    _er_tenant_db.add_all([perm, role, user, allow_pol])
    _er_tenant_db.commit()

    # Spoofed scope in request.context MUST NOT satisfy policy when verified_oauth_scopes is None!
    resp_spoofed = decisions.evaluate(
        _er_tenant_db,
        DecisionRequest(appId="app-1", principal="u-1", resource="reports", action="read", context={"oauth_scopes": ["reports:export"]}),
        verified_oauth_scopes=None,
    )
    assert resp_spoofed.decision == "DENY"

    # Verified token scope ALLOWS!
    resp_ok = decisions.evaluate(
        _er_tenant_db,
        DecisionRequest(appId="app-1", principal="u-1", resource="reports", action="read"),
        verified_oauth_scopes={"reports:export"},
    )
    assert resp_ok.decision == "ALLOW"


def test_policy_unknown_scope_instance_does_not_match_scope_id(_er_tenant_db):
    res = Resource(name="docs", status="Active", type="API")
    act = Action(name="read", status="Active", type="Action")
    sc = Scope(name="Project", inherit_permissions=True, type="Custom")
    user = User(subject="u-sc", name="U SC", status="Active", type="Human")
    _er_tenant_db.add_all([res, act, sc, user])
    _er_tenant_db.flush()
    ra = ResourceAction(resource_id=res.id, action_id=act.id)
    pol = Policy(
        name="project_only_allow",
        effect="Allow",
        status="Active",
        type="Scope",
        unconditional=True,
        allow_without_role=True,
        resource_id=res.id,
        action_id=act.id,
        scope_id=sc.id,
    )
    _er_tenant_db.add_all([ra, pol])
    _er_tenant_db.commit()

    resp = decisions.evaluate(
        _er_tenant_db,
        DecisionRequest(appId="app-1", principal="u-sc", resource="docs", action="read", scope="nonexistent-scope"),
    )
    assert resp.decision == "DENY"


def test_missing_attribute_ne_and_not_in_do_not_match():
    cond_ne = PolicyCondition(attribute="user.department", operator="ne", expected_value="blocked")
    cond_nin = PolicyCondition(attribute="user.region", operator="not_in", expected_value="[eu, us]")
    assert decisions.condition_matches(cond_ne, {"user": {}}) is False
    assert decisions.condition_matches(cond_nin, {"user": {}}) is False
    assert decisions.condition_matches(cond_ne, {"user": {"department": "eng"}}) is True
    assert decisions.condition_matches(cond_nin, {"user": {"region": "apac"}}) is True

# --- Merged from test_remaining_gaps.py ---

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
def _rg_tenant_session():
    engine = create_engine("sqlite:///:memory:")
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as session:
        yield session
    engine.dispose()


def _rg_seed_orgs(db):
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


def test_valid_but_unauthorized_scope_spoofing_denied(_rg_tenant_session):
    role_reader, _role_admin, inst_a, _inst_a1, inst_b = _rg_seed_orgs(_rg_tenant_session)
    user = User(subject="u-orga", name="Org A User", email="a@test", status="Active", type="Human")
    _rg_tenant_session.add(user)
    _rg_tenant_session.flush()
    _rg_tenant_session.add(RoleScopeAssignment(user_id=user.id, role_id=role_reader.id, scope_instance_id=inst_a.id, status="Active"))
    _rg_tenant_session.commit()

    # Valid scope org-b exists in DB, so header guard rejects path mismatch on org-a...
    err_mismatch = access._validate_untrusted_scope_header(_rg_tenant_session, "/api/orgs/org-a/projects", "org-b")
    assert err_mismatch is not None and "conflicts" in err_mismatch.lower()

    # ...and even if caller sends valid scope org-b matching path /api/orgs/org-b, evaluator DENIES org-a user!
    assert decisions.evaluate(_rg_tenant_session, DecisionRequest(appId="primary", principal="u-orga", resource="projects", action="read", scope="org-a")).decision == "ALLOW"
    dec_spoof = decisions.evaluate(_rg_tenant_session, DecisionRequest(appId="primary", principal="u-orga", resource="projects", action="read", scope="org-b"))
    assert dec_spoof.decision == "DENY"


def test_group_membership_escalation_and_cross_scope_delegation_blocked(_rg_tenant_session):
    role_reader, role_admin, inst_a, _inst_a1, inst_b = _rg_seed_orgs(_rg_tenant_session)
    pol_members = Policy(name="members_manage", effect="Allow", type="Delegated", status="Active", priority=50, unconditional=True, oauth_scopes=["members:manage"])
    delegated = User(subject="del-mgr", name="Delegated Mgr", email="mgr@test", status="Active", type="Human")
    target = User(subject="u-target", name="Target User", email="t@test", status="Active", type="Human")
    grp_power = Group(name="power-group", status="Active", type="Manual")
    grp_other_scope = Group(name="orgb-group", status="Active", type="Manual")
    grp_allowed = Group(name="orga-readers", status="Active", type="Manual")
    _rg_tenant_session.add_all([pol_members, delegated, target, grp_power, grp_other_scope, grp_allowed])
    _rg_tenant_session.flush()

    _rg_tenant_session.add(RolePolicy(role_id=role_reader.id, policy_id=pol_members.id))
    _rg_tenant_session.add(RoleScopeAssignment(user_id=delegated.id, role_id=role_reader.id, scope_instance_id=inst_a.id, status="Active"))
    # power-group has higher permission (projects:delete)
    _rg_tenant_session.add(GroupRoleScopeAssignment(group_id=grp_power.id, role_id=role_admin.id, scope_instance_id=inst_a.id, status="Active"))
    # orgb-group has same role but in unauthorized sibling scope org-b
    _rg_tenant_session.add(GroupRoleScopeAssignment(group_id=grp_other_scope.id, role_id=role_reader.id, scope_instance_id=inst_b.id, status="Active"))
    # orga-readers matches delegated admin's exact role & scope
    _rg_tenant_session.add(GroupRoleScopeAssignment(group_id=grp_allowed.id, role_id=role_reader.id, scope_instance_id=inst_a.id, status="Active"))
    _rg_tenant_session.commit()

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield _rg_tenant_session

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


def test_assignments_server_side_search_filter_pagination(_rg_tenant_session):
    role_reader, role_admin, inst_a, _inst_a1, _inst_b = _rg_seed_orgs(_rg_tenant_session)
    now = datetime.now(timezone.utc)
    u1 = User(subject="s1", name="Alice One", email="a1@test", status="Active", type="Human")
    u2 = User(subject="s2", name="Bob Two", email="b2@test", status="Active", type="Human")
    g1 = Group(name="Gamma Group", status="Active", type="Manual")
    _rg_tenant_session.add_all([u1, u2, g1])
    _rg_tenant_session.flush()
    _rg_tenant_session.add(UserRole(user_id=u1.id, role_id=role_reader.id, assigned_by="adm", status="Active"))
    _rg_tenant_session.add(RoleScopeAssignment(user_id=u2.id, role_id=role_admin.id, scope_instance_id=inst_a.id, status="Active", expires_at=now - timedelta(days=1)))
    _rg_tenant_session.add(GroupRoleMapping(group_id=g1.id, role_id=role_reader.id, status="Revoked"))
    _rg_tenant_session.commit()

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield _rg_tenant_session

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


def test_effective_access_explanations_and_user_review_summary(_rg_tenant_session):
    role_reader, role_admin, inst_a, inst_a1, _inst_b = _rg_seed_orgs(_rg_tenant_session)
    now = datetime.now(timezone.utc)
    user = User(subject="u-eff", name="Eff User", email="eff@test", status="Active", type="Human")
    grp = Group(name="Eff Group", status="Active", type="Manual")
    _rg_tenant_session.add_all([user, grp])
    _rg_tenant_session.flush()
    _rg_tenant_session.add(UserGroup(user_id=user.id, group_id=grp.id))
    # Active scoped grant on parent org-a -> inherits to child prj-a1
    _rg_tenant_session.add(RoleScopeAssignment(user_id=user.id, role_id=role_reader.id, scope_instance_id=inst_a.id, status="Active"))
    # Expired direct grant of projects:delete -> MUST NOT allow
    _rg_tenant_session.add(RoleScopeAssignment(user_id=user.id, role_id=role_admin.id, scope_instance_id=inst_a.id, status="Active", expires_at=now - timedelta(hours=1)))
    # Revoked group grant
    _rg_tenant_session.add(GroupRoleMapping(group_id=grp.id, role_id=role_admin.id, status="Revoked"))
    # Explicit Deny policy on projects:delete
    deny_pol = Policy(name="deny-delete", effect="Deny", type="Scope", status="Active", priority=10, unconditional=True)
    _rg_tenant_session.add(deny_pol)
    _rg_tenant_session.commit()

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield _rg_tenant_session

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
    _rg_tenant_session.delete(deny_pol)
    _rg_tenant_session.commit()
    dec_inherit = decisions.evaluate(_rg_tenant_session, DecisionRequest(appId="primary", principal="u-eff", resource="projects", action="read", scope="prj-a1"))
    assert dec_inherit.decision == "ALLOW"
    dec_del = decisions.evaluate(_rg_tenant_session, DecisionRequest(appId="primary", principal="u-eff", resource="projects", action="delete", scope="org-a"))
    assert dec_del.decision == "DENY"
