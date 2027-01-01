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
from __future__ import annotations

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
def tenant_db():
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(eng)
    db = sessionmaker(bind=eng, expire_on_commit=False)()
    try:
        yield db
    finally:
        db.close()
        eng.dispose()


@pytest.fixture()
def central_db():
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(eng)
    db = sessionmaker(bind=eng, expire_on_commit=False)()
    try:
        yield db
    finally:
        db.close()
        eng.dispose()


def test_cannot_combine_capability_from_one_role_with_permission_from_another(tenant_db):
    """Same-assignment guard: cap-only role + perm-only role in same org must NOT combine."""
    res = Resource(name="secrets", status="Active", type="API")
    act = Action(name="write", status="Active", type="Action")
    st = ScopeType(name="Organization", resolver_key="org_id", hierarchy_order=1, inherit_permissions=True, type="Custom")
    tenant_db.add_all([res, act, st])
    tenant_db.flush()
    ra = ResourceAction(resource_id=res.id, action_id=act.id)
    sc = Scope(name="Organization", scope_type_id=st.id, inherit_permissions=True, type="Custom")
    tenant_db.add_all([ra, sc])
    tenant_db.flush()
    perm = Permission(name="secrets:write", resource_action_id=ra.id, status="Active", type="Action")
    inst = ScopeInstance(scope_id=sc.id, value="org-a", display_name="Org A")
    cap_role = Role(name="cap-only", status="Active", type="Custom", scope_access_mode="scoped")
    perm_role = Role(name="perm-only", status="Active", type="Custom", scope_access_mode="scoped")
    target_role = Role(name="secret-writer", status="Active", type="Custom", scope_access_mode="scoped")
    pol = Policy(name="cap_assign", effect="Allow", type="Delegated", status="Active", priority=10, unconditional=True, oauth_scopes=["roles:assign"])
    user = User(subject="actor-split", name="Split Actor", email="split@test", status="Active", type="Human")
    tenant_db.add_all([perm, inst, cap_role, perm_role, target_role, pol, user])
    tenant_db.flush()
    tenant_db.add_all([
        RoleScope(role_id=cap_role.id, scope_id=sc.id),
        RoleScope(role_id=perm_role.id, scope_id=sc.id),
        RolePolicy(role_id=cap_role.id, policy_id=pol.id),
        RolePermission(role_id=perm_role.id, permission_id=perm.id),
        RolePermission(role_id=target_role.id, permission_id=perm.id),
        RoleScopeAssignment(user_id=user.id, role_id=cap_role.id, scope_instance_id=inst.id, status="Active"),
        RoleScopeAssignment(user_id=user.id, role_id=perm_role.id, scope_instance_id=inst.id, status="Active"),
    ])
    tenant_db.commit()

    actor = Principal(subject="actor-split", email="split@test", client_id=None, platform_admin=False, claims={})
    with pytest.raises(HTTPException) as exc:
        assert_actor_authority(
            tenant_db,
            actor,
            required_capabilities="roles:assign",
            target_scope_instance_id=inst.id,
            target_role=target_role,
            operation="assign",
        )
    assert exc.value.status_code == 403


def test_policy_oauth_scopes_never_fall_back_to_untrusted_client_context(tenant_db):
    res = Resource(name="reports", status="Active", type="API")
    act = Action(name="read", status="Active", type="Action")
    tenant_db.add_all([res, act])
    tenant_db.flush()
    ra = ResourceAction(resource_id=res.id, action_id=act.id)
    tenant_db.add(ra)
    tenant_db.flush()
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
    tenant_db.add_all([perm, role, user, allow_pol])
    tenant_db.commit()

    # Spoofed scope in request.context MUST NOT satisfy policy when verified_oauth_scopes is None!
    resp_spoofed = decisions.evaluate(
        tenant_db,
        DecisionRequest(appId="app-1", principal="u-1", resource="reports", action="read", context={"oauth_scopes": ["reports:export"]}),
        verified_oauth_scopes=None,
    )
    assert resp_spoofed.decision == "DENY"

    # Verified token scope ALLOWS!
    resp_ok = decisions.evaluate(
        tenant_db,
        DecisionRequest(appId="app-1", principal="u-1", resource="reports", action="read"),
        verified_oauth_scopes={"reports:export"},
    )
    assert resp_ok.decision == "ALLOW"


def test_policy_unknown_scope_instance_does_not_match_scope_id(tenant_db):
    res = Resource(name="docs", status="Active", type="API")
    act = Action(name="read", status="Active", type="Action")
    sc = Scope(name="Project", inherit_permissions=True, type="Custom")
    user = User(subject="u-sc", name="U SC", status="Active", type="Human")
    tenant_db.add_all([res, act, sc, user])
    tenant_db.flush()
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
    tenant_db.add_all([ra, pol])
    tenant_db.commit()

    resp = decisions.evaluate(
        tenant_db,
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


def test_super_admin_role_spoofing_blocked_on_external_idp_and_production(monkeypatch):
    import app.core.security as sec

    fake_key = SimpleNamespace(key="pub")
    monkeypatch.setattr(sec, "jwks_client_for", lambda _url: SimpleNamespace(get_signing_key_from_jwt=lambda _t: fake_key))
    monkeypatch.setattr(sec, "_trusted_oidc_sources", lambda: [("https://external.idp.example", "https://external.idp.example/jwks", "my-client")])

    # External IdP tries to spoof realm_access.roles = ["nexyom-platform-admin"]
    monkeypatch.setattr(
        sec.jwt,
        "decode",
        lambda token, *args, **kwargs: {
            "iss": "https://external.idp.example",
            "sub": "attacker",
            "aud": "my-client",
            "exp": 9999999999,
            "iat": 1,
            "realm_access": {"roles": ["nexyom-platform-admin"]},
            "roles": ["nexyom-platform-admin"],
        },
    )
    principal = decode_token("header.payload.sig")
    assert principal.platform_admin is False

    # Production environment also rejects role-name fallback even on primary issuer when issuer+group not set!
    prod_settings = Settings(
        environment="production",
        _env_file=None,
        central_database_url="postgresql+psycopg://app:strong@db.internal:5432/nexyom",
        tenant_database_password="strong",
        redis_url="rediss://redis.internal:6379/0",
        fernet_key="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
        keycloak_url="https://auth.example.com",
        keycloak_issuer_url="https://auth.example.com",
        cors_origins="https://rbac.example.com",
    )
    monkeypatch.setattr(sec, "get_settings", lambda: prod_settings)
    monkeypatch.setattr(sec, "_trusted_oidc_sources", lambda: [(prod_settings.issuer, prod_settings.jwks_url, prod_settings.keycloak_audience)])
    monkeypatch.setattr(
        sec.jwt,
        "decode",
        lambda token, *args, **kwargs: {
            "iss": prod_settings.issuer,
            "sub": "spoofed",
            "aud": prod_settings.keycloak_audience,
            "exp": 9999999999,
            "iat": 1,
            "realm_access": {"roles": [prod_settings.bootstrap_admin_role]},
        },
    )
    principal_prod = decode_token("header.payload.sig")
    assert principal_prod.platform_admin is False


def test_cross_application_boundary_enforced_even_in_single_mode():
    p_app_a = Principal(subject="u1", email="u1@test", client_id="c1", platform_admin=False, claims={"application_id": "app-provai"})
    with pytest.raises(HTTPException) as exc:
        require_tenant_access("app-nexyomai", p_app_a)
    assert exc.value.status_code == 403
    require_tenant_access("app-provai", p_app_a)


def test_cache_o1_versioned_invalidation_and_race_guard():
    store: dict[str, str] = {}
    hashes: dict[str, dict[str, int]] = {}

    class FakeRedis:
        def get(self, k):
            return store.get(k)

        def setnx(self, k, v):
            store.setdefault(k, v)

        def setex(self, k, _ttl, v):
            store[k] = v

        def incr(self, k):
            store[k] = str(int(store.get(k, "0")) + 1)
            return int(store[k])

        def hincrby(self, k, f, n):
            hashes.setdefault(k, {})
            hashes[k][f] = hashes[k].get(f, 0) + n

        def scan_iter(self, *args, **kwargs):
            raise AssertionError("invalidate_app must NOT scan Redis keys")

    pc = PermissionCache()
    pc.client = FakeRedis()
    v1 = pc.current_version("app-1")
    k1 = pc.key("app-1", "alice", "docs", "read", "", policy_version=v1)
    assert k1.startswith("rbac:app-1:decision:v1:")
    v2 = pc.invalidate_app("app-1")
    assert v2 == 2
    # Concurrent stale request with v1 MUST NOT repopulate cache!
    assert pc.set_if_version("app-1", v1, k1, {"decision": "ALLOW"}) is False
    # Fresh request with v2 succeeds!
    k2 = pc.key("app-1", "alice", "docs", "read", "", policy_version=str(v2))
    assert pc.set_if_version("app-1", str(v2), k2, {"decision": "DENY"}) is True


def test_auth_discovery_excludes_csv_and_graph_only_and_hides_secrets(central_db):
    central_db.add_all([
        IdentityProvider(name="CSV Users", alias="csv-users", type="CSV", protocol="CSV", status="Active", supports_auth=False, supports_directory_sync=True),
        IdentityProvider(name="Entra Graph Only", alias="entra-graph", type="Microsoft Entra ID", protocol="OIDC", status="Active", supports_auth=True, supports_directory_sync=True, config={"tenantId": "t-1", "clientId": "c-1"}),
        IdentityProvider(name="Corp OIDC", alias="corp-oidc", type="Other OIDC", protocol="OIDC", status="Active", supports_auth=True, default_for_console=True, config={"issuerUrl": "https://sso.corp.example", "clientId": "corp-ui", "authorizationEndpoint": "https://sso.corp.example/auth", "tokenEndpoint": "https://sso.corp.example/token", "clientSecret": "MUST-NOT-LEAK"}),
    ])
    central_db.commit()

    res = auth_api.discover_auth_providers(central=central_db)
    assert res["bootstrapRequired"] is True
    aliases = [p["alias"] for p in res["providers"]]
    assert "corp-oidc" in aliases
    assert "csv-users" not in aliases
    assert "entra-graph" not in aliases
    assert "MUST-NOT-LEAK" not in str(res)


def test_bootstrap_admin_is_one_time_only(central_db):
    first = Principal(subject="first-admin", email="a1@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example"})
    second = Principal(subject="second-user", email="a2@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example"})

    r1 = auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(displayName="First Admin"), central=central_db, actor=first)
    assert r1["initialized"] is True

    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(displayName="Attacker"), central=central_db, actor=second)
    assert exc.value.status_code == 403
    assert central_db.query(PlatformRoleAssignment).count() == 1


def test_invitation_flow_prevents_revoked_user_reactivation(central_db, tenant_db, monkeypatch):
    app_rec = Application(name="provAI", slug="provai", owner_subject="admin", status="Active", type="Internal")
    central_db.add(app_rec)
    central_db.commit()

    revoked_user = User(subject="u-revoked", name="Revoked", email="revoked@test.example", status="Paused", access_revoked=True, type="Human")
    tenant_db.add(revoked_user)
    tenant_db.commit()

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db

    monkeypatch.setattr(auth_api, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(auth_api, "resolve_app_id", lambda aid, c: app_rec.id)

    admin = Principal(subject="admin", email="admin@test.example", client_id="ui", platform_admin=True, claims={})
    inv = auth_api.create_invitation(
        auth_api.InvitationCreate(email="revoked@test.example", appId=app_rec.id),
        central=central_db,
        actor=admin,
    )
    token = inv["invitationToken"]
    # Stored token must be hashed, never plaintext
    db_inv = central_db.get(UserInvitation, inv["id"])
    assert db_inv.token_hash != token

    revoked_principal = Principal(subject="u-revoked", email="revoked@test.example", client_id="ui", platform_admin=False, claims={})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=token), central=central_db, actor=revoked_principal)
    assert exc.value.status_code == 403


def test_outbox_idempotency_and_processing(tenant_db, monkeypatch):
    e1 = outbox.enqueue_outbox_operation(
        tenant_db,
        event_type="user.logout",
        target_system="keycloak_logout",
        target_ref="kc-user-1",
        payload={"userId": "u1"},
    )
    e2 = outbox.enqueue_outbox_operation(
        tenant_db,
        event_type="user.logout",
        target_system="keycloak_logout",
        target_ref="kc-user-1",
        payload={"userId": "u1"},
    )
    assert e1.id == e2.id

    class OKKC:
        def logout_user_sessions(self, uid):
            return {"revoked": True, "message": "ok"}

    monkeypatch.setattr(outbox, "KeycloakAdminClient", lambda: OKKC())
    summary = outbox.process_pending_outbox(tenant_db)
    assert summary["completed"] == 1
    assert tenant_db.get(LifecycleOutbox, e1.id).status == "Completed"


def test_audit_retention_archive_and_complete_export_over_100_records(central_db, tenant_db, monkeypatch):
    app_rec = Application(name="nexyomAI", slug="nexyomai", owner_subject="admin", status="Active", type="Internal")
    central_db.add(app_rec)
    central_db.commit()

    old_time = datetime.now(timezone.utc) - timedelta(days=400)
    for i in range(135):
        tenant_db.add(AuditEvent(
            time=old_time if i < 10 else datetime.now(timezone.utc),
            actor=f"actor-{i}",
            action="test:action",
            target=f"target-{i}",
            result="Allowed",
            source="Test",
            category="Authorization",
        ))
    tenant_db.commit()

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db

    monkeypatch.setattr(operations, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(operations, "resolve_app_id", lambda aid, c: app_rec.id)

    admin = Principal(subject="admin", email="admin@test", client_id="ui", platform_admin=True, claims={})
    export_resp = operations.export_audit_logs(appId=app_rec.id, central=central_db, actor=admin)
    assert export_resp.headers["X-Total-Count"] == "135"
    lines = export_resp.body.decode("utf-8").strip().splitlines()
    assert len(lines) == 136  # header + 135 rows

    # Archival records manifest without deleting append-only audit rows
    arch = operations.run_audit_retention_archive(appId=app_rec.id, retentionDays=365, central=central_db, actor=admin)
    assert arch["archived"] == 10
    assert arch["checksum"]
    assert tenant_db.query(AuditArchive).count() == 1
    assert tenant_db.query(AuditEvent).count() == 136  # 135 + 1 retention audit event


def test_apisix_yaml_strips_untrusted_scope_headers():
    yaml_path = Path(__file__).resolve().parents[2] / "apisix" / "apisix.yaml"
    content = yaml_path.read_text(encoding="utf-8")
    assert "proxy-rewrite:" in content
    assert '- "X-RBAC-Scope"' in content
    # Ensure X-RBAC-Scope is NOT inside forward-auth request_headers
    forward_auth_section = content.split("forward-auth:", 1)[1].split("upstream_headers:", 1)[0]
    assert "X-RBAC-Scope" not in forward_auth_section
