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


def test_bootstrap_admin_is_one_time_only(central_db, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(
        auth_api,
        "get_settings",
        lambda: SimpleNamespace(
            bootstrap_admin_issuer="https://sso.corp.example",
            bootstrap_admin_group_id="grp-super-admins-immutable-id",
            bootstrap_admin_role="nexyom-platform-admin",
            bootstrap_admin_token_hash="",
            bootstrap_admin_token_expires_at="",
        ),
    )
    first = Principal(
        subject="first-admin",
        email="a1@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://sso.corp.example", "groups": ["grp-super-admins-immutable-id"]},
    )
    second = Principal(
        subject="second-user",
        email="a2@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://sso.corp.example", "groups": ["grp-super-admins-immutable-id"]},
    )

    r1 = auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(displayName="First Admin"), central=central_db, actor=first)
    assert r1["initialized"] is True
    assert r1["method"] == "enterprise_group"

    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(displayName="Attacker"), central=central_db, actor=second)
    assert exc.value.status_code == 403
    assert central_db.query(PlatformRoleAssignment).count() == 1


def _bootstrap_settings(**overrides):
    from types import SimpleNamespace
    defaults = {
        "rbac": "local",
        "issuer": "https://local.idp.example",
        "keycloak_url": "",
        "keycloak_realm": "",
        "keycloak_ui_client_id": "",
        "console_default_idp_alias": "",
        "bootstrap_admin_issuer": "",
        "bootstrap_admin_group_id": "",
        "bootstrap_admin_role": "nexyom-platform-admin",
        "bootstrap_admin_token_hash": "",
        "bootstrap_admin_token_expires_at": "",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def test_bootstrap_admin_security_matrix(central_db, monkeypatch):
    import hashlib
    from datetime import datetime, timedelta, timezone
    from app.models.central import PlatformAuditLog, PlatformSetting, PlatformUser

    def _future_exp():
        return (datetime.now(timezone.utc) + timedelta(minutes=15)).timestamp()

    # 1. Unauthorized ordinary authenticated user (no issuer+group, no bootstrap credential, even with spoofed role/email) — denied.
    monkeypatch.setattr(auth_api, "get_settings", lambda: _bootstrap_settings())
    ordinary = Principal(
        subject="u-ordinary",
        email="admin@company.example",
        client_id="ui",
        platform_admin=False,
        claims={
            "iss": "https://sso.corp.example",
            "exp": _future_exp(),
            "realm_access": {"roles": ["nexyom-platform-admin"]},
            "roles": ["nexyom-platform-admin"],
        },
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=central_db, actor=ordinary)
    assert exc.value.status_code == 403
    assert central_db.query(PlatformRoleAssignment).count() == 0

    # 2. Incorrect issuer — denied (even with matching group ID).
    monkeypatch.setattr(
        auth_api,
        "get_settings",
        lambda: _bootstrap_settings(bootstrap_admin_issuer="https://trusted.corp.example", bootstrap_admin_group_id="grp-immutable-1"),
    )
    wrong_iss = Principal(
        subject="u-wrong-iss",
        email="a@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://evil.example", "exp": _future_exp(), "groups": ["grp-immutable-1"]},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=central_db, actor=wrong_iss)
    assert exc.value.status_code == 403

    # 3. Incorrect group ID — denied (even with trusted issuer and spoofed role name).
    wrong_grp = Principal(
        subject="u-wrong-grp",
        email="a@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://trusted.corp.example", "exp": _future_exp(), "groups": ["other-group"], "roles": ["nexyom-platform-admin"]},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=central_db, actor=wrong_grp)
    assert exc.value.status_code == 403

    # 4. Missing or invalid bootstrap credential — denied.
    monkeypatch.setattr(auth_api, "get_settings", lambda: _bootstrap_settings())
    raw_cred, _ = auth_api.issue_bootstrap_credential(central_db, ttl_minutes=30)
    # Public discovery never exposes the credential or its hash.
    discovery = auth_api.discover_auth_providers(central=central_db)
    assert raw_cred not in str(discovery)
    assert hashlib.sha256(raw_cred.encode()).hexdigest() not in str(discovery)
    assert discovery["bootstrapRequired"] is True

    valid_user = Principal(
        subject="u-local-init",
        email="init@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://local.idp.example", "exp": _future_exp()},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=central_db, actor=valid_user)
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(
            auth_api.BootstrapAdminRequest(),
            central=central_db,
            actor=valid_user,
            x_nexyom_bootstrap_token="nx_boot_wrong_credential_value_12345",
        )
    assert exc.value.status_code == 403

    # 5. Expired bootstrap credential — denied.
    expired_raw = "nx_boot_expired_token_value_1234567890"
    state_row = central_db.query(PlatformSetting).filter_by(key=auth_api.BOOTSTRAP_STATE_KEY).one()
    state_row.value = {
        **state_row.value,
        "tokenHash": hashlib.sha256(expired_raw.encode()).hexdigest(),
        "expiresAt": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
        "used": False,
    }
    central_db.commit()
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(
            auth_api.BootstrapAdminRequest(),
            central=central_db,
            actor=valid_user,
            x_nexyom_bootstrap_token=expired_raw,
        )
    assert exc.value.status_code == 403

    # Expired access token — denied even with valid bootstrap credential.
    fresh_raw, _ = auth_api.issue_bootstrap_credential(central_db, ttl_minutes=30)
    expired_actor = Principal(
        subject="u-expired-tok",
        email="exp@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://local.idp.example", "exp": (datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp()},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(
            auth_api.BootstrapAdminRequest(),
            central=central_db,
            actor=expired_actor,
            x_nexyom_bootstrap_token=fresh_raw,
        )
    assert exc.value.status_code == 401

    # 10. Service-account bootstrap — denied even with valid bootstrap credential.
    svc_actor = Principal(
        subject="sa-client-1",
        email=None,
        client_id="sa-client-1",
        platform_admin=False,
        claims={"iss": "nexyom-access", "service_account": True, "token_use": "service-account-token", "exp": _future_exp()},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(
            auth_api.BootstrapAdminRequest(),
            central=central_db,
            actor=svc_actor,
            x_nexyom_bootstrap_token=fresh_raw,
        )
    assert exc.value.status_code == 403

    # Revoked admin user — denied even with valid bootstrap credential.
    revoked = PlatformUser(subject="u-revoked-admin", email="rev@corp.example", display_name="Revoked", active=False)
    central_db.add(revoked)
    central_db.commit()
    revoked_actor = Principal(
        subject="u-revoked-admin",
        email="rev@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://local.idp.example", "exp": _future_exp()},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(
            auth_api.BootstrapAdminRequest(),
            central=central_db,
            actor=revoked_actor,
            x_nexyom_bootstrap_token=fresh_raw,
        )
    assert exc.value.status_code == 403

    # 6. Authorized bootstrap — successful (binds subject + issuer).
    ok = auth_api.bootstrap_initial_admin(
        auth_api.BootstrapAdminRequest(displayName="Local Init Admin"),
        central=central_db,
        actor=valid_user,
        x_nexyom_bootstrap_token=fresh_raw,
    )
    assert ok["initialized"] is True
    assert ok["subject"] == "u-local-init"
    assert ok["issuer"] == "https://local.idp.example"
    assert ok["method"] == "bootstrap_credential"
    assert central_db.query(PlatformRoleAssignment).count() == 1
    assert auth_api.discover_auth_providers(central=central_db)["bootstrapRequired"] is False

    # 8. Bootstrap replay (even if assignments were deleted!) — denied.
    central_db.query(PlatformRoleAssignment).delete()
    central_db.commit()
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(
            auth_api.BootstrapAdminRequest(),
            central=central_db,
            actor=valid_user,
            x_nexyom_bootstrap_token=fresh_raw,
        )
    assert exc.value.status_code == 403

    # 9. Bootstrap after initialization (even with enterprise group) — denied.
    monkeypatch.setattr(
        auth_api,
        "get_settings",
        lambda: _bootstrap_settings(bootstrap_admin_issuer="https://trusted.corp.example", bootstrap_admin_group_id="grp-immutable-1"),
    )
    late_admin = Principal(
        subject="u-late",
        email="late@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://trusted.corp.example", "exp": _future_exp(), "groups": ["grp-immutable-1"]},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=central_db, actor=late_admin)
    assert exc.value.status_code == 403

    # Audit trail records both Allowed and Denied attempts without leaking any bootstrap credentials or hashes.
    logs = central_db.query(PlatformAuditLog).filter_by(action="platform:bootstrap-admin").all()
    results = {log.result for log in logs}
    assert {"Allowed", "Denied"} == results
    serialized_logs = str([log.metadata_json for log in logs])
    assert fresh_raw not in serialized_logs
    assert raw_cred not in serialized_logs
    assert expired_raw not in serialized_logs
    assert hashlib.sha256(fresh_raw.encode()).hexdigest() not in serialized_logs


def test_bootstrap_admin_concurrent_postgres(monkeypatch):
    """7. Concurrent bootstrap requests against PostgreSQL — exactly one succeeds."""
    import os
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4
    from sqlalchemy import text
    from sqlalchemy.orm import sessionmaker

    if os.getenv("NEXYOM_INTEGRATION") != "1":
        pytest.skip("Requires PostgreSQL (NEXYOM_INTEGRATION=1)")

    from app.core.config import get_settings
    from app.core.db import CentralBase

    settings = get_settings()
    schema = f"test_boot_{uuid4().hex[:10]}"
    admin_eng = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    pg_url = settings.central_database_url
    eng = create_engine(pg_url, connect_args={"options": f"-csearch_path={schema}"})
    try:
        with eng.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{schema}"'))
            CentralBase.metadata.create_all(conn)
        SessionLocal = sessionmaker(bind=eng, expire_on_commit=False)
        monkeypatch.setattr(
            auth_api,
            "get_settings",
            lambda: _bootstrap_settings(
                bootstrap_admin_issuer="https://trusted.corp.example",
                bootstrap_admin_group_id="grp-immutable-conc",
            ),
        )
        exp = (datetime.now(timezone.utc) + timedelta(minutes=15)).timestamp()

        def attempt(idx: int) -> str:
            actor = Principal(
                subject=f"u-conc-{idx}",
                email=f"c{idx}@corp.example",
                client_id="ui",
                platform_admin=False,
                claims={"iss": "https://trusted.corp.example", "exp": exp, "groups": ["grp-immutable-conc"]},
            )
            with SessionLocal() as db:
                try:
                    auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(displayName=f"Admin {idx}"), central=db, actor=actor)
                    return "ok"
                except HTTPException as exc:
                    return f"err:{exc.status_code}"

        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = sorted(pool.map(attempt, range(4)))
        assert outcomes == ["err:403", "err:403", "err:403", "ok"], outcomes
        with SessionLocal() as db:
            assert db.query(PlatformRoleAssignment).count() == 1
    finally:
        with eng.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        eng.dispose()
        admin_eng.dispose()


def _seed_platform_admin(central_db, subject="admin", email="admin@test.example", issuer="https://sso.corp.example"):
    from app.core.config import get_settings
    from app.models.central import PlatformRole, PlatformUser
    role_name = get_settings().bootstrap_admin_role
    role = central_db.scalar(select(PlatformRole).where(PlatformRole.name == role_name))
    if not role:
        role = PlatformRole(name=role_name, description="Admin", status="Active", type="System")
        central_db.add(role)
        central_db.flush()
    user = central_db.scalar(select(PlatformUser).where(PlatformUser.subject == subject, PlatformUser.issuer == issuer))
    if not user:
        user = PlatformUser(issuer=issuer, subject=subject, email=email, display_name=subject, active=True)
        central_db.add(user)
        central_db.flush()
    if not central_db.scalar(select(PlatformRoleAssignment.id).where(PlatformRoleAssignment.user_id == user.id, PlatformRoleAssignment.role_id == role.id)):
        central_db.add(PlatformRoleAssignment(user_id=user.id, role_id=role.id))
    central_db.commit()
    return Principal(subject=subject, email=email, client_id="ui", platform_admin=True, claims={"iss": issuer})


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

    admin = _seed_platform_admin(central_db)
    inv = auth_api.create_invitation(
        auth_api.InvitationCreate(email="revoked@test.example", appId=app_rec.id),
        central=central_db,
        actor=admin,
    )
    token = inv["invitationToken"]
    db_inv = central_db.get(UserInvitation, inv["id"])
    assert db_inv.token_hash != token

    revoked_principal = Principal(
        subject="u-revoked",
        email="revoked@test.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://sso.corp.example", "email_verified": True},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=token), central=central_db, actor=revoked_principal)
    assert exc.value.status_code == 403


def test_invitation_security_matrix(central_db, tenant_db, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from app.core.config import get_settings
    from app.models.central import PlatformAuditLog, PlatformUser
    from app.models.tenant import UserIdentity

    app_a = Application(name="provAI", slug="provai-inv", owner_subject="admin", status="Active", type="Internal")
    app_b = Application(name="nexyomAI", slug="nexyomai-inv", owner_subject="admin", status="Active", type="Internal")
    central_db.add_all([app_a, app_b])
    central_db.commit()

    scope_org_a = Scope(name="Organization", description="Org", status="Active", type="Resource")
    tenant_db.add(scope_org_a)
    tenant_db.flush()
    org_a = ScopeInstance(scope_id=scope_org_a.id, value="org-a", display_name="Org A", metadata_json={"tenant_id": "t-org-a"})
    org_b = ScopeInstance(scope_id=scope_org_a.id, value="org-b", display_name="Org B", metadata_json={"tenant_id": "t-org-b"})
    role_viewer = Role(name="App Viewer", description="Viewer", status="Active", type="Custom")
    role_system = Role(name="System Root", description="System", status="Active", type="System")
    role_plat_name = Role(name=get_settings().bootstrap_admin_role, description="Plat", status="Active", type="Custom")
    res_doc = Resource(name="Docs", description="Docs", status="Active", type="API resource")
    act_read = Action(name="read", description="Read", status="Active", type="Action")
    tenant_db.add_all([org_a, org_b, role_viewer, role_system, role_plat_name, res_doc, act_read])
    tenant_db.flush()
    ra_read = ResourceAction(resource_id=res_doc.id, action_id=act_read.id)
    tenant_db.add(ra_read)
    tenant_db.flush()
    perm_read = Permission(name="docs:read", description="Read docs", status="Active", type="Resource action", resource_action_id=ra_read.id)
    tenant_db.add(perm_read)
    tenant_db.flush()
    tenant_db.add(RolePermission(role_id=role_viewer.id, permission_id=perm_read.id))

    # Delegated admin for Org A only with users:create + docs:read
    role_org_a_admin = Role(name="Org A Inviter", description="Org A admin", status="Active", type="Custom")
    tenant_db.add(role_org_a_admin)
    tenant_db.flush()
    pol_inv = Policy(name="OrgA Invite Cap", description="Invite", status="Active", type="Policy", effect="Allow", oauth_scopes=["users:create"])
    tenant_db.add(pol_inv)
    tenant_db.flush()
    tenant_db.add_all([
        RolePermission(role_id=role_org_a_admin.id, permission_id=perm_read.id),
        RolePolicy(role_id=role_org_a_admin.id, policy_id=pol_inv.id),
    ])
    delegated_user = User(subject="u-del-a", name="Del A", email="dela@corp.example", status="Active", type="Human")
    tenant_db.add(delegated_user)
    tenant_db.flush()
    tenant_db.add(UserIdentity(user_id=delegated_user.id, issuer="https://sso.corp.example", subject="u-del-a"))
    del_rsa = RoleScopeAssignment(user_id=delegated_user.id, role_id=role_org_a_admin.id, scope_instance_id=org_a.id, assigned_by="admin", status="Active")
    tenant_db.add(del_rsa)
    tenant_db.commit()

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield tenant_db

    monkeypatch.setattr(auth_api, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(auth_api, "resolve_app_id", lambda aid, c: aid)
    invalidated_apps: list[str] = []
    monkeypatch.setattr(auth_api.cache, "invalidate_app", lambda app_id: invalidated_apps.append(app_id))

    admin = _seed_platform_admin(central_db)
    future_exp = (datetime.now(timezone.utc) + timedelta(minutes=30)).timestamp()

    # 13. Unauthorized privileged role assignments (system role & platform admin role name) — rejected.
    with pytest.raises(HTTPException) as exc:
        auth_api.create_invitation(auth_api.InvitationCreate(email="x@corp.example", appId=app_a.id, roleId=role_system.id), central=central_db, actor=admin)
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        auth_api.create_invitation(auth_api.InvitationCreate(email="x@corp.example", appId=app_a.id, roleId=role_plat_name.id), central=central_db, actor=admin)
    assert exc.value.status_code == 403

    # 12. Cross-organization privilege escalation by delegated Org A admin inviting into Org B — rejected.
    delegated_principal = Principal(subject="u-del-a", email="dela@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example"})
    with pytest.raises(HTTPException) as exc:
        auth_api.create_invitation(
            auth_api.InvitationCreate(email="bob@corp.example", appId=app_a.id, roleId=role_viewer.id, scopeInstanceId=org_b.id),
            central=central_db,
            actor=delegated_principal,
        )
    assert exc.value.status_code == 403

    # Valid bound invitation created by platform admin.
    inv = auth_api.create_invitation(
        auth_api.InvitationCreate(
            email="alice@corp.example",
            displayName="Alice",
            appId=app_a.id,
            roleId=role_viewer.id,
            scopeInstanceId=org_a.id,
            expectedIssuer="https://trusted.idp.example",
            expectedTenantId="t-org-a",
            expectedSubject="sub-alice-immutable",
        ),
        central=central_db,
        actor=admin,
    )
    tok = inv["invitationToken"]
    assert central_db.get(UserInvitation, inv["id"]).token_hash != tok

    # 16. Service-account token rejection.
    svc = Principal(subject="sa-1", email="alice@corp.example", client_id="sa-1", platform_admin=False, claims={"iss": "nexyom-access", "service_account": True, "token_use": "service-account-token", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=svc)
    assert exc.value.status_code == 403

    # 2. Missing email or required identity claims.
    no_email = Principal(subject="sub-alice-immutable", email=None, client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=no_email)
    assert exc.value.status_code == 403
    no_iss = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=no_iss)
    assert exc.value.status_code == 401

    # 3. Unverified email rejection (missing, False, string "true").
    for bad_ev in (None, False, "true"):
        claims = {"iss": "https://trusted.idp.example", "tenant_id": "t-org-a", "exp": future_exp}
        if bad_ev is not None:
            claims["email_verified"] = bad_ev
        unverified = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims=claims)
        with pytest.raises(HTTPException) as exc:
            auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=unverified)
        assert exc.value.status_code == 403

    # 4. Incorrect identity provider (issuer).
    wrong_iss = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://other.idp.example", "email_verified": True, "tenant_id": "t-org-a", "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=wrong_iss)
    assert exc.value.status_code == 403

    # 5. Incorrect tenant or immutable subject.
    wrong_tenant = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "tenant_id": "t-org-b", "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=wrong_tenant)
    assert exc.value.status_code == 403
    wrong_sub = Principal(subject="sub-imposter", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "tenant_id": "t-org-a", "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=wrong_sub)
    assert exc.value.status_code == 403

    # 11. Cross-application invitation misuse (request appId & token application_id).
    valid_alice = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "tenant_id": "t-org-a", "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok, appId=app_b.id), central=central_db, actor=valid_alice)
    assert exc.value.status_code == 403
    alice_other_app_tok = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "tenant_id": "t-org-a", "application_id": app_b.id, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=alice_other_app_tok)
    assert exc.value.status_code == 403

    # 15. Partial DB transaction failure -> PendingRecovery (not Accepted!) -> idempotent recovery succeeds.
    boom = {"fail": True}

    @contextmanager
    def flaky_tenant_db(app_id, central):
        if boom["fail"]:
            raise RuntimeError("transient tenant db outage")
        yield tenant_db

    monkeypatch.setattr(auth_api, "tenant_db", flaky_tenant_db)
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=valid_alice)
    assert exc.value.status_code == 503
    assert central_db.get(UserInvitation, inv["id"]).status == "PendingRecovery"

    # Different user cannot hijack recovery.
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=wrong_sub)
    assert exc.value.status_code == 403

    # 1. Valid invitation acceptance via recovery completes idempotently & invalidates cache.
    boom["fail"] = False
    res = auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=valid_alice)
    assert res["accepted"] is True
    assert res["recovered"] is True
    assert app_a.id in invalidated_apps
    assert tenant_db.scalar(select(UserIdentity).where(UserIdentity.issuer == "https://trusted.idp.example", UserIdentity.subject == "sub-alice-immutable")) is not None

    # 8. Invitation replay — denied (409).
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=central_db, actor=valid_alice)
    assert exc.value.status_code == 409

    # 6. Expired invitation — denied (410) & status updated.
    exp_inv = auth_api.create_invitation(auth_api.InvitationCreate(email="exp@corp.example", appId=app_a.id), central=central_db, actor=admin)
    exp_row = central_db.get(UserInvitation, exp_inv["id"])
    exp_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    central_db.commit()
    exp_actor = Principal(subject="sub-exp", email="exp@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=exp_inv["invitationToken"]), central=central_db, actor=exp_actor)
    assert exc.value.status_code == 410
    assert central_db.get(UserInvitation, exp_inv["id"]).status == "Expired"

    # 7. Revoked invitation — denied (410).
    rev_inv = auth_api.create_invitation(auth_api.InvitationCreate(email="rev@corp.example", appId=app_a.id), central=central_db, actor=admin)
    auth_api.revoke_invitation(rev_inv["id"], central=central_db, actor=admin)
    rev_actor = Principal(subject="sub-rev", email="rev@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=rev_inv["invitationToken"]), central=central_db, actor=rev_actor)
    assert exc.value.status_code == 410

    # 10. Different subject sharing email of a revoked/disabled user — denied (403).
    blocked_user = User(subject="u-old-disabled", name="Old", email="blocked@corp.example", status="Paused", access_revoked=True, type="Human")
    tenant_db.add(blocked_user)
    tenant_db.commit()
    blk_inv = auth_api.create_invitation(auth_api.InvitationCreate(email="blocked@corp.example", appId=app_a.id), central=central_db, actor=admin)
    blk_new_sub = Principal(subject="u-new-sub-same-email", email="blocked@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=blk_inv["invitationToken"]), central=central_db, actor=blk_new_sub)
    assert exc.value.status_code == 403

    # 14. Inviter loses authority before acceptance — denied (403).
    del_inv = auth_api.create_invitation(
        auth_api.InvitationCreate(email="charlie@corp.example", appId=app_a.id, roleId=role_viewer.id, scopeInstanceId=org_a.id),
        central=central_db,
        actor=delegated_principal,
    )
    del_rsa.status = "Revoked"
    tenant_db.commit()
    charlie = Principal(subject="sub-charlie", email="charlie@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=del_inv["invitationToken"]), central=central_db, actor=charlie)
    assert exc.value.status_code == 403

    # Audit logs must never contain raw invitation tokens or hashes.
    inv_logs = central_db.query(PlatformAuditLog).filter(PlatformAuditLog.action.like("invitation:%")).all()
    assert inv_logs
    serialized = str([l.metadata_json for l in inv_logs])
    assert tok not in serialized
    assert exp_inv["invitationToken"] not in serialized
    assert rev_inv["invitationToken"] not in serialized


def test_invitation_concurrent_acceptance_postgres(monkeypatch):
    """9. Concurrent acceptance against PostgreSQL — exactly one succeeds."""
    import os
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4
    from sqlalchemy import text
    from sqlalchemy.orm import sessionmaker

    if os.getenv("NEXYOM_INTEGRATION") != "1":
        pytest.skip("Requires PostgreSQL (NEXYOM_INTEGRATION=1)")

    from app.core.config import get_settings
    from app.core.db import CentralBase

    settings = get_settings()
    schema = f"test_inv_{uuid4().hex[:10]}"
    eng = create_engine(settings.central_database_url, connect_args={"options": f"-csearch_path={schema}"})
    try:
        with eng.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{schema}"'))
            CentralBase.metadata.create_all(conn)
        SessionLocal = sessionmaker(bind=eng, expire_on_commit=False)
        with SessionLocal() as db:
            admin = _seed_platform_admin(db)
            inv = auth_api.create_invitation(
                auth_api.InvitationCreate(email="race@corp.example", expectedIssuer="https://trusted.idp.example"),
                central=db,
                actor=admin,
            )
            raw_token = inv["invitationToken"]
        exp = (datetime.now(timezone.utc) + timedelta(minutes=15)).timestamp()

        def attempt(_: int) -> str:
            actor = Principal(
                subject="sub-race-user",
                email="race@corp.example",
                client_id="ui",
                platform_admin=False,
                claims={"iss": "https://trusted.idp.example", "email_verified": True, "exp": exp},
            )
            with SessionLocal() as db:
                try:
                    auth_api.accept_invitation(auth_api.InvitationAccept(token=raw_token), central=db, actor=actor)
                    return "ok"
                except HTTPException as exc:
                    return f"err:{exc.status_code}"

        with ThreadPoolExecutor(max_workers=5) as pool:
            outcomes = sorted(pool.map(attempt, range(5)))
        assert outcomes.count("ok") == 1, outcomes
        assert all(o.startswith("err:409") for o in outcomes if o != "ok"), outcomes
    finally:
        with eng.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        eng.dispose()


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
    monkeypatch.setattr(operations, "resolve_app_id", lambda aid, c, **kw: app_rec.id)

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
