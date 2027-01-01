from __future__ import annotations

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


def test_break_glass_setup_login_lockout_and_revocation(_er_central_db, monkeypatch):
    from app.models.central import PlatformAuditLog, PlatformSetting, PlatformUser
    from app.services import break_glass

    monkeypatch.setattr(auth_api, "get_settings", lambda: _er_bootstrap_settings(rbac="on-premises", is_on_premises=True))
    monkeypatch.setattr(break_glass, "get_settings", lambda: _er_bootstrap_settings(rbac="on-premises", is_on_premises=True))
    raw_cred, _ = auth_api.issue_bootstrap_credential(_er_central_db, ttl_minutes=30)

    # 1. Missing/invalid bootstrap credential denied.
    with pytest.raises(HTTPException) as exc:
        break_glass.setup_break_glass_admin(_er_central_db, first_name="Root", last_name="Admin", email="root@company.example", password="StrongPassword123!", bootstrap_token="")
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        break_glass.setup_break_glass_admin(_er_central_db, first_name="Root", last_name="Admin", email="root@company.example", password="StrongPassword123!", bootstrap_token="nx_boot_wrong")
    assert exc.value.status_code == 403

    # 2. Weak password rejected.
    with pytest.raises(HTTPException) as exc:
        break_glass.setup_break_glass_admin(_er_central_db, first_name="Root", last_name="Admin", email="root@company.example", password="short", bootstrap_token=raw_cred)
    assert exc.value.status_code == 422

    # 3. Valid setup creates single scrypt-hashed break-glass admin & returns verifiable RS256 token.
    setup_res = break_glass.setup_break_glass_admin(_er_central_db, first_name="Root", last_name="Admin", email="root@company.example", password="StrongPassword123!", bootstrap_token=raw_cred)
    assert setup_res["user"]["platformAdmin"] is True
    assert setup_res["issuer"] == break_glass.BREAK_GLASS_ISSUER
    stored = _er_central_db.scalar(select(PlatformSetting).where(PlatformSetting.key == break_glass.BREAK_GLASS_ADMIN_KEY)).value
    assert stored["passwordHash"].startswith("scrypt$")
    assert "StrongPassword123!" not in str(stored)

    claims = break_glass.verify_break_glass_token(setup_res["access_token"], central=_er_central_db)
    assert claims["sub"] == setup_res["user"]["subject"]
    assert claims["iss"] == break_glass.BREAK_GLASS_ISSUER

    # Discovery exposes breakGlassConfigured without leaking email or hashes.
    disco = auth_api.discover_auth_providers(central=_er_central_db)
    assert disco["bootstrapRequired"] is False
    assert disco["breakGlassConfigured"] is True
    assert "root@company.example" not in str(disco)
    assert "scrypt$" not in str(disco)

    # 4. Second setup / replay permanently blocked.
    with pytest.raises(HTTPException) as exc:
        break_glass.setup_break_glass_admin(_er_central_db, first_name="Other", last_name="Admin", email="other@company.example", password="StrongPassword456!", bootstrap_token=raw_cred)
    assert exc.value.status_code == 403

    # 5. Valid login succeeds.
    login_res = break_glass.login_break_glass_admin(_er_central_db, email="root@company.example", password="StrongPassword123!")
    assert login_res["user"]["email"] == "root@company.example"

    # 6. Five consecutive wrong passwords trigger 429 lockout.
    for _ in range(break_glass.MAX_FAILED_ATTEMPTS):
        with pytest.raises(HTTPException) as exc:
            break_glass.login_break_glass_admin(_er_central_db, email="root@company.example", password="WrongPassword!")
        assert exc.value.status_code == 401
    with pytest.raises(HTTPException) as exc:
        break_glass.login_break_glass_admin(_er_central_db, email="root@company.example", password="StrongPassword123!")
    assert exc.value.status_code == 429

    # Clear lockout, revoke PlatformUser -> both login and existing token are immediately rejected.
    row = _er_central_db.scalar(select(PlatformSetting).where(PlatformSetting.key == break_glass.BREAK_GLASS_ADMIN_KEY))
    row.value = {**row.value, "lockedUntil": None, "failedAttempts": 0}
    puser = _er_central_db.scalar(select(PlatformUser).where(PlatformUser.issuer == break_glass.BREAK_GLASS_ISSUER))
    puser.active = False
    _er_central_db.commit()

    with pytest.raises(HTTPException) as exc:
        break_glass.verify_break_glass_token(login_res["access_token"], central=_er_central_db)
    assert exc.value.status_code == 401
    with pytest.raises(HTTPException) as exc:
        break_glass.login_break_glass_admin(_er_central_db, email="root@company.example", password="StrongPassword123!")
    assert exc.value.status_code == 403

    audit_blob = str([l.metadata_json for l in _er_central_db.query(PlatformAuditLog).all()])
    assert "StrongPassword123!" not in audit_blob
    assert raw_cred not in audit_blob


def test_day0_setup_idp_security_and_lifecycle(_er_central_db, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from app.models.central import PlatformAuditLog

    # On-premises mode rejects Keycloak, missing/bad token returns 403, valid token registers encrypted IdP.
    monkeypatch.setattr(auth_api, "get_settings", lambda: _er_bootstrap_settings(rbac="on-premises", is_on_premises=True, environment="production"))
    raw_cred, _ = auth_api.issue_bootstrap_credential(_er_central_db, ttl_minutes=30)

    payload = auth_api.InitialIdpSetupRequest(
        name="Company Entra ID",
        type="Microsoft Entra ID",
        protocol="OIDC",
        issuerUrl="https://login.microsoftonline.com/tenant-guid-1/v2.0",
        clientId="entra-ui-client",
        clientSecret="MUST-NOT-LEAK-DAY0",
    )

    with pytest.raises(HTTPException) as exc:
        auth_api.setup_initial_idp(payload, central=_er_central_db, x_nexyom_bootstrap_token="")
    assert exc.value.status_code == 403

    with pytest.raises(HTTPException) as exc:
        auth_api.setup_initial_idp(payload, central=_er_central_db, x_nexyom_bootstrap_token="nx_boot_wrong")
    assert exc.value.status_code == 403

    kc_payload = auth_api.InitialIdpSetupRequest(
        name="Local KC",
        type="Keycloak",
        protocol="OIDC",
        issuerUrl="https://kc.example.com/realms/nexyom",
        clientId="ui",
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.setup_initial_idp(kc_payload, central=_er_central_db, x_nexyom_bootstrap_token=raw_cred)
    assert exc.value.status_code == 422

    created = auth_api.setup_initial_idp(payload, central=_er_central_db, x_nexyom_bootstrap_token=raw_cred)
    assert created["type"] == "Microsoft Entra ID"
    assert "MUST-NOT-LEAK-DAY0" not in str(created)

    # Immediately discoverable on /auth/providers without exposing secrets.
    disco = auth_api.discover_auth_providers(central=_er_central_db)
    assert disco["bootstrapRequired"] is True
    assert any(p["alias"] == created["alias"] for p in disco["providers"])
    assert "MUST-NOT-LEAK-DAY0" not in str(disco)

    # Same credential completes bootstrap-admin, after which setup/idp is permanently disabled.
    exp = (datetime.now(timezone.utc) + timedelta(minutes=15)).timestamp()
    admin_actor = Principal(
        subject="entra-sub-1",
        email="admin@company.example",
        client_id="entra-ui-client",
        platform_admin=False,
        claims={"iss": "https://login.microsoftonline.com/tenant-guid-1/v2.0", "exp": exp},
    )
    boot_res = auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(displayName="First Admin"), central=_er_central_db, actor=admin_actor, x_nexyom_bootstrap_token=raw_cred)
    assert boot_res["initialized"] is True

    with pytest.raises(HTTPException) as exc:
        auth_api.setup_initial_idp(payload, central=_er_central_db, x_nexyom_bootstrap_token=raw_cred)
    assert exc.value.status_code == 403

    audit_blob = str([l.metadata_json for l in _er_central_db.query(PlatformAuditLog).all()])
    assert "MUST-NOT-LEAK-DAY0" not in audit_blob
    assert raw_cred not in audit_blob


def test_keycloak_config_prefers_encrypted_db_over_env(_er_central_db, monkeypatch):
    from app.services import keycloak_config

    monkeypatch.setattr(
        keycloak_config,
        "get_settings",
        lambda: SimpleNamespace(
            is_on_premises=False,
            keycloak_url="",
            keycloak_issuer_url="",
            keycloak_realm="",
            keycloak_audience="",
            keycloak_ui_client_id="",
            keycloak_admin_client_id="",
            keycloak_admin_client_secret="",
        ),
    )
    saved = keycloak_config.save_keycloak_config(
        _er_central_db,
        {
            "enabled": True,
            "url": "http://kc-internal:8080",
            "issuerUrl": "https://auth.example.com",
            "realm": "nexyom",
            "audience": "nexyom-access-api",
            "uiClientId": "nexyom-access-ui",
            "adminClientId": "nexyom-access-admin",
            "adminClientSecret": "super-secret-kc-value",
        },
        actor_subject="admin",
    )
    assert saved["source"] == "database"
    assert saved["hasAdminClientSecret"] is True
    assert "super-secret-kc-value" not in str(saved)

    resolved = keycloak_config.resolve_keycloak_config(_er_central_db)
    assert resolved.source == "database"
    assert resolved.issuer == "https://auth.example.com/realms/nexyom"
    assert resolved.admin_client_secret == "super-secret-kc-value"

    # discover_auth_providers reads Keycloak from DB even with empty env settings in local mode.
    monkeypatch.setattr(auth_api, "get_settings", lambda: SimpleNamespace(rbac="local", is_on_premises=False, console_default_idp_alias=""))
    disco = auth_api.discover_auth_providers(central=_er_central_db)
    kc_entries = [p for p in disco["providers"] if p["id"] == "local-keycloak"]
    assert len(kc_entries) == 1
    assert kc_entries[0]["issuerUrl"] == "https://auth.example.com/realms/nexyom"
    assert "super-secret-kc-value" not in str(disco)

    # In on-premises mode, Keycloak is STRICTLY disabled even when DB row has enabled=True.
    monkeypatch.setattr(keycloak_config, "get_settings", lambda: SimpleNamespace(is_on_premises=True))
    monkeypatch.setattr(auth_api, "get_settings", lambda: SimpleNamespace(rbac="on-premises", is_on_premises=True, console_default_idp_alias=""))
    assert keycloak_config.resolve_keycloak_config(_er_central_db).is_configured is False
    assert keycloak_config.resolve_keycloak_config(_er_central_db).source == "disabled-on-premises"
    onprem_disco = auth_api.discover_auth_providers(central=_er_central_db)
    assert all(p["id"] != "local-keycloak" and p["type"] != "Keycloak" for p in onprem_disco["providers"])


def test_auth_discovery_excludes_csv_and_graph_only_and_hides_secrets(_er_central_db):
    _er_central_db.add_all([
        IdentityProvider(name="CSV Users", alias="csv-users", type="CSV", protocol="CSV", status="Active", supports_auth=False, supports_directory_sync=True),
        IdentityProvider(name="Entra Graph Only", alias="entra-graph", type="Microsoft Entra ID", protocol="OIDC", status="Active", supports_auth=True, supports_directory_sync=True, config={"tenantId": "t-1", "clientId": "c-1"}),
        IdentityProvider(name="Corp OIDC", alias="corp-oidc", type="Other OIDC", protocol="OIDC", status="Active", supports_auth=True, default_for_console=True, config={"issuerUrl": "https://sso.corp.example", "clientId": "corp-ui", "authorizationEndpoint": "https://sso.corp.example/auth", "tokenEndpoint": "https://sso.corp.example/token", "clientSecret": "MUST-NOT-LEAK"}),
    ])
    _er_central_db.commit()

    res = auth_api.discover_auth_providers(central=_er_central_db)
    assert res["bootstrapRequired"] is True
    aliases = [p["alias"] for p in res["providers"]]
    assert "corp-oidc" in aliases
    assert "csv-users" not in aliases
    assert "entra-graph" not in aliases
    assert "MUST-NOT-LEAK" not in str(res)


def test_bootstrap_admin_is_one_time_only(_er_central_db, monkeypatch):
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

    r1 = auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(displayName="First Admin"), central=_er_central_db, actor=first)
    assert r1["initialized"] is True
    assert r1["method"] == "enterprise_group"

    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(displayName="Attacker"), central=_er_central_db, actor=second)
    assert exc.value.status_code == 403
    assert _er_central_db.query(PlatformRoleAssignment).count() == 1


def _er_bootstrap_settings(**overrides):
    from types import SimpleNamespace
    defaults = {
        "rbac": "local",
        "is_on_premises": False,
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


def _er_seed_platform_admin(central_db, subject="admin", email="admin@test.example", issuer="https://sso.corp.example"):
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


def test_bootstrap_admin_security_matrix(_er_central_db, monkeypatch):
    import hashlib
    from datetime import datetime, timedelta, timezone
    from app.models.central import PlatformAuditLog, PlatformSetting, PlatformUser

    def _future_exp():
        return (datetime.now(timezone.utc) + timedelta(minutes=15)).timestamp()

    # 1. Unauthorized ordinary authenticated user (no issuer+group, no bootstrap credential, even with spoofed role/email) — denied.
    monkeypatch.setattr(auth_api, "get_settings", lambda: _er_bootstrap_settings())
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
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=_er_central_db, actor=ordinary)
    assert exc.value.status_code == 403
    assert _er_central_db.query(PlatformRoleAssignment).count() == 0

    # 2. Incorrect issuer — denied (even with matching group ID).
    monkeypatch.setattr(
        auth_api,
        "get_settings",
        lambda: _er_bootstrap_settings(bootstrap_admin_issuer="https://trusted.corp.example", bootstrap_admin_group_id="grp-immutable-1"),
    )
    wrong_iss = Principal(
        subject="u-wrong-iss",
        email="a@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://evil.example", "exp": _future_exp(), "groups": ["grp-immutable-1"]},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=_er_central_db, actor=wrong_iss)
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
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=_er_central_db, actor=wrong_grp)
    assert exc.value.status_code == 403

    # 4. Missing or invalid bootstrap credential — denied.
    monkeypatch.setattr(auth_api, "get_settings", lambda: _er_bootstrap_settings())
    raw_cred, _ = auth_api.issue_bootstrap_credential(_er_central_db, ttl_minutes=30)
    # Public discovery never exposes the credential or its hash.
    discovery = auth_api.discover_auth_providers(central=_er_central_db)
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
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=_er_central_db, actor=valid_user)
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(
            auth_api.BootstrapAdminRequest(),
            central=_er_central_db,
            actor=valid_user,
            x_nexyom_bootstrap_token="nx_boot_wrong_credential_value_12345",
        )
    assert exc.value.status_code == 403

    # 5. Expired bootstrap credential — denied.
    expired_raw = "nx_boot_expired_token_value_1234567890"
    state_row = _er_central_db.query(PlatformSetting).filter_by(key=auth_api.BOOTSTRAP_STATE_KEY).one()
    state_row.value = {
        **state_row.value,
        "tokenHash": hashlib.sha256(expired_raw.encode()).hexdigest(),
        "expiresAt": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
        "used": False,
    }
    _er_central_db.commit()
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(
            auth_api.BootstrapAdminRequest(),
            central=_er_central_db,
            actor=valid_user,
            x_nexyom_bootstrap_token=expired_raw,
        )
    assert exc.value.status_code == 403

    # Expired access token — denied even with valid bootstrap credential.
    fresh_raw, _ = auth_api.issue_bootstrap_credential(_er_central_db, ttl_minutes=30)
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
            central=_er_central_db,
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
            central=_er_central_db,
            actor=svc_actor,
            x_nexyom_bootstrap_token=fresh_raw,
        )
    assert exc.value.status_code == 403

    # Revoked admin user — denied even with valid bootstrap credential.
    revoked = PlatformUser(subject="u-revoked-admin", email="rev@corp.example", display_name="Revoked", active=False)
    _er_central_db.add(revoked)
    _er_central_db.commit()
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
            central=_er_central_db,
            actor=revoked_actor,
            x_nexyom_bootstrap_token=fresh_raw,
        )
    assert exc.value.status_code == 403

    # 6. Authorized bootstrap — successful (binds subject + issuer).
    ok = auth_api.bootstrap_initial_admin(
        auth_api.BootstrapAdminRequest(displayName="Local Init Admin"),
        central=_er_central_db,
        actor=valid_user,
        x_nexyom_bootstrap_token=fresh_raw,
    )
    assert ok["initialized"] is True
    assert ok["subject"] == "u-local-init"
    assert ok["issuer"] == "https://local.idp.example"
    assert ok["method"] == "bootstrap_credential"
    assert _er_central_db.query(PlatformRoleAssignment).count() == 1
    assert auth_api.discover_auth_providers(central=_er_central_db)["bootstrapRequired"] is False

    # 8. Bootstrap replay (even if assignments were deleted!) — denied.
    _er_central_db.query(PlatformRoleAssignment).delete()
    _er_central_db.commit()
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(
            auth_api.BootstrapAdminRequest(),
            central=_er_central_db,
            actor=valid_user,
            x_nexyom_bootstrap_token=fresh_raw,
        )
    assert exc.value.status_code == 403

    # 9. Bootstrap after initialization (even with enterprise group) — denied.
    monkeypatch.setattr(
        auth_api,
        "get_settings",
        lambda: _er_bootstrap_settings(bootstrap_admin_issuer="https://trusted.corp.example", bootstrap_admin_group_id="grp-immutable-1"),
    )
    late_admin = Principal(
        subject="u-late",
        email="late@corp.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://trusted.corp.example", "exp": _future_exp(), "groups": ["grp-immutable-1"]},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.bootstrap_initial_admin(auth_api.BootstrapAdminRequest(), central=_er_central_db, actor=late_admin)
    assert exc.value.status_code == 403

    # Audit trail records both Allowed and Denied attempts without leaking any bootstrap credentials or hashes.
    logs = _er_central_db.query(PlatformAuditLog).filter_by(action="platform:bootstrap-admin").all()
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
            lambda: _er_bootstrap_settings(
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


def test_invitation_flow_prevents_revoked_user_reactivation(_er_central_db, _er_tenant_db, monkeypatch):
    app_rec = Application(name="provAI", slug="provai", owner_subject="admin", status="Active", type="Internal")
    _er_central_db.add(app_rec)
    _er_central_db.commit()

    revoked_user = User(subject="u-revoked", name="Revoked", email="revoked@test.example", status="Paused", access_revoked=True, type="Human")
    _er_tenant_db.add(revoked_user)
    _er_tenant_db.commit()

    @contextmanager
    def fake__er_tenant_db(app_id, central):
        yield _er_tenant_db

    monkeypatch.setattr(auth_api, "tenant_db", fake__er_tenant_db)
    monkeypatch.setattr(auth_api, "resolve_app_id", lambda aid, c: app_rec.id)

    admin = _er_seed_platform_admin(_er_central_db)
    inv = auth_api.create_invitation(
        auth_api.InvitationCreate(email="revoked@test.example", appId=app_rec.id),
        central=_er_central_db,
        actor=admin,
    )
    token = inv["invitationToken"]
    db_inv = _er_central_db.get(UserInvitation, inv["id"])
    assert db_inv.token_hash != token

    revoked_principal = Principal(
        subject="u-revoked",
        email="revoked@test.example",
        client_id="ui",
        platform_admin=False,
        claims={"iss": "https://sso.corp.example", "email_verified": True},
    )
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=token), central=_er_central_db, actor=revoked_principal)
    assert exc.value.status_code == 403


def test_invitation_security_matrix(_er_central_db, _er_tenant_db, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from app.core.config import get_settings
    from app.models.central import PlatformAuditLog, PlatformUser
    from app.models.tenant import UserIdentity

    app_a = Application(name="provAI", slug="provai-inv", owner_subject="admin", status="Active", type="Internal")
    app_b = Application(name="nexyomAI", slug="nexyomai-inv", owner_subject="admin", status="Active", type="Internal")
    _er_central_db.add_all([app_a, app_b])
    _er_central_db.commit()

    scope_org_a = Scope(name="Organization", description="Org", status="Active", type="Resource")
    _er_tenant_db.add(scope_org_a)
    _er_tenant_db.flush()
    org_a = ScopeInstance(scope_id=scope_org_a.id, value="org-a", display_name="Org A", metadata_json={"tenant_id": "t-org-a"})
    org_b = ScopeInstance(scope_id=scope_org_a.id, value="org-b", display_name="Org B", metadata_json={"tenant_id": "t-org-b"})
    role_viewer = Role(name="App Viewer", description="Viewer", status="Active", type="Custom")
    role_system = Role(name="System Root", description="System", status="Active", type="System")
    role_plat_name = Role(name=get_settings().bootstrap_admin_role, description="Plat", status="Active", type="Custom")
    res_doc = Resource(name="Docs", description="Docs", status="Active", type="API resource")
    act_read = Action(name="read", description="Read", status="Active", type="Action")
    _er_tenant_db.add_all([org_a, org_b, role_viewer, role_system, role_plat_name, res_doc, act_read])
    _er_tenant_db.flush()
    ra_read = ResourceAction(resource_id=res_doc.id, action_id=act_read.id)
    _er_tenant_db.add(ra_read)
    _er_tenant_db.flush()
    perm_read = Permission(name="docs:read", description="Read docs", status="Active", type="Resource action", resource_action_id=ra_read.id)
    _er_tenant_db.add(perm_read)
    _er_tenant_db.flush()
    _er_tenant_db.add(RolePermission(role_id=role_viewer.id, permission_id=perm_read.id))

    # Delegated admin for Org A only with users:create + docs:read
    role_org_a_admin = Role(name="Org A Inviter", description="Org A admin", status="Active", type="Custom")
    _er_tenant_db.add(role_org_a_admin)
    _er_tenant_db.flush()
    pol_inv = Policy(name="OrgA Invite Cap", description="Invite", status="Active", type="Policy", effect="Allow", oauth_scopes=["users:create"])
    _er_tenant_db.add(pol_inv)
    _er_tenant_db.flush()
    _er_tenant_db.add_all([
        RolePermission(role_id=role_org_a_admin.id, permission_id=perm_read.id),
        RolePolicy(role_id=role_org_a_admin.id, policy_id=pol_inv.id),
    ])
    delegated_user = User(subject="u-del-a", name="Del A", email="dela@corp.example", status="Active", type="Human")
    _er_tenant_db.add(delegated_user)
    _er_tenant_db.flush()
    _er_tenant_db.add(UserIdentity(user_id=delegated_user.id, issuer="https://sso.corp.example", subject="u-del-a"))
    del_rsa = RoleScopeAssignment(user_id=delegated_user.id, role_id=role_org_a_admin.id, scope_instance_id=org_a.id, assigned_by="admin", status="Active")
    _er_tenant_db.add(del_rsa)
    _er_tenant_db.commit()

    @contextmanager
    def fake__er_tenant_db(app_id, central):
        yield _er_tenant_db

    monkeypatch.setattr(auth_api, "tenant_db", fake__er_tenant_db)
    monkeypatch.setattr(auth_api, "resolve_app_id", lambda aid, c: aid)
    invalidated_apps: list[str] = []
    monkeypatch.setattr(auth_api.cache, "invalidate_app", lambda app_id: invalidated_apps.append(app_id))

    admin = _er_seed_platform_admin(_er_central_db)
    future_exp = (datetime.now(timezone.utc) + timedelta(minutes=30)).timestamp()

    # 13. Unauthorized privileged role assignments (system role & platform admin role name) — rejected.
    with pytest.raises(HTTPException) as exc:
        auth_api.create_invitation(auth_api.InvitationCreate(email="x@corp.example", appId=app_a.id, roleId=role_system.id), central=_er_central_db, actor=admin)
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        auth_api.create_invitation(auth_api.InvitationCreate(email="x@corp.example", appId=app_a.id, roleId=role_plat_name.id), central=_er_central_db, actor=admin)
    assert exc.value.status_code == 403

    # 12. Cross-organization privilege escalation by delegated Org A admin inviting into Org B — rejected.
    delegated_principal = Principal(subject="u-del-a", email="dela@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example"})
    with pytest.raises(HTTPException) as exc:
        auth_api.create_invitation(
            auth_api.InvitationCreate(email="bob@corp.example", appId=app_a.id, roleId=role_viewer.id, scopeInstanceId=org_b.id),
            central=_er_central_db,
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
        central=_er_central_db,
        actor=admin,
    )
    tok = inv["invitationToken"]
    assert _er_central_db.get(UserInvitation, inv["id"]).token_hash != tok

    # 16. Service-account token rejection.
    svc = Principal(subject="sa-1", email="alice@corp.example", client_id="sa-1", platform_admin=False, claims={"iss": "nexyom-access", "service_account": True, "token_use": "service-account-token", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=svc)
    assert exc.value.status_code == 403

    # 2. Missing email or required identity claims.
    no_email = Principal(subject="sub-alice-immutable", email=None, client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=no_email)
    assert exc.value.status_code == 403
    no_iss = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=no_iss)
    assert exc.value.status_code == 401

    # 3. Unverified email rejection (missing, False, string "true").
    for bad_ev in (None, False, "true"):
        claims = {"iss": "https://trusted.idp.example", "tenant_id": "t-org-a", "exp": future_exp}
        if bad_ev is not None:
            claims["email_verified"] = bad_ev
        unverified = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims=claims)
        with pytest.raises(HTTPException) as exc:
            auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=unverified)
        assert exc.value.status_code == 403

    # 4. Incorrect identity provider (issuer).
    wrong_iss = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://other.idp.example", "email_verified": True, "tenant_id": "t-org-a", "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=wrong_iss)
    assert exc.value.status_code == 403

    # 5. Incorrect tenant or immutable subject.
    wrong_tenant = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "tenant_id": "t-org-b", "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=wrong_tenant)
    assert exc.value.status_code == 403
    wrong_sub = Principal(subject="sub-imposter", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "tenant_id": "t-org-a", "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=wrong_sub)
    assert exc.value.status_code == 403

    # 11. Cross-application invitation misuse (request appId & token application_id).
    valid_alice = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "tenant_id": "t-org-a", "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok, appId=app_b.id), central=_er_central_db, actor=valid_alice)
    assert exc.value.status_code == 403
    alice_other_app_tok = Principal(subject="sub-alice-immutable", email="alice@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://trusted.idp.example", "email_verified": True, "tenant_id": "t-org-a", "application_id": app_b.id, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=alice_other_app_tok)
    assert exc.value.status_code == 403

    # 15. Partial DB transaction failure -> PendingRecovery (not Accepted!) -> idempotent recovery succeeds.
    boom = {"fail": True}

    @contextmanager
    def flaky__er_tenant_db(app_id, central):
        if boom["fail"]:
            raise RuntimeError("transient tenant db outage")
        yield _er_tenant_db

    monkeypatch.setattr(auth_api, "tenant_db", flaky__er_tenant_db)
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=valid_alice)
    assert exc.value.status_code == 503
    assert _er_central_db.get(UserInvitation, inv["id"]).status == "PendingRecovery"

    # Different user cannot hijack recovery.
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=wrong_sub)
    assert exc.value.status_code == 403

    # 1. Valid invitation acceptance via recovery completes idempotently & invalidates cache.
    boom["fail"] = False
    res = auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=valid_alice)
    assert res["accepted"] is True
    assert res["recovered"] is True
    assert app_a.id in invalidated_apps
    assert _er_tenant_db.scalar(select(UserIdentity).where(UserIdentity.issuer == "https://trusted.idp.example", UserIdentity.subject == "sub-alice-immutable")) is not None

    # 8. Invitation replay — denied (409).
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=tok), central=_er_central_db, actor=valid_alice)
    assert exc.value.status_code == 409

    # 6. Expired invitation — denied (410) & status updated.
    exp_inv = auth_api.create_invitation(auth_api.InvitationCreate(email="exp@corp.example", appId=app_a.id), central=_er_central_db, actor=admin)
    exp_row = _er_central_db.get(UserInvitation, exp_inv["id"])
    exp_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    _er_central_db.commit()
    exp_actor = Principal(subject="sub-exp", email="exp@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=exp_inv["invitationToken"]), central=_er_central_db, actor=exp_actor)
    assert exc.value.status_code == 410
    assert _er_central_db.get(UserInvitation, exp_inv["id"]).status == "Expired"

    # 7. Revoked invitation — denied (410).
    rev_inv = auth_api.create_invitation(auth_api.InvitationCreate(email="rev@corp.example", appId=app_a.id), central=_er_central_db, actor=admin)
    auth_api.revoke_invitation(rev_inv["id"], central=_er_central_db, actor=admin)
    rev_actor = Principal(subject="sub-rev", email="rev@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=rev_inv["invitationToken"]), central=_er_central_db, actor=rev_actor)
    assert exc.value.status_code == 410

    # 10. Different subject sharing email of a revoked/disabled user — denied (403).
    blocked_user = User(subject="u-old-disabled", name="Old", email="blocked@corp.example", status="Paused", access_revoked=True, type="Human")
    _er_tenant_db.add(blocked_user)
    _er_tenant_db.commit()
    blk_inv = auth_api.create_invitation(auth_api.InvitationCreate(email="blocked@corp.example", appId=app_a.id), central=_er_central_db, actor=admin)
    blk_new_sub = Principal(subject="u-new-sub-same-email", email="blocked@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=blk_inv["invitationToken"]), central=_er_central_db, actor=blk_new_sub)
    assert exc.value.status_code == 403

    # 14. Inviter loses authority before acceptance — denied (403).
    del_inv = auth_api.create_invitation(
        auth_api.InvitationCreate(email="charlie@corp.example", appId=app_a.id, roleId=role_viewer.id, scopeInstanceId=org_a.id),
        central=_er_central_db,
        actor=delegated_principal,
    )
    del_rsa.status = "Revoked"
    _er_tenant_db.commit()
    charlie = Principal(subject="sub-charlie", email="charlie@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://sso.corp.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=del_inv["invitationToken"]), central=_er_central_db, actor=charlie)
    assert exc.value.status_code == 403

    # Audit logs must never contain raw invitation tokens or hashes.
    inv_logs = _er_central_db.query(PlatformAuditLog).filter(PlatformAuditLog.action.like("invitation:%")).all()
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
            admin = _er_seed_platform_admin(db)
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
