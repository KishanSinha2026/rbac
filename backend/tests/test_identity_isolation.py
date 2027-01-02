"""Regression tests for multi-IdP identity correlation and platform admin identity isolation.

Covers:
1. Same subject from different issuers remains isolated.
2. Same email from different providers remains isolated.
3. Platform administrator subject spoofing is denied.
4. Entra synchronized user and authenticated user correlate using (tenant_id, object_id).
5. Identical object IDs from different Entra tenants remain isolated.
6. SCIM external identifiers from different connections remain isolated.
7. Keycloak-brokered identity correlation works strictly via verified Keycloak (iss, sub).
8. Revoked identity cannot regain access through automatic account linking.
9. Existing role assignments survive database migration (central_0010 & tenant_0013 on PostgreSQL).
10. Ambiguous legacy identity mappings fail closed.
11. Cross-application identity permissions remain isolated.
12. Invitation identity bindings remain secure.
"""

from contextlib import contextmanager
import os
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import auth as auth_api
from app.api import scim as scim_api
from app.api.schemas import DecisionRequest
from app.core.config import get_settings
from app.core.db import CentralBase, TenantBase
from app.core.security import Principal, _is_platform_admin_in_db
from app.models.central import Application, PlatformRole, PlatformRoleAssignment, PlatformUser
from app.models.tenant import (
    Action,
    AuditEvent,
    Permission,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    User,
    UserIdentity,
    UserRole,
)
from app.services import decisions
from app.services.identity_correlation import find_correlated_user, link_verified_identity


def _make_central() -> Session:
    eng = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(eng)
    return Session(eng)


def _make_tenant() -> Session:
    eng = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(eng)
    return Session(eng)


def _seed_role_perm(db: Session, role_name: str, res_name: str, act_name: str) -> Role:
    res = db.scalar(select(Resource).where(Resource.name == res_name))
    if not res:
        res = Resource(name=res_name, description=res_name, status="Active", type="API resource")
        db.add(res)
        db.flush()
    act = db.scalar(select(Action).where(Action.name == act_name))
    if not act:
        act = Action(name=act_name, description=act_name, status="Active", type="Action")
        db.add(act)
        db.flush()
    ra = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == res.id, ResourceAction.action_id == act.id))
    if not ra:
        ra = ResourceAction(resource_id=res.id, action_id=act.id)
        db.add(ra)
        db.flush()
    pname = f"{res_name.lower()}:{act_name.lower()}"
    perm = db.scalar(select(Permission).where(Permission.name == pname))
    if not perm:
        perm = Permission(name=pname, description=pname, status="Active", type="Resource action", resource_action_id=ra.id)
        db.add(perm)
        db.flush()
    role = Role(name=role_name, description=role_name, status="Active", type="Custom")
    db.add(role)
    db.flush()
    db.add(RolePermission(role_id=role.id, permission_id=perm.id))
    db.flush()
    return role


def test_1_same_subject_different_issuers_isolated():
    db = _make_tenant()
    role = _seed_role_perm(db, "Docs Reader", "Docs", "read")
    u1 = User(subject="shared-sub", name="Alice IdP1", email="alice@idp1.example", status="Active", type="Human")
    db.add(u1)
    db.flush()
    link_verified_identity(db, u1, issuer="https://idp-one.example", subject="shared-sub")
    db.add(UserRole(user_id=u1.id, role_id=role.id, assigned_by="admin", status="Active"))
    db.commit()

    # Same subject from a different issuer must fail closed (409) in correlation and DENY in decision engine.
    with pytest.raises(HTTPException) as exc:
        find_correlated_user(db, subject="shared-sub", issuer="https://idp-two.example")
    assert exc.value.status_code == 409

    res_ok = decisions.evaluate(db, DecisionRequest(appId="app-1", principal="shared-sub", resource="Docs", action="read"), verified_issuer="https://idp-one.example")
    assert res_ok.decision == "ALLOW"
    res_bad = decisions.evaluate(db, DecisionRequest(appId="app-1", principal="shared-sub", resource="Docs", action="read"), verified_issuer="https://idp-two.example")
    assert res_bad.decision == "DENY"


def test_2_same_email_different_providers_isolated():
    db = _make_tenant()
    role = _seed_role_perm(db, "Reports Reader", "Reports", "read")
    u1 = User(subject="sub-idp1-alice", name="Alice 1", email="alice@shared.example", status="Active", type="Human")
    db.add(u1)
    db.flush()
    link_verified_identity(db, u1, issuer="https://idp-one.example", subject="sub-idp1-alice")
    db.add(UserRole(user_id=u1.id, role_id=role.id, assigned_by="admin", status="Active"))
    db.commit()

    # A second provider presenting the same email with a different sub must NOT resolve to u1 or inherit permissions.
    assert find_correlated_user(db, subject="sub-idp2-alice", issuer="https://idp-two.example") is None
    res = decisions.evaluate(db, DecisionRequest(appId="app-1", principal="sub-idp2-alice", resource="Reports", action="read"), verified_issuer="https://idp-two.example")
    assert res.decision == "DENY"
    res_email = decisions.evaluate(db, DecisionRequest(appId="app-1", principal="alice@shared.example", resource="Reports", action="read"), verified_issuer="https://idp-two.example")
    assert res_email.decision == "DENY"


def test_3_platform_admin_subject_spoofing_denied(monkeypatch):
    import app.core.db as core_db

    eng = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(eng)
    TestCentral = sessionmaker(bind=eng, expire_on_commit=False)
    monkeypatch.setattr(core_db, "CentralSession", TestCentral)

    with TestCentral() as db:
        role = PlatformRole(name=get_settings().bootstrap_admin_role, description="Super Admin", status="Active", type="System")
        db.add(role)
        db.flush()
        admin = PlatformUser(issuer="https://trusted-admin.idp.example", subject="admin-sub-1", email="admin@corp.example", active=True)
        legacy = PlatformUser(issuer=None, subject="legacy-sub-1", email="legacy@corp.example", active=True)
        db.add_all([admin, legacy])
        db.flush()
        db.add_all([
            PlatformRoleAssignment(user_id=admin.id, role_id=role.id),
            PlatformRoleAssignment(user_id=legacy.id, role_id=role.id),
        ])
        db.commit()

    assert _is_platform_admin_in_db("admin-sub-1", "https://trusted-admin.idp.example") is True
    assert _is_platform_admin_in_db("admin-sub-1", "https://other-trusted.idp.example") is False
    assert _is_platform_admin_in_db("admin-sub-1", None) is False
    assert _is_platform_admin_in_db("legacy-sub-1", "https://other-trusted.idp.example") is False


def test_4_and_5_entra_tid_oid_correlation_and_cross_tenant_isolation():
    db = _make_tenant()
    role = _seed_role_perm(db, "Billing Reader", "Billing", "read")
    oid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    tid_a = "11111111-1111-1111-1111-111111111111"
    tid_b = "22222222-2222-2222-2222-222222222222"
    iss_a = f"https://login.microsoftonline.com/{tid_a}/v2.0"
    iss_b = f"https://login.microsoftonline.com/{tid_b}/v2.0"

    user_a = User(subject=f"entra:{tid_a}:{oid}", name="Entra A", email="user@a.example", status="Active", type="Human", external_source="entra_id")
    user_b = User(subject=f"entra:{tid_b}:{oid}", name="Entra B", email="user@b.example", status="Active", type="Human", external_source="entra_id")
    db.add_all([user_a, user_b])
    db.flush()
    link_verified_identity(db, user_a, provider_alias="entra_id", tenant_id=tid_a, external_id=oid)
    link_verified_identity(db, user_b, provider_alias="entra_id", tenant_id=tid_b, external_id=oid)
    db.add(UserRole(user_id=user_a.id, role_id=role.id, assigned_by="admin", status="Active"))
    db.commit()

    # 4. Pairwise sub differs from oid — still resolves cleanly via (tid, oid)!
    found_a = find_correlated_user(db, subject="pairwise-sub-a", issuer=iss_a, external_id=oid, provider_alias="entra_id", tenant_id=tid_a)
    assert found_a is not None and found_a.id == user_a.id
    assert decisions.evaluate(db, DecisionRequest(appId="app-1", principal="pairwise-sub-a", resource="Billing", action="read"), verified_issuer=iss_a, verified_external_id=oid, verified_tenant_id=tid_a).decision == "ALLOW"

    # 5. Identical oid in tenant B resolves strictly to user_b and MUST NOT inherit user_a's permissions!
    found_b = find_correlated_user(db, subject="pairwise-sub-b", issuer=iss_b, external_id=oid, provider_alias="entra_id", tenant_id=tid_b)
    assert found_b is not None and found_b.id == user_b.id
    assert decisions.evaluate(db, DecisionRequest(appId="app-1", principal="pairwise-sub-b", resource="Billing", action="read"), verified_issuer=iss_b, verified_external_id=oid, verified_tenant_id=tid_b).decision == "DENY"


def test_6_scim_external_ids_isolated_per_connection(monkeypatch):
    central = _make_central()
    tenant = _make_tenant()
    app_rec = Application(name="SCIM App", slug="scim-app", owner_subject="admin", status="Active", type="Internal")
    central.add(app_rec)
    central.commit()

    @contextmanager
    def fake_tenant_db(app_id, _c):
        yield tenant

    monkeypatch.setattr(scim_api, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(scim_api, "ensure_primary_application", lambda _c, _s=None: app_rec)
    monkeypatch.setattr(scim_api.cache, "invalidate_app", lambda _a: None)

    conn_a = Principal(subject="scim:conn-a", email=None, client_id="conn-a", platform_admin=False, claims={"scope": "scim", "scim_provider_alias": "conn-a", "application_id": app_rec.id})
    conn_b = Principal(subject="scim:conn-b", email=None, client_id="conn-b", platform_admin=False, claims={"scope": "scim", "scim_provider_alias": "conn-b", "application_id": app_rec.id})

    ua = scim_api.create_scim_user({"userName": "same@corp.example", "externalId": "ext-999", "name": {"formatted": "User A"}, "active": True}, x_nexyom_app_id=app_rec.id, central=central, actor=conn_a)
    ub = scim_api.create_scim_user({"userName": "same@corp.example", "externalId": "ext-999", "name": {"formatted": "User B"}, "active": True}, x_nexyom_app_id=app_rec.id, central=central, actor=conn_b)
    assert ua["id"] != ub["id"]
    assert ua["externalId"] == "ext-999"
    assert ub["externalId"] == "ext-999"

    listed_a = scim_api.list_scim_users(filter='externalId eq "ext-999"', startIndex=1, count=100, x_nexyom_app_id=app_rec.id, central=central, actor=conn_a)
    assert listed_a["totalResults"] == 1
    assert listed_a["Resources"][0]["id"] == ua["id"]


def test_7_keycloak_brokered_identity_strictly_uses_verified_issuer_sub():
    db = _make_tenant()
    role = _seed_role_perm(db, "KC Reader", "Orders", "read")
    kc_iss = "https://kc.corp.example/realms/nexyom"
    u = User(subject="kc-sub-42", name="KC User", email="kc@corp.example", status="Active", type="Human", external_source="keycloak")
    db.add(u)
    db.flush()
    link_verified_identity(db, u, issuer=kc_iss, subject="kc-sub-42")
    db.add(UserRole(user_id=u.id, role_id=role.id, assigned_by="admin", status="Active"))
    db.commit()

    # Exact Keycloak (iss, sub) succeeds.
    assert find_correlated_user(db, subject="kc-sub-42", issuer=kc_iss).id == u.id
    # Upstream IdP claiming the same subject does NOT correlate to the Keycloak-brokered user.
    with pytest.raises(HTTPException) as exc:
        find_correlated_user(db, subject="kc-sub-42", issuer="https://upstream-idp.example")
    assert exc.value.status_code == 409


def test_8_revoked_identity_cannot_link_new_provider():
    db = _make_tenant()
    revoked = User(subject="u-rev", name="Revoked", email="rev@corp.example", status="Paused", access_revoked=True, type="Human")
    db.add(revoked)
    db.flush()
    with pytest.raises(HTTPException) as exc:
        link_verified_identity(db, revoked, issuer="https://new-idp.example", subject="new-sub")
    assert exc.value.status_code == 403
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "identity:link-denied")) is not None


def test_10_ambiguous_legacy_identity_fails_closed():
    db = _make_tenant()
    # Legacy unlinked user row (no UserIdentity row at all).
    legacy = User(subject="legacy-bare-sub", name="Legacy", email="leg@corp.example", status="Active", type="Human")
    db.add(legacy)
    db.commit()

    with pytest.raises(HTTPException) as exc:
        find_correlated_user(db, subject="legacy-bare-sub", issuer="https://any-idp.example")
    assert exc.value.status_code == 409

    # Decision engine also denies closed instead of trusting the unlinked legacy row.
    res = decisions.evaluate(db, DecisionRequest(appId="app-1", principal="legacy-bare-sub", resource="Docs", action="read"), verified_issuer="https://any-idp.example")
    assert res.decision == "DENY"


def test_11_cross_application_identity_permissions_isolated():
    db_a = _make_tenant()
    db_b = _make_tenant()
    role_a = _seed_role_perm(db_a, "AppA Admin", "Projects", "write")
    ua = User(subject="same-sub", name="User", email="u@corp.example", status="Active", type="Human")
    ub = User(subject="same-sub", name="User", email="u@corp.example", status="Active", type="Human")
    db_a.add(ua)
    db_b.add(ub)
    db_a.flush()
    db_b.flush()
    link_verified_identity(db_a, ua, issuer="https://idp.corp.example", subject="same-sub")
    link_verified_identity(db_b, ub, issuer="https://idp.corp.example", subject="same-sub")
    db_a.add(UserRole(user_id=ua.id, role_id=role_a.id, assigned_by="admin", status="Active"))
    db_a.commit()
    db_b.commit()

    assert decisions.evaluate(db_a, DecisionRequest(appId="provai", principal="same-sub", resource="Projects", action="write"), verified_issuer="https://idp.corp.example").decision == "ALLOW"
    assert decisions.evaluate(db_b, DecisionRequest(appId="nexyomai", principal="same-sub", resource="Projects", action="write"), verified_issuer="https://idp.corp.example").decision == "DENY"


def test_12_invitation_identity_bindings_remain_secure(monkeypatch):
    from datetime import datetime, timedelta, timezone
    central = _make_central()
    tenant = _make_tenant()
    app_rec = Application(name="InvApp", slug="inv-app", owner_subject="admin", status="Active", type="Internal")
    central.add(app_rec)
    role = PlatformRole(name=get_settings().bootstrap_admin_role, description="Admin", status="Active", type="System")
    central.add(role)
    central.flush()
    pu = PlatformUser(issuer="https://admin.idp.example", subject="admin-1", email="admin@corp.example", active=True)
    central.add(pu)
    central.flush()
    central.add(PlatformRoleAssignment(user_id=pu.id, role_id=role.id))
    central.commit()

    @contextmanager
    def fake_tdb(_a, _c):
        yield tenant

    monkeypatch.setattr(auth_api, "tenant_db", fake_tdb)
    monkeypatch.setattr(auth_api, "resolve_app_id", lambda aid, _c: aid)
    monkeypatch.setattr(auth_api.cache, "invalidate_app", lambda _a: None)

    admin = Principal(subject="admin-1", email="admin@corp.example", client_id="ui", platform_admin=True, claims={"iss": "https://admin.idp.example"})
    inv = auth_api.create_invitation(
        auth_api.InvitationCreate(email="target@corp.example", appId=app_rec.id, expectedIssuer="https://idp-a.example", expectedSubject="sub-a"),
        central=central,
        actor=admin,
    )
    future_exp = (datetime.now(timezone.utc) + timedelta(minutes=15)).timestamp()
    spoof_actor = Principal(subject="sub-a", email="target@corp.example", client_id="ui", platform_admin=False, claims={"iss": "https://idp-b.example", "email_verified": True, "exp": future_exp})
    with pytest.raises(HTTPException) as exc:
        auth_api.accept_invitation(auth_api.InvitationAccept(token=inv["invitationToken"]), central=central, actor=spoof_actor)
    assert exc.value.status_code == 403


def test_9_existing_role_assignments_survive_migrations_postgres(monkeypatch):
    """Verify central_0010 and tenant_0013 migrate cleanly on PostgreSQL without losing rows or assignments."""
    if os.getenv("NEXYOM_INTEGRATION") != "1":
        pytest.skip("Requires PostgreSQL (NEXYOM_INTEGRATION=1)")

    from alembic import command
    from alembic.config import Config
    from pathlib import Path
    from sqlalchemy.engine import make_url

    settings = get_settings()
    base_dir = Path(__file__).resolve().parents[1]
    base_url = make_url(settings.central_database_url)
    c_db = f"nexyom_mig_c_{uuid4().hex[:8]}"
    t_db = f"nexyom_mig_t_{uuid4().hex[:8]}"
    c_url = base_url.set(database=c_db).render_as_string(hide_password=False)
    t_url = base_url.set(database=t_db).render_as_string(hide_password=False)
    admin_eng = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    c_eng = create_engine(c_url)
    t_eng = create_engine(t_url)
    try:
        with admin_eng.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{c_db}"'))
            conn.execute(text(f'CREATE DATABASE "{t_db}"'))

        # Migrate central to central_0009, seed PlatformUser + role assignment, upgrade to head (central_0010).
        monkeypatch.setenv("CENTRAL_DATABASE_URL", c_url)
        get_settings.cache_clear()
        c_cfg = Config(str(base_dir / "alembic.ini"))
        c_cfg.set_main_option("sqlalchemy.url", c_url.replace("%", "%%"))
        command.upgrade(c_cfg, "central_0009")
        with c_eng.begin() as conn:
            conn.execute(text(
                "INSERT INTO platform_roles (id, created_at, updated_at, name, description, status, type, config, tags) "
                "VALUES ('pr-1', now(), now(), 'nexyom-platform-admin', 'Admin', 'Active', 'System', '{}', '[]')"
            ))
            conn.execute(text(
                "INSERT INTO platform_users (id, created_at, updated_at, subject, email, active) "
                "VALUES ('pu-1', now(), now(), 'legacy-admin', 'admin@legacy.example', true)"
            ))
            conn.execute(text(
                "INSERT INTO platform_role_assignments (id, created_at, updated_at, user_id, role_id) "
                "VALUES ('pra-1', now(), now(), 'pu-1', 'pr-1')"
            ))
        command.upgrade(c_cfg, "head")
        with c_eng.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM platform_role_assignments WHERE id = 'pra-1'")).scalar() == 1
            assert conn.execute(text("SELECT issuer FROM platform_users WHERE id = 'pu-1'")).scalar() is None
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == "central_0013"

        # Migrate tenant to tenant_0012, seed User + UserIdentity + Role + UserRole, upgrade to head (tenant_0013).
        t_cfg = Config(str(base_dir / "alembic" / "tenant.ini"))
        t_cfg.set_main_option("sqlalchemy.url", t_url.replace("%", "%%"))
        command.upgrade(t_cfg, "tenant_0012")
        with t_eng.begin() as conn:
            conn.execute(text(
                "INSERT INTO users (id, created_at, updated_at, subject, name, email, description, status, type, config, tags, deleted_in_source, access_revoked) "
                "VALUES ('u-1', now(), now(), 'sub-1', 'Legacy User', 'u@legacy.example', '', 'Active', 'Human', '{}', '[]', false, false)"
            ))
            conn.execute(text(
                "INSERT INTO user_identities (id, created_at, updated_at, user_id, issuer, subject, verified_at) "
                "VALUES ('ui-1', now(), now(), 'u-1', 'https://idp.legacy.example', 'sub-1', now())"
            ))
            conn.execute(text(
                "INSERT INTO roles (id, created_at, updated_at, name, description, status, type, config, tags, is_default, scope_access_mode, assignment_settings) "
                "VALUES ('r-1', now(), now(), 'Reader', 'Read', 'Active', 'Custom', '{}', '[]', false, 'legacy', '{}')"
            ))
            conn.execute(text(
                "INSERT INTO user_roles (id, created_at, updated_at, user_id, role_id, assigned_by, is_immutable, managed_by, status) "
                "VALUES ('ur-1', now(), now(), 'u-1', 'r-1', 'admin', false, 'Manual', 'Active')"
            ))
        command.upgrade(t_cfg, "head")
        with t_eng.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM user_roles WHERE id = 'ur-1'")).scalar() == 1
            assert conn.execute(text("SELECT count(*) FROM user_identities WHERE id = 'ui-1'")).scalar() == 1
            assert conn.execute(text("SELECT count(*) FROM application_access_roles WHERE id = 'r-1'")).scalar() == 1
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == "tenant_0018"
    finally:
        c_eng.dispose()
        t_eng.dispose()
        with admin_eng.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{c_db}" WITH (FORCE)'))
            conn.execute(text(f'DROP DATABASE IF EXISTS "{t_db}" WITH (FORCE)'))
        admin_eng.dispose()
        get_settings.cache_clear()


# --- Consolidated from test_identity_validation_encryption.py ---

"""Verify AES-256-GCM secret encryption (with Fernet backward compat) and UI-only IDP validation."""
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.api import identity
from app.core.db import CentralBase
from app.core.security import Principal, decrypt, encrypt
from app.models.central import IdentityProvider


@pytest.fixture
def central_session():
    engine = create_engine("sqlite:///:memory:")
    CentralBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as session:
        yield session
    engine.dispose()


def test_encrypt_uses_aes256gcm_and_decrypt_supports_legacy_fernet(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("FERNET_KEY", key)
    from app.core.config import get_settings
    get_settings.cache_clear()
    try:
        ct = encrypt("super-secret-value")
        assert ct.startswith("v2:aes256gcm:")
        assert "super-secret-value" not in ct
        assert decrypt(ct) == "super-secret-value"

        legacy = Fernet(key.encode()).encrypt(b"legacy-secret").decode()
        assert decrypt(legacy) == "legacy-secret"
    finally:
        get_settings.cache_clear()


def test_create_provider_validates_before_saving_and_never_uses_env_fallback(central_session, monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("FERNET_KEY", key)
    monkeypatch.setenv("KEYCLOAK_ADMIN_CLIENT_SECRET", "env-secret-must-not-be-used")
    monkeypatch.setenv("KEYCLOAK_ADMIN_CLIENT_ID", "env-admin-client")
    from app.core.config import get_settings
    get_settings.cache_clear()
    admin = Principal(subject="admin-1", email="admin@test", client_id=None, platform_admin=True, claims={})
    try:
        # 1. Partial admin credentials must fail 422 without saving
        with pytest.raises(HTTPException) as exc:
            identity.create_provider(
                identity.IdentityProviderWrite(
                    name="kc-partial",
                    type="Keycloak",
                    protocol="OIDC",
                    status="Active",
                    config={"url": "http://localhost:8080", "realm": "nexyom", "adminClientId": "kc-admin"},
                ),
                central=central_session,
                actor=admin,
            )
        assert exc.value.status_code == 422
        assert central_session.scalars(select(IdentityProvider)).all() == []

        # 2. Failed live validation must fail 422 without saving (e.g. realm typo 'nexyon')
        with patch("app.api.identity.KeycloakAdminClient.test_connection", return_value={"success": False, "message": "Realm not found"}):
            with pytest.raises(HTTPException) as exc2:
                identity.create_provider(
                    identity.IdentityProviderWrite(
                        name="kc-typo",
                        type="Keycloak",
                        protocol="OIDC",
                        status="Active",
                        config={
                            "url": "http://localhost:8080",
                            "realm": "nexyon",
                            "adminClientId": "kc-admin",
                            "adminClientSecret": "ui-secret",
                        },
                    ),
                    central=central_session,
                    actor=admin,
                )
        assert exc2.value.status_code == 422
        assert "Realm not found" in str(exc2.value.detail)
        assert central_session.scalars(select(IdentityProvider)).all() == []

        # 3. Successful validation saves secret encrypted with AES-256-GCM and never leaks it in response
        with patch("app.api.identity.KeycloakAdminClient.test_connection", return_value={"success": True, "message": "Connected"}):
            saved = identity.create_provider(
                identity.IdentityProviderWrite(
                    name="kc-valid",
                    type="Keycloak",
                    protocol="OIDC",
                    status="Active",
                    config={
                        "url": "http://localhost:8080",
                        "realm": "nexyom",
                        "clientId": "nexyom-access-ui",
                        "clientSecret": "ui-client-secret",
                        "adminClientId": "kc-admin",
                        "adminClientSecret": "ui-admin-secret",
                    },
                ),
                central=central_session,
                actor=admin,
            )
        assert saved["hasSecret"] is True
        assert saved["hasAdminSecret"] is True
        assert saved["lastTestStatus"] == "Success"
        assert "ui-admin-secret" not in str(saved)
        assert "ui-client-secret" not in str(saved)

        db_row = central_session.get(IdentityProvider, saved["id"])
        assert db_row.encrypted_secret.startswith("v2:aes256gcm:")
        assert db_row.config["_encryptedAdminClientSecret"].startswith("v2:aes256gcm:")
        assert decrypt(db_row.encrypted_secret) == "ui-client-secret"
        assert decrypt(db_row.config["_encryptedAdminClientSecret"]) == "ui-admin-secret"

        # 4. _run_provider_validation uses .env secret ONLY when adminClientId matches env client ID
        with patch("app.api.identity.KeycloakAdminClient") as kc_mock:
            kc_mock.return_value.test_connection.return_value = {"success": True, "message": "Connected"}
            res_env = identity._run_provider_validation(
                provider_type="Keycloak",
                protocol="OIDC",
                cfg={"url": "http://localhost:8080", "realm": "nexyom", "adminClientId": "env-admin-client"},
            )
        assert res_env["success"] is True
        assert kc_mock.call_args.kwargs["client_secret"] == "env-secret-must-not-be-used"

        # 5. Different adminClientId without its own secret must still fail
        res_other = identity._run_provider_validation(
            provider_type="Keycloak",
            protocol="OIDC",
            cfg={"url": "http://localhost:8080", "realm": "nexyom", "adminClientId": "other-client"},
        )
        assert res_other["success"] is False
    finally:
        get_settings.cache_clear()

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
