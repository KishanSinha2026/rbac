"""Focused tests for token exchange, SAML brokering, and role-policy M2M."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.db import TenantBase
from app.models.tenant import (
    Action,
    Group,
    GroupRoleMapping,
    Permission,
    Policy,
    PolicyCondition,
    Resource,
    ResourceAction,
    RevokedToken,
    Role,
    RolePermission,
    RolePolicy,
    ServiceAccount,
    User,
    UserGroup,
    UserRole,
)
from app.services import delegated_tokens, decisions, identity_brokering


@pytest.fixture
def tenant_session():
    engine = create_engine("sqlite:///:memory:")
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as session:
        yield session
    engine.dispose()


def test_delegated_token_mint_verify_audience_and_revocation(tenant_session):
    token, payload = delegated_tokens.mint_delegated_token(
        subject="alice",
        audience="service:reports",
        scopes=["reports:read"],
        actor_subject="svc-gateway",
        tenant_key="acme",
        ttl_seconds=300,
    )
    ok = delegated_tokens.verify_delegated_token(token, db=tenant_session, expected_audience="service:reports")
    assert ok["active"] is True
    assert ok["act"] == {"sub": "svc-gateway"}
    assert ok["tenant_id"] == "acme"

    wrong_aud = delegated_tokens.verify_delegated_token(token, db=tenant_session, expected_audience="service:billing")
    assert wrong_aud["active"] is False

    tenant_session.add(RevokedToken(jti=payload["jti"], subject="alice", reason="incident", revoked_by="admin"))
    tenant_session.commit()
    revoked = delegated_tokens.verify_delegated_token(token, db=tenant_session, expected_audience="service:reports")
    assert revoked["active"] is False
    assert "revoked" in revoked["reason"].lower()


def test_role_policy_m2m_and_oauth_scope_enforcement(tenant_session):
    user = User(subject="u-2", name="Bob", status="Active", type="Human")
    role = Role(name="analyst", status="Active", type="Custom")
    res = Resource(name="reports", status="Active", type="Domain")
    act = Action(name="read", status="Active", type="Standard")
    tenant_session.add_all([user, role, res, act])
    tenant_session.flush()
    link = ResourceAction(resource_id=res.id, action_id=act.id)
    tenant_session.add(link)
    tenant_session.flush()
    perm = Permission(name="reports:read", resource_action_id=link.id, status="Active", type="Action")
    tenant_session.add(perm)
    tenant_session.flush()
    tenant_session.add(UserRole(user_id=user.id, role_id=role.id, assigned_by="admin"))
    tenant_session.add(RolePermission(role_id=role.id, permission_id=perm.id))

    # Shared M2M Deny policy requiring OAuth scope
    deny_policy = Policy(
        name="Deny reports without scope",
        effect="Deny",
        priority=10,
        unconditional=True,
        status="Active",
        type="Policy",
        resource_id=res.id,
        action_id=act.id,
        oauth_scopes=["reports:export"],
    )
    tenant_session.add(deny_policy)
    tenant_session.flush()
    tenant_session.add(RolePolicy(role_id=role.id, policy_id=deny_policy.id, attached_by="admin"))
    tenant_session.commit()

    from app.api.schemas import DecisionRequest
    # Without matching oauth_scope, the M2M Deny policy does not match -> ALLOW from role grant
    r1 = decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-2", resource="reports", action="read"))
    assert r1.decision == "ALLOW"

    # Untrusted oauth_scopes inside client context MUST be ignored (fail closed -> ALLOW from role grant, Deny policy does not match).
    r_spoofed = decisions.evaluate(
        tenant_session,
        DecisionRequest(
            appId="primary",
            principal="u-2",
            resource="reports",
            action="read",
            context={"oauth_scopes": ["reports:export"]},
        ),
        verified_oauth_scopes=set(),
    )
    assert r_spoofed.decision == "ALLOW"

    # With verified oauth_scope matching the M2M Deny policy -> DENY!
    r2 = decisions.evaluate(
        tenant_session,
        DecisionRequest(
            appId="primary",
            principal="u-2",
            resource="reports",
            action="read",
        ),
        verified_oauth_scopes={"reports:export"},
    )
    assert r2.decision == "DENY"


def test_saml_to_oidc_broker_representation():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "adfs.example.com")])
    cert_pem = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )

    broker = identity_brokering.IdentityBroker(admin=SimpleNamespace())
    rep, ref, callback = broker.prepare_saml(
        "corp-adfs",
        "Corporate ADFS",
        {
            "entityId": "https://adfs.example.com/adfs/services/trust",
            "ssoUrl": "https://adfs.example.com/adfs/ls/",
            "idpCert": cert_pem,
            "wantAssertionsSigned": True,
        },
        "Active",
    )
    assert rep["providerId"] == "saml"
    assert rep["enabled"] is True
    assert rep["config"]["singleSignOnServiceUrl"] == "https://adfs.example.com/adfs/ls/"
    assert callback.endswith("/broker/corp-adfs/endpoint")
    assert ref == "https://adfs.example.com/adfs/services/trust"


def test_token_exchange_blocks_revoked_delegated_token(tenant_session):
    from contextlib import contextmanager
    from types import SimpleNamespace
    from unittest.mock import patch
    from fastapi import HTTPException
    from app.api.governance_flows import TokenExchangeRequest, oauth_token_exchange
    from app.core.security import Principal

    token, payload = delegated_tokens.mint_delegated_token(
        subject="alice",
        audience="service:a",
        scopes=["orders:read", "orders:write"],
        application_id="app-1",
        ttl_seconds=300,
    )
    actor = Principal(subject="svc-1", email=None, client_id="svc-1", platform_admin=False, claims={})

    @contextmanager
    def fake_tenant_db(_app_id, _central):
        yield tenant_session

    with patch("app.api.governance_flows.resolve_target_application", return_value=SimpleNamespace(id="app-1")), \
         patch("app.api.governance_flows.tenant_db", side_effect=fake_tenant_db):
        # Active token narrows scopes cleanly
        exchanged = oauth_token_exchange(
            TokenExchangeRequest(subjectToken=token, audience="service:b", scope="orders:read"),
            central=None,
            actor=actor,
        )
        assert exchanged["scope"] == "orders:read"

        # Widening scopes is rejected
        with pytest.raises(HTTPException) as widen_exc:
            oauth_token_exchange(
                TokenExchangeRequest(subjectToken=token, audience="service:b", scope="orders:read admin:all"),
                central=None,
                actor=actor,
            )
        assert widen_exc.value.status_code == 403

        # Revoking JTI blocks re-exchange with 401
        tenant_session.add(RevokedToken(jti=payload["jti"], subject="alice", reason="compromised", revoked_by="admin"))
        tenant_session.commit()
        with pytest.raises(HTTPException) as rev_exc:
            oauth_token_exchange(
                TokenExchangeRequest(subjectToken=token, audience="service:b", scope="orders:read"),
                central=None,
                actor=actor,
            )
        assert rev_exc.value.status_code == 401
        assert "revoked" in str(rev_exc.value.detail).lower()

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


def test_service_account_token_accepted_by_decode_token(_rf_tenant_db, monkeypatch):
    import hashlib
    sa = ServiceAccount(
        name="SVC",
        client_id="svc-test",
        client_secret_hash=hashlib.sha256(b"s").hexdigest(),
        allowed_audiences=[get_settings().keycloak_audience],
        oauth_scopes=["decisions:check"],
        status="Active",
    )
    _rf_tenant_db.add(sa)
    _rf_tenant_db.commit()

    token, _ = mint_delegated_token(
        subject="svc-test",
        audience=get_settings().keycloak_audience,
        scopes=["decisions:check"],
        application_id="app-1",
        token_type="service-account-token",
        extra_claims={"service_account": True},
    )

    @contextmanager
    def fake_central():
        yield None

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield _rf_tenant_db

    monkeypatch.setattr("app.core.db.CentralSession", fake_central)
    monkeypatch.setattr("app.services.tenants.ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1"))
    monkeypatch.setattr("app.services.tenants.resolve_app_id", lambda app_id, central: app_id)
    monkeypatch.setattr("app.services.tenants.tenant_db", fake_tenant_db)

    principal = decode_token(token)
    assert principal.subject == "svc-test"
    assert principal.platform_admin is False
    assert principal.claims.get("service_account") is True


def test_h01_to_h07_and_m02_m07_m08_regressions(tenant_session, monkeypatch):
    from datetime import datetime, timezone
    import hashlib
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.api import governance, governance_flows, scim
    from app.middleware.enforcement import NexyomEnforcementMiddleware
    from app.models.tenant import AuditEvent, LifecycleOutbox, Scope, User
    from app.services import outbox
    from app.services.ldap_connector import LDAPConnector

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield tenant_session

    monkeypatch.setattr("app.api.governance_flows.tenant_db", fake_tdb)
    monkeypatch.setattr("app.api.governance_flows.resolve_request_app_id", lambda *a, **kw: "app-1")
    monkeypatch.setattr("app.api.governance_flows.resolve_target_application", lambda *a, **kw: SimpleNamespace(id="app-1"))

    # H02: service account with empty oauth_scopes cannot request arbitrary scopes
    sa_empty = ServiceAccount(
        name="Empty SA",
        client_id="svc-empty",
        client_secret_hash=hashlib.sha256(b"pw").hexdigest(),
        allowed_audiences=["api-a"],
        oauth_scopes=[],
        status="Active",
    )
    tenant_session.add(sa_empty)
    tenant_session.commit()
    with pytest.raises(HTTPException) as h02_exc:
        governance_flows.issue_service_account_token(
            governance_flows.ServiceAccountTokenRequest(
                clientId="svc-empty", clientSecret="pw", appId="app-1", audience="api-a", scope="admin:all"
            ),
            central=None,
        )
    assert h02_exc.value.status_code == 403

    # H01: token exchange with empty source scopes cannot widen scopes
    empty_actor = Principal(subject="alice", email=None, client_id="ui", platform_admin=False, claims={})
    with pytest.raises(HTTPException) as h01_exc:
        governance_flows.oauth_token_exchange(
            governance_flows.TokenExchangeRequest(audience="api-a", scope="orders:write"),
            central=None,
            actor=empty_actor,
        )
    assert h01_exc.value.status_code == 403

    # H03: exchanged token binds application_id, passes decode_token, and fails cross-app introspect/exchange
    ext_actor = Principal(subject="alice", email=None, client_id="ui", platform_admin=False, claims={"scope": "orders:read"})
    exchanged = governance_flows.oauth_token_exchange(
        governance_flows.TokenExchangeRequest(audience=get_settings().keycloak_audience, scope="orders:read"),
        central=None,
        actor=ext_actor,
    )
    @contextmanager
    def fake_central():
        yield None
    monkeypatch.setattr("app.core.db.CentralSession", fake_central)
    monkeypatch.setattr("app.services.tenants.resolve_app_id", lambda aid, _c: aid)
    monkeypatch.setattr("app.services.tenants.tenant_db", fake_tdb)
    exch_principal = decode_token(exchanged["access_token"])
    assert exch_principal.subject == "alice"
    assert exch_principal.platform_admin is False
    assert exch_principal.claims["application_id"] == "app-1"

    monkeypatch.setattr("app.api.governance_flows.resolve_target_application", lambda *a, **kw: SimpleNamespace(id="app-2"))
    intro = governance_flows.oauth_introspect(
        governance_flows.TokenIntrospectRequest(token=exchanged["access_token"]),
        central=None,
        actor=ext_actor,
    )
    assert intro["active"] is False and intro["reason"] == "Application mismatch"
    with pytest.raises(HTTPException) as cross_exc:
        governance_flows.oauth_token_exchange(
            governance_flows.TokenExchangeRequest(subjectToken=exchanged["access_token"], audience="api-b", scope="orders:read"),
            central=None,
            actor=ext_actor,
        )
    assert cross_exc.value.status_code == 403

    # H04: externally issued OIDC subject token skips local HMAC check and goes straight to decode_token
    import base64, json
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps({"iss": "https://idp.example.test", "sub": "ext-user", "application_id": "app-1"}).encode()).rstrip(b"=").decode()
    fake_oidc = f"{hdr}.{pld}.sig"
    monkeypatch.setattr("app.api.governance_flows.resolve_target_application", lambda *a, **kw: SimpleNamespace(id="app-1"))
    monkeypatch.setattr(
        "app.api.governance_flows.decode_token",
        lambda tok: Principal(subject="ext-user", email=None, client_id="ext-ui", platform_admin=False, claims={"iss": "https://idp.example.test", "scope": "docs:read", "application_id": "app-1"}),
    )
    ext_exch = governance_flows.oauth_token_exchange(
        governance_flows.TokenExchangeRequest(subjectToken=fake_oidc, audience="api-a", scope="docs:read"),
        central=None,
        actor=ext_actor,
    )
    assert ext_exch["scope"] == "docs:read"

    # H05: legacy middleware refuses fail_closed=False
    with pytest.raises(ValueError, match="fail_closed=False"):
        NexyomEnforcementMiddleware(app=object(), rbac_api_url="https://rbac.example.test", fail_closed=False)

    # H07: unbound SCIM credential without ApplicationIdentityProvider link is denied (403)
    class _NoLinkCentral:
        def scalar(self, *a, **kw): return None
    scim_actor = Principal(subject="scim:shared", email=None, client_id="shared", platform_admin=False, claims={"scope": "scim", "scim_provider_alias": "shared", "scim_provider_id": "idp-scim-1"})
    monkeypatch.setattr("app.services.tenants.resolve_app_id", lambda aid, _c: aid)
    with pytest.raises(HTTPException) as scim_exc:
        scim._resolve_scim_app_id(_NoLinkCentral(), scim_actor, x_nexyom_app_id="app-1")
    assert scim_exc.value.status_code == 403

    # M02: authenticated plaintext LDAP is rejected in production
    monkeypatch.setattr("app.core.config.get_settings", lambda: SimpleNamespace(environment="production"))
    conn = LDAPConnector(config={"url": "ldap://ad.corp.test:389", "useSsl": False, "startTls": False, "authMethod": "Simple", "bindDn": "cn=svc", "baseDn": "dc=corp,dc=test"}, bind_password="pw")
    with pytest.raises(HTTPException) as ldap_exc:
        conn._validate_config()
    assert ldap_exc.value.status_code == 422

    # M07: delayed keycloak_logout is skipped if user access was already restored
    restored_u = User(subject="restored-sub", name="Restored", status="Active", type="Human", access_revoked=False, deleted_in_source=False)
    tenant_session.add(restored_u)
    tenant_session.flush()
    entry = LifecycleOutbox(event_type="user:revoke", target_system="keycloak_logout", target_ref="restored-sub", payload_json={"userId": restored_u.id})
    ok, msg = outbox._execute_delivery(tenant_session, entry, datetime.now(timezone.utc))
    assert ok is True and "already restored" in msg.lower()

    # M08: governance.create_scope_instance rejects system-locked scopes (403)
    sys_scope = Scope(name="Global", type="System", status="Active")
    tenant_session.add(sys_scope)
    tenant_session.commit()
    monkeypatch.setattr("app.api.governance.tenant_db", fake_tdb)
    monkeypatch.setattr("app.core.security.require_tenant_access", lambda *a, **kw: None)
    with pytest.raises(HTTPException) as gov_exc:
        governance.create_scope_instance("app-1", sys_scope.id, governance.ScopeInstanceInput(value="x"), central=None, actor=Principal(subject="admin", email=None, client_id="ui", platform_admin=True, claims={}))
    assert gov_exc.value.status_code == 403
