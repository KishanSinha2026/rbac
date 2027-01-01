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
        ttl_seconds=300,
    )
    actor = Principal(subject="svc-1", email=None, client_id="svc-1", platform_admin=False, claims={})

    @contextmanager
    def fake_tenant_db(_app_id, _central):
        yield tenant_session

    with patch("app.api.governance_flows.ensure_primary_application", return_value=SimpleNamespace(id="app-1")), \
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
