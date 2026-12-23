"""Focused tests for delegated external grants, token exchange, break-glass, SAML brokering, and role-policy M2M."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api import external_grants as grants_api
from app.core.db import TenantBase
from app.models.tenant import (
    Action,
    BreakGlassRequest,
    ExternalAccessGrant,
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


def test_external_grant_evaluation_default_deny_and_deny_overrides(tenant_session):
    user = User(subject="u-1", name="Alice", status="Active", type="Human")
    group = Group(name="eng", status="Active", type="Local")
    role = Role(name="developer", status="Active", type="Custom")
    tenant_session.add_all([user, group, role])
    tenant_session.flush()
    tenant_session.add(UserGroup(user_id=user.id, group_id=group.id))
    tenant_session.add(GroupRoleMapping(group_id=group.id, role_id=role.id))

    # Default deny before any grant exists
    denied = grants_api._evaluate_grants(tenant_session, "u-1", "github", "repo:read", "nexyom/rbac")
    assert denied["decision"] == "DENY"

    # Allow via role grant scoped to nexyom/*
    allow_grant = ExternalAccessGrant(
        connector="github",
        principal_type="role",
        principal_id=role.id,
        scope_key="repo:read",
        resource_boundary="nexyom/*",
        effect="Allow",
        status="Active",
        granted_by="admin",
    )
    tenant_session.add(allow_grant)
    tenant_session.commit()

    allowed = grants_api._evaluate_grants(tenant_session, "u-1", "github", "repo:read", "nexyom/rbac")
    assert allowed["decision"] == "ALLOW"

    out_of_scope = grants_api._evaluate_grants(tenant_session, "u-1", "github", "repo:read", "other/repo")
    assert out_of_scope["decision"] == "DENY"

    # Explicit Deny overrides Allow
    deny_grant = ExternalAccessGrant(
        connector="github",
        principal_type="user",
        principal_id="u-1",
        scope_key="repo:read",
        resource_boundary="nexyom/secrets",
        effect="Deny",
        status="Active",
        granted_by="admin",
    )
    tenant_session.add(deny_grant)
    tenant_session.commit()
    assert grants_api._evaluate_grants(tenant_session, "u-1", "github", "repo:read", "nexyom/secrets")["decision"] == "DENY"

    # Revoked or expired grant denies immediately
    allow_grant.status = "Revoked"
    allow_grant.revoked_at = datetime.now(timezone.utc)
    tenant_session.commit()
    assert grants_api._evaluate_grants(tenant_session, "u-1", "github", "repo:read", "nexyom/rbac")["decision"] == "DENY"


def test_external_grant_service_account_and_expiry(tenant_session):
    sa = ServiceAccount(name="CI Bot", client_id="sa-ci-1", status="Active")
    tenant_session.add(sa)
    tenant_session.flush()
    tenant_session.add(ExternalAccessGrant(
        connector="aws",
        principal_type="service_account",
        principal_id=sa.client_id,
        scope_key="sts:assume_role",
        resource_boundary="arn:aws:iam::123456789012:role/DeployRole",
        effect="Allow",
        status="Active",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
        granted_by="admin",
    ))
    tenant_session.commit()
    assert grants_api._evaluate_grants(
        tenant_session,
        sa.client_id,
        "aws",
        "sts:assume_role",
        "arn:aws:iam::123456789012:role/DeployRole",
    )["decision"] == "DENY"


def test_delegated_token_mint_verify_audience_and_revocation(tenant_session):
    token, payload = delegated_tokens.mint_delegated_token(
        subject="alice",
        audience="connector:github",
        scopes=["repo:read"],
        actor_subject="svc-gateway",
        tenant_key="acme",
        ttl_seconds=300,
    )
    ok = delegated_tokens.verify_delegated_token(token, db=tenant_session, expected_audience="connector:github")
    assert ok["active"] is True
    assert ok["act"] == {"sub": "svc-gateway"}
    assert ok["tenant_id"] == "acme"

    wrong_aud = delegated_tokens.verify_delegated_token(token, db=tenant_session, expected_audience="connector:jira")
    assert wrong_aud["active"] is False

    tenant_session.add(RevokedToken(jti=payload["jti"], subject="alice", reason="incident", revoked_by="admin"))
    tenant_session.commit()
    revoked = delegated_tokens.verify_delegated_token(token, db=tenant_session, expected_audience="connector:github")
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

    # With oauth_scope matching the M2M Deny policy -> DENY!
    r2 = decisions.evaluate(
        tenant_session,
        DecisionRequest(
            appId="primary",
            principal="u-2",
            resource="reports",
            action="read",
            context={"oauth_scopes": ["reports:export"]},
        ),
    )
    assert r2.decision == "DENY"


def test_saml_to_oidc_broker_representation_and_break_glass_status():
    broker = identity_brokering.IdentityBroker(admin=SimpleNamespace())
    rep, ref, callback = broker.prepare_saml(
        "corp-adfs",
        "Corporate ADFS",
        {
            "entityId": "https://adfs.example.com/adfs/services/trust",
            "ssoUrl": "https://adfs.example.com/adfs/ls/",
            "idpCert": "MIID...",
            "wantAssertionsSigned": True,
        },
        "Active",
    )
    assert rep["providerId"] == "saml"
    assert rep["enabled"] is True
    assert rep["config"]["singleSignOnServiceUrl"] == "https://adfs.example.com/adfs/ls/"
    assert callback.endswith("/broker/corp-adfs/endpoint")
    assert ref == "https://adfs.example.com/adfs/services/trust"

    bg = BreakGlassRequest(
        kind="break_glass",
        requester_subject="ops-1",
        target_subject="prod-admin",
        reason="outage",
        duration_minutes=15,
        status="Approved",
        expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
    )
    from app.api.governance_flows import _bg_effective_status
    assert _bg_effective_status(bg) == "Expired"
