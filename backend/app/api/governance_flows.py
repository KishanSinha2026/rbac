"""Governance flows: Service Accounts, RFC 8693 Token Exchange,
Token Introspection/Revocation, Role<->Policy M2M attachments, and Lifecycle Webhooks."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import get_central_db
from app.core.security import Principal, current_principal, decode_token, require_admin
from app.models.tenant import (
    AuditEvent,
    LifecycleWebhook,
    Policy,
    RevokedToken,
    Role,
    RolePolicy,
    ServiceAccount,
)
from app.services.cache import cache
from app.services.delegated_tokens import mint_delegated_token, verify_delegated_token
from app.core.url_validation import validate_http_url
from app.services.lifecycle_webhooks import _send_webhook, dispatch_lifecycle_event
from app.services.tenants import resolve_target_application, tenant_db, resolve_request_app_id
from app.services.vault_client import encrypt_dict


router = APIRouter(tags=["Enterprise Governance"])


# --- Schemas ---

class ServiceAccountWrite(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""
    tenantKey: str | None = Field(default=None, max_length=120)
    workloadIssuer: str | None = Field(default=None, max_length=500)
    workloadSubject: str | None = Field(default=None, max_length=240)
    allowedAudiences: list[str] = Field(default_factory=list)
    oauthScopes: list[str] = Field(default_factory=list)


class ServiceAccountTokenRequest(BaseModel):
    clientId: str
    clientSecret: str
    appId: str | None = None
    audience: str = "primary"
    scope: str = ""
    ttlSeconds: int = Field(default=300, ge=60, le=3600)


class TokenExchangeRequest(BaseModel):
    grantType: str = Field(default="urn:ietf:params:oauth:grant-type:token-exchange")
    subjectToken: str | None = None
    audience: str = Field(min_length=1, max_length=240)
    scope: str = ""
    ttlSeconds: int = Field(default=300, ge=60, le=900)


class TokenIntrospectRequest(BaseModel):
    token: str = Field(min_length=10)
    audience: str | None = None


class TokenRevokeRequest(BaseModel):
    jti: str = Field(min_length=4, max_length=180)
    subject: str = ""
    reason: str = "Revoked by administrator"


class RolePolicyAttach(BaseModel):
    policyId: str = Field(min_length=1)


class WebhookWrite(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    url: str = Field(min_length=8, max_length=500)
    events: list[str] = Field(default_factory=lambda: ["*"])
    signingSecret: str = ""
    enabled: bool = True


# --- Service Accounts ---

def _generate_client_secret() -> tuple[str, str, str]:
    raw = f"nx_sa_{secrets.token_urlsafe(32)}"
    return raw, raw[:14], hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _serialize_sa(row: ServiceAccount) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "description": row.description,
        "clientId": row.client_id,
        "hasSecret": bool(row.client_secret_hash),
        "secretPrefix": row.client_secret_prefix,
        "tenantKey": row.tenant_key,
        "workloadIssuer": row.workload_issuer,
        "workloadSubject": row.workload_subject,
        "allowedAudiences": list(row.allowed_audiences or []),
        "oauthScopes": list(row.oauth_scopes or []),
        "status": row.status,
        "lastUsedAt": row.last_used_at,
        "createdBy": row.created_by,
        "createdAt": row.created_at,
    }


@router.get("/service-accounts")
def list_service_accounts(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        rows = db.scalars(select(ServiceAccount).order_by(ServiceAccount.created_at.desc())).all()
        return [_serialize_sa(r) for r in rows]


@router.post("/service-accounts", status_code=201)
def create_service_account(body: ServiceAccountWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    raw_secret, prefix, digest = _generate_client_secret()
    client_id = f"sa-{secrets.token_hex(8)}"
    with tenant_db(app.id, central) as db:
        row = ServiceAccount(
            name=body.name.strip(),
            description=body.description.strip(),
            client_id=client_id,
            client_secret_prefix=prefix,
            client_secret_hash=digest,
            tenant_key=(body.tenantKey or "").strip() or None,
            workload_issuer=(body.workloadIssuer or "").strip() or None,
            workload_subject=(body.workloadSubject or "").strip() or None,
            allowed_audiences=[a.strip() for a in body.allowedAudiences if a.strip()],
            oauth_scopes=[s.strip() for s in body.oauthScopes if s.strip()],
            status="Active",
            created_by=actor.subject,
        )
        db.add(row)
        db.flush()
        db.add(AuditEvent(
            actor=actor.subject,
            subject=client_id,
            tenant_key=row.tenant_key,
            action="service-account:create",
            target=row.id,
            result="Changed",
            source="Admin API",
            category="ServiceAccount",
        ))
        db.commit()
        return {**_serialize_sa(row), "clientSecret": raw_secret}


@router.post("/service-accounts/{sa_id}/rotate-secret")
def rotate_service_account_secret(sa_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    raw_secret, prefix, digest = _generate_client_secret()
    with tenant_db(app.id, central) as db:
        row = db.get(ServiceAccount, sa_id)
        if not row:
            raise HTTPException(status_code=404, detail="Service account not found")
        row.client_secret_prefix = prefix
        row.client_secret_hash = digest
        db.add(AuditEvent(actor=actor.subject, subject=row.client_id, action="service-account:rotate-secret", target=row.id, result="Changed", source="Admin API", category="ServiceAccount"))
        db.commit()
        return {"clientId": row.client_id, "clientSecret": raw_secret, "secretPrefix": prefix}


@router.delete("/service-accounts/{sa_id}")
def delete_service_account(sa_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(ServiceAccount, sa_id)
        if not row:
            raise HTTPException(status_code=404, detail="Service account not found")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, subject=row.client_id, action="service-account:delete", target=row.id, result="Changed", source="Admin API", category="ServiceAccount"))
        db.commit()
        cache.invalidate_app(app.id)
        return {"deleted": True, "id": sa_id}


@router.post("/service-accounts/token")
def issue_service_account_token(body: ServiceAccountTokenRequest, request: Request = None, central: Session = Depends(get_central_db)):
    """Client-credentials endpoint returning a short-lived signed token narrowed to allowed app/audiences/scopes."""
    from app.services.tenants import resolve_app_id
    app_id = resolve_request_app_id(request, central, explicit_app_id=body.appId)
    with tenant_db(app_id, central) as db:
        row = db.scalar(select(ServiceAccount).where(ServiceAccount.client_id == body.clientId))
        if not row or row.status != "Active" or not row.client_secret_hash:
            raise HTTPException(status_code=401, detail="Invalid service account credentials")
        candidate_hash = hashlib.sha256(body.clientSecret.encode("utf-8")).hexdigest()
        if not secrets.compare_digest(candidate_hash, row.client_secret_hash):
            raise HTTPException(status_code=401, detail="Invalid service account credentials")
        if row.allowed_audiences and body.audience not in row.allowed_audiences:
            raise HTTPException(status_code=403, detail=f"Audience '{body.audience}' is not permitted for this service account")
        requested_scopes = [s.strip() for s in body.scope.split() if s.strip()]
        allowed_scopes = list(row.oauth_scopes or [])
        if requested_scopes:
            denied = [s for s in requested_scopes if s not in allowed_scopes]
            if denied:
                raise HTTPException(status_code=403, detail="Requested scope exceeds service account grant")
            narrowed = requested_scopes
        else:
            narrowed = allowed_scopes
        token, payload = mint_delegated_token(
            subject=row.client_id,
            audience=body.audience,
            scopes=narrowed,
            tenant_key=row.tenant_key,
            application_id=app_id,
            ttl_seconds=body.ttlSeconds,
            token_type="service-account-token",
            extra_claims={"service_account": True},
        )
        row.last_used_at = datetime.now(timezone.utc)
        db.add(AuditEvent(
            actor=row.client_id,
            subject=row.client_id,
            tenant_key=row.tenant_key,
            action="service-account:token-issued",
            target=body.audience,
            result="Allowed",
            source="Service Account Auth",
            category="Authentication",
            metadata_json={"jti": payload["jti"], "scope": payload["scope"]},
        ))
        db.commit()
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": body.ttlSeconds,
            "scope": payload["scope"],
            "audience": payload["aud"],
            "jti": payload["jti"],
        }


# --- OAuth Token Exchange (RFC 8693), Introspection & Revocation ---

def _allowed_exchange_audiences(app, source_sa: ServiceAccount | None = None) -> set[str]:
    """Compute the explicit set of target audiences permitted for token exchange in this application."""
    from app.core.config import get_settings
    allowed: set[str] = set()
    if source_sa is not None and source_sa.allowed_audiences:
        allowed.update(str(a).strip() for a in source_sa.allowed_audiences if str(a).strip())
    auth_cfg = getattr(app, "auth_config", None) or {}
    authz_cfg = getattr(app, "authorization_config", None) or {}
    if isinstance(auth_cfg, dict) and auth_cfg.get("jwtAudience"):
        allowed.add(str(auth_cfg["jwtAudience"]).strip())
    if isinstance(authz_cfg, dict) and isinstance(authz_cfg.get("allowedAudiences"), list):
        allowed.update(str(a).strip() for a in authz_cfg["allowedAudiences"] if str(a).strip())
    kc_aud = str(get_settings().keycloak_audience or "").strip()
    if kc_aud:
        allowed.add(kc_aud)
    return allowed


def _assert_active_subject_in_tenant(db: Session, subject: str, *, issuer: str | None, external_id: str | None, tenant_id: str | None, provider_alias: str | None) -> None:
    """Reject token exchange when the correlated identity is disabled, revoked, or deleted."""
    from app.models.tenant import User
    from app.services.identity_correlation import find_correlated_user
    user = None
    if issuer and issuer != "nexyom-access" or external_id:
        user = find_correlated_user(
            db,
            subject=subject,
            issuer=None if issuer == "nexyom-access" else issuer,
            external_id=external_id,
            provider_alias=provider_alias,
            tenant_id=tenant_id,
        )
    else:
        user = db.scalar(select(User).where(User.subject == subject))
    if user is not None and (user.status != "Active" or getattr(user, "access_revoked", False) or getattr(user, "deleted_in_source", False)):
        raise HTTPException(status_code=403, detail="Source identity is revoked, disabled, or deleted")


@router.post("/oauth/token-exchange")
def oauth_token_exchange(body: TokenExchangeRequest, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    """RFC 8693 token exchange narrowing a verified subject token to an authorized app/audience/scope/lifetime."""
    if body.grantType != "urn:ietf:params:oauth:grant-type:token-exchange":
        raise HTTPException(status_code=400, detail="Unsupported grant_type; expected urn:ietf:params:oauth:grant-type:token-exchange")

    from app.core.security import extract_verified_identity, extract_verified_oauth_scopes, require_tenant_access
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    # Requesting actor must independently be authorized for the target application.
    require_tenant_access(app.id, actor, central=central)
    actor_scopes = extract_verified_oauth_scopes(actor.claims)

    now_ts = int(datetime.now(timezone.utc).timestamp())
    origin_iss: str | None = None
    origin_ext: str | None = None
    origin_tid: str | None = None
    origin_alias: str | None = None
    source_exp: int | None = None
    source_sa: ServiceAccount | None = None

    with tenant_db(app.id, central) as db:
        if body.subjectToken:
            if body.subjectToken.count(".") != 2:
                raise HTTPException(status_code=400, detail="Malformed subject_token")
            import jwt as _jwt
            try:
                unverified_iss = str((_jwt.decode(body.subjectToken, options={"verify_signature": False}) or {}).get("iss") or "").rstrip("/")
            except Exception as exc:
                raise HTTPException(status_code=400, detail="Malformed subject_token") from exc
            if unverified_iss == "nexyom-access":
                # Local Nexyom delegated/exchanged/service-account token: verify HMAC, app boundary, and revocation strictly.
                verified_local = verify_delegated_token(
                    body.subjectToken,
                    db=db,
                    expected_application_id=app.id,
                )
                if not verified_local.get("active"):
                    reason = str(verified_local.get("reason") or "Invalid subject token")
                    code = 403 if reason == "Application mismatch" else 401
                    raise HTTPException(status_code=code, detail=reason)
                subject = str(verified_local["sub"])
                tenant_key = verified_local.get("tenant_id") or actor.tenant_id
                source_scopes = str(verified_local.get("scope") or "").split()
                source_exp = int(verified_local.get("exp")) if verified_local.get("exp") else None
                origin_iss = str(verified_local.get("origin_iss") or "").strip().rstrip("/") or None
                origin_ext = str(verified_local.get("origin_external_id") or "").strip() or None
                origin_tid = str(verified_local.get("origin_tenant_id") or tenant_key or "").strip() or None
                origin_alias = str(verified_local.get("origin_provider_alias") or "").strip() or None
                if verified_local.get("token_use") == "service-account-token":
                    source_sa = db.scalar(select(ServiceAccount).where(ServiceAccount.client_id == subject))
                    if not source_sa or source_sa.status != "Active":
                        raise HTTPException(status_code=401, detail="Source service account is inactive or removed")
                    if source_sa.allowed_audiences and body.audience not in source_sa.allowed_audiences:
                        raise HTTPException(status_code=403, detail=f"Audience '{body.audience}' is not permitted for source service account")
            else:
                # Externally signed OIDC token: verify directly via configured IdP JWKS/issuer/audience.
                subject_principal = decode_token(body.subjectToken)
                # Enforce FULL server-side application binding (handles tokens both WITH and WITHOUT application_id claim).
                require_tenant_access(app.id, subject_principal, central=central)
                subject = subject_principal.subject
                origin_iss, origin_ext, origin_tid, origin_alias = extract_verified_identity(subject_principal, central=central, app_id=app.id)
                tenant_key = origin_tid or subject_principal.tenant_id or actor.tenant_id
                source_scopes = sorted(extract_verified_oauth_scopes(subject_principal.claims))
                raw_exp = subject_principal.claims.get("exp")
                source_exp = int(raw_exp) if raw_exp is not None else None

            # Reject unauthorized delegation of another principal.
            if subject != actor.subject and not actor.platform_admin:
                if not (actor.claims.get("service_account") is True and ({"decisions:delegate", "rbac:delegate", "tokens:exchange"} & actor_scopes)):
                    raise HTTPException(status_code=403, detail="Not authorized to exchange another principal's token")
        else:
            subject = actor.subject
            origin_iss, origin_ext, origin_tid, origin_alias = extract_verified_identity(actor, central=central, app_id=app.id)
            tenant_key = origin_tid or actor.tenant_id
            source_scopes = sorted(actor_scopes)
            raw_exp = actor.claims.get("exp")
            source_exp = int(raw_exp) if raw_exp is not None else None
            if actor.claims.get("token_use") == "service-account-token":
                source_sa = db.scalar(select(ServiceAccount).where(ServiceAccount.client_id == subject))
                if not source_sa or source_sa.status != "Active":
                    raise HTTPException(status_code=401, detail="Service account is inactive or removed")

        # Reject expired source tokens before minting.
        if source_exp is not None and source_exp <= now_ts:
            raise HTTPException(status_code=401, detail="Source token has expired")

        # Enforce active, non-revoked source identity (unless service account already verified above).
        if source_sa is None and not (actor.platform_admin and not body.subjectToken):
            _assert_active_subject_in_tenant(
                db,
                subject,
                issuer=origin_iss,
                external_id=origin_ext,
                tenant_id=origin_tid,
                provider_alias=origin_alias,
            )

        # Enforce explicit authorized audience policy.
        allowed_auds = _allowed_exchange_audiences(app, source_sa=source_sa)
        if body.audience not in allowed_auds:
            raise HTTPException(status_code=403, detail=f"Target audience '{body.audience}' is not authorized for this application")

        requested_scopes = [s.strip() for s in body.scope.split() if s.strip()]
        if requested_scopes:
            denied = [s for s in requested_scopes if s not in source_scopes]
            if denied:
                raise HTTPException(status_code=403, detail=f"Cannot widen scopes during token exchange: {', '.join(denied)}")
            narrowed_scopes = requested_scopes
        else:
            narrowed_scopes = source_scopes

        effective_ttl = min(body.ttlSeconds, source_exp - now_ts) if source_exp is not None else body.ttlSeconds
        try:
            token, payload = mint_delegated_token(
                subject=subject,
                audience=body.audience,
                scopes=narrowed_scopes,
                actor_subject=actor.subject,
                tenant_key=tenant_key,
                application_id=app.id,
                ttl_seconds=effective_ttl,
                max_exp=source_exp,
                token_type="exchanged-access-token",
                origin_issuer=origin_iss if origin_iss != "nexyom-access" else None,
                origin_provider_alias=origin_alias,
                origin_external_id=origin_ext,
                origin_tenant_id=origin_tid,
            )
        except ValueError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        db.add(AuditEvent(
            actor=actor.subject,
            subject=subject,
            tenant_key=tenant_key,
            action="oauth:token-exchange",
            target=body.audience,
            result="Allowed",
            source="Token Exchange",
            category="Authentication",
            metadata_json={"jti": payload["jti"], "scope": payload["scope"], "ttlSeconds": effective_ttl, "originIssuer": origin_iss},
        ))
        db.commit()
    return {
        "access_token": token,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "token_type": "Bearer",
        "expires_in": payload["exp"] - now_ts,
        "scope": payload["scope"],
        "audience": payload["aud"],
        "jti": payload["jti"],
    }


@router.post("/oauth/introspect")
def oauth_introspect(body: TokenIntrospectRequest, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        return verify_delegated_token(body.token, db=db, expected_audience=body.audience, expected_application_id=app.id)


@router.post("/oauth/revoke")
def oauth_revoke(body: TokenRevokeRequest, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        if not db.scalar(select(RevokedToken.id).where(RevokedToken.jti == body.jti)):
            db.add(RevokedToken(jti=body.jti, subject=body.subject, reason=body.reason, revoked_by=actor.subject))
        db.add(AuditEvent(
            actor=actor.subject,
            subject=body.subject or None,
            action="oauth:token-revoke",
            target=body.jti,
            result="Denied",
            source="Admin API",
            category="Security",
            metadata_json={"reason": body.reason},
        ))
        db.commit()
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "token.revoked", {"jti": body.jti, "subject": body.subject, "reason": body.reason})
        db.commit()
    return {"revoked": True, "jti": body.jti}


@router.get("/oauth/revoked")
def list_revoked_tokens(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        rows = db.scalars(select(RevokedToken).order_by(RevokedToken.created_at.desc()).limit(100)).all()
        return [
            {"id": r.id, "jti": r.jti, "subject": r.subject, "reason": r.reason, "revokedBy": r.revoked_by, "createdAt": r.created_at}
            for r in rows
        ]


# --- Role <-> Policy Many-to-Many ---

@router.get("/roles/{role_id}/policies")
def list_role_policies(role_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        role = db.get(Role, role_id)
        if not role:
            raise HTTPException(status_code=404, detail="Role not found")
        linked_ids = set(db.scalars(select(RolePolicy.policy_id).where(RolePolicy.role_id == role_id)).all())
        legacy_policies = db.scalars(select(Policy).where(Policy.role_id == role_id)).all()
        linked_policies = db.scalars(select(Policy).where(Policy.id.in_(linked_ids))).all() if linked_ids else []
        seen = {}
        for p in [*legacy_policies, *linked_policies]:
            seen[p.id] = {
                "id": p.id,
                "name": p.name,
                "effect": p.effect,
                "priority": p.priority,
                "status": p.status,
                "oauthScopes": list(getattr(p, "oauth_scopes", None) or []),
                "externalCapabilities": list(getattr(p, "external_capabilities", None) or []),
                "attachmentType": "m2m" if p.id in linked_ids else "direct",
            }
        return list(seen.values())


@router.post("/roles/{role_id}/policies", status_code=201)
def attach_role_policy(role_id: str, body: RolePolicyAttach, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        role = db.get(Role, role_id)
        policy = db.get(Policy, body.policyId)
        if not role or not policy:
            raise HTTPException(status_code=404, detail="Role or policy not found")
        if role.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System roles cannot be modified")
        if policy.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System policies cannot be modified")
        existing = db.scalar(select(RolePolicy.id).where(RolePolicy.role_id == role_id, RolePolicy.policy_id == body.policyId))
        if existing:
            raise HTTPException(status_code=409, detail="Policy is already attached to this role")
        db.add(RolePolicy(role_id=role_id, policy_id=body.policyId, attached_by=actor.subject))
        db.add(AuditEvent(actor=actor.subject, action="role-policy:attach", target=f"{role_id}:{body.policyId}", result="Changed", source="Admin API", category="RBAC", policy_id=body.policyId))
        db.commit()
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "policy.updated", {"roleId": role_id, "policyId": body.policyId, "action": "attached"})
        db.commit()
    return {"attached": True, "roleId": role_id, "policyId": body.policyId}


@router.delete("/roles/{role_id}/policies/{policy_id}")
def detach_role_policy(role_id: str, policy_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        role = db.get(Role, role_id)
        policy = db.get(Policy, policy_id)
        if role and role.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System roles cannot be modified")
        if policy and policy.type in {"System", "Built-in"}:
            raise HTTPException(status_code=403, detail="System policies cannot be modified")
        row = db.scalar(select(RolePolicy).where(RolePolicy.role_id == role_id, RolePolicy.policy_id == policy_id))
        if not row:
            raise HTTPException(status_code=404, detail="Role-policy link not found")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="role-policy:detach", target=f"{role_id}:{policy_id}", result="Changed", source="Admin API", category="RBAC", policy_id=policy_id))
        db.commit()
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "policy.updated", {"roleId": role_id, "policyId": policy_id, "action": "detached"})
        db.commit()
    return {"detached": True, "roleId": role_id, "policyId": policy_id}


# --- Lifecycle Webhooks ---

def _serialize_webhook(row: LifecycleWebhook) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "url": row.url,
        "events": list(row.events or []),
        "hasSecret": bool(row.encrypted_secret),
        "enabled": row.enabled,
        "lastStatus": row.last_status,
        "lastSentAt": row.last_sent_at,
        "lastMessage": row.last_message,
        "createdAt": row.created_at,
    }


@router.get("/lifecycle/webhooks")
def list_webhooks(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        return [_serialize_webhook(r) for r in db.scalars(select(LifecycleWebhook).order_by(LifecycleWebhook.created_at.desc())).all()]


@router.post("/lifecycle/webhooks", status_code=201)
def create_webhook(body: WebhookWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    try:
        url = validate_http_url(body.url, "Webhook")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = LifecycleWebhook(
            name=body.name.strip(),
            url=url,
            events=[e.strip() for e in body.events if e.strip()] or ["*"],
            encrypted_secret=encrypt_dict({"signingSecret": body.signingSecret.strip()}) if body.signingSecret.strip() else None,
            enabled=body.enabled,
        )
        db.add(row)
        db.flush()
        db.add(AuditEvent(actor=actor.subject, action="webhook:create", target=row.id, result="Changed", source="Admin API", category="Lifecycle"))
        db.commit()
        return _serialize_webhook(row)


@router.post("/lifecycle/webhooks/{hook_id}/test")
def test_webhook(hook_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(LifecycleWebhook, hook_id)
        if not row:
            raise HTTPException(status_code=404, detail="Webhook not found")
        ok, msg = _send_webhook(row, "webhook.test", {"triggeredBy": actor.subject})
        row.last_sent_at = datetime.now(timezone.utc)
        row.last_status = "Success" if ok else "Failed"
        row.last_message = msg
        db.commit()
        return {"success": ok, "message": msg, "webhook": _serialize_webhook(row)}


@router.delete("/lifecycle/webhooks/{hook_id}")
def delete_webhook(hook_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(LifecycleWebhook, hook_id)
        if not row:
            raise HTTPException(status_code=404, detail="Webhook not found")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="webhook:delete", target=hook_id, result="Changed", source="Admin API", category="Lifecycle"))
        db.commit()
    return {"deleted": True, "id": hook_id}
