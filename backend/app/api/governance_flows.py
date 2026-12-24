"""Governance flows: Service Accounts, Break-Glass/Impersonation, RFC 8693 Token Exchange,
Token Introspection/Revocation, Role<->Policy M2M attachments, and Lifecycle Webhooks."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import get_central_db
from app.core.security import Principal, current_principal, decode_token, require_admin
from app.models.tenant import (
    AuditEvent,
    BreakGlassRequest,
    LifecycleWebhook,
    Policy,
    RevokedToken,
    Role,
    RolePolicy,
    ServiceAccount,
)
from app.services.cache import cache
from app.services.delegated_tokens import mint_delegated_token, verify_delegated_token
from app.services.external_connections import validate_http_url
from app.services.lifecycle_webhooks import _send_webhook, dispatch_lifecycle_event
from app.services.tenants import ensure_primary_application, tenant_db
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
    audience: str = "primary"
    scope: str = ""
    ttlSeconds: int = Field(default=300, ge=60, le=3600)


class BreakGlassCreate(BaseModel):
    kind: Literal["break_glass", "impersonation"] = "break_glass"
    targetSubject: str = Field(min_length=1, max_length=180)
    reason: str = Field(min_length=5, max_length=1000)
    scopeValue: str = ""
    requestedRoleId: str | None = None
    requestedScopes: list[str] = Field(default_factory=list)
    durationMinutes: int = Field(default=30, ge=5, le=240)
    tenantKey: str | None = None


class BreakGlassDecision(BaseModel):
    note: str = Field(default="", max_length=500)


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
def list_service_accounts(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        rows = db.scalars(select(ServiceAccount).order_by(ServiceAccount.created_at.desc())).all()
        return [_serialize_sa(r) for r in rows]


@router.post("/service-accounts", status_code=201)
def create_service_account(body: ServiceAccountWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def rotate_service_account_secret(sa_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def delete_service_account(sa_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        row = db.get(ServiceAccount, sa_id)
        if not row:
            raise HTTPException(status_code=404, detail="Service account not found")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, subject=row.client_id, action="service-account:delete", target=row.id, result="Changed", source="Admin API", category="ServiceAccount"))
        cache.invalidate_app(app.id)
        db.commit()
        return {"deleted": True, "id": sa_id}


@router.post("/service-accounts/token")
def issue_service_account_token(body: ServiceAccountTokenRequest, central: Session = Depends(get_central_db)):
    """Client-credentials endpoint returning a short-lived signed token narrowed to allowed audiences/scopes."""
    app = ensure_primary_application(central)
    with tenant_db(app.id, central) as db:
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
        if requested_scopes and allowed_scopes:
            narrowed = [s for s in requested_scopes if s in allowed_scopes]
            if len(narrowed) != len(requested_scopes):
                raise HTTPException(status_code=403, detail="Requested scope exceeds service account grant")
        else:
            narrowed = requested_scopes or allowed_scopes
        token, payload = mint_delegated_token(
            subject=row.client_id,
            audience=body.audience,
            scopes=narrowed,
            tenant_key=row.tenant_key,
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


# --- Break-Glass & Impersonation ---

def _bg_effective_status(row: BreakGlassRequest) -> str:
    if row.status == "Approved" and row.expires_at:
        exp = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc):
            return "Expired"
    return row.status


def _serialize_bg(row: BreakGlassRequest) -> dict:
    return {
        "id": row.id,
        "tenantKey": row.tenant_key,
        "kind": row.kind,
        "requesterSubject": row.requester_subject,
        "targetSubject": row.target_subject,
        "reason": row.reason,
        "scopeValue": row.scope_value,
        "requestedRoleId": row.requested_role_id,
        "requestedScopes": list(row.requested_scopes or []),
        "durationMinutes": row.duration_minutes,
        "status": _bg_effective_status(row),
        "approverSubject": row.approver_subject,
        "approvedAt": row.approved_at,
        "expiresAt": row.expires_at,
        "revokedAt": row.revoked_at,
        "revokedBy": row.revoked_by,
        "decisionNote": row.decision_note,
        "createdAt": row.created_at,
    }


@router.get("/break-glass")
def list_break_glass(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        rows = db.scalars(select(BreakGlassRequest).order_by(BreakGlassRequest.created_at.desc())).all()
        return [_serialize_bg(r) for r in rows]


@router.post("/break-glass", status_code=201)
def create_break_glass_request(body: BreakGlassCreate, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        row = BreakGlassRequest(
            tenant_key=(body.tenantKey or actor.tenant_id or "").strip() or None,
            kind=body.kind,
            requester_subject=actor.subject,
            target_subject=body.targetSubject.strip(),
            reason=body.reason.strip(),
            scope_value=body.scopeValue.strip(),
            requested_role_id=body.requestedRoleId or None,
            requested_scopes=[s.strip() for s in body.requestedScopes if s.strip()],
            duration_minutes=body.durationMinutes,
            status="Pending",
        )
        db.add(row)
        db.flush()
        db.add(AuditEvent(
            actor=actor.subject,
            subject=row.target_subject,
            tenant_key=row.tenant_key,
            action=f"{row.kind}:request",
            target=row.id,
            result="Changed",
            source="Governance API",
            category="BreakGlass",
            metadata_json={"reason": row.reason, "durationMinutes": row.duration_minutes},
        ))
        db.commit()
        return _serialize_bg(row)


@router.post("/break-glass/{req_id}/approve")
def approve_break_glass(req_id: str, body: BreakGlassDecision, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        row = db.get(BreakGlassRequest, req_id)
        if not row:
            raise HTTPException(status_code=404, detail="Break-glass request not found")
        if row.requester_subject == actor.subject:
            raise HTTPException(status_code=403, detail="Self-approval of break-glass or impersonation is prohibited")
        if row.status != "Pending":
            raise HTTPException(status_code=409, detail=f"Request cannot be approved from status '{row.status}'")
        now = datetime.now(timezone.utc)
        row.status = "Approved"
        row.approver_subject = actor.subject
        row.approved_at = now
        row.expires_at = now + timedelta(minutes=row.duration_minutes)
        row.decision_note = body.note.strip() or None
        db.add(AuditEvent(
            actor=actor.subject,
            subject=row.target_subject,
            tenant_key=row.tenant_key,
            action=f"{row.kind}:approve",
            target=row.id,
            result="Allowed",
            source="Governance API",
            category="BreakGlass",
            metadata_json={"requester": row.requester_subject, "expiresAt": row.expires_at.isoformat()},
        ))
        dispatch_lifecycle_event(db, "break_glass.approved", _serialize_bg(row))
        db.commit()
        return _serialize_bg(row)


@router.post("/break-glass/{req_id}/deny")
def deny_break_glass(req_id: str, body: BreakGlassDecision, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        row = db.get(BreakGlassRequest, req_id)
        if not row:
            raise HTTPException(status_code=404, detail="Break-glass request not found")
        row.status = "Denied"
        row.approver_subject = actor.subject
        row.decision_note = body.note.strip() or None
        db.add(AuditEvent(
            actor=actor.subject,
            subject=row.target_subject,
            action=f"{row.kind}:deny",
            target=row.id,
            result="Denied",
            source="Governance API",
            category="BreakGlass",
        ))
        db.commit()
        return _serialize_bg(row)


@router.post("/break-glass/{req_id}/revoke")
def revoke_break_glass(req_id: str, body: BreakGlassDecision, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        row = db.get(BreakGlassRequest, req_id)
        if not row:
            raise HTTPException(status_code=404, detail="Break-glass request not found")
        row.status = "Revoked"
        row.revoked_at = datetime.now(timezone.utc)
        row.revoked_by = actor.subject
        row.decision_note = body.note.strip() or row.decision_note
        db.add(AuditEvent(
            actor=actor.subject,
            subject=row.target_subject,
            action=f"{row.kind}:revoke",
            target=row.id,
            result="Denied",
            source="Governance API",
            category="BreakGlass",
        ))
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "break_glass.revoked", {"id": row.id, "targetSubject": row.target_subject})
        db.commit()
        return _serialize_bg(row)


# --- OAuth Token Exchange (RFC 8693), Introspection & Revocation ---

@router.post("/oauth/token-exchange")
def oauth_token_exchange(body: TokenExchangeRequest, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    """RFC 8693 token exchange narrowing a verified subject token to a target audience and subset of scopes."""
    if body.grantType != "urn:ietf:params:oauth:grant-type:token-exchange":
        raise HTTPException(status_code=400, detail="Unsupported grant_type; expected urn:ietf:params:oauth:grant-type:token-exchange")

    if body.subjectToken:
        if body.subjectToken.count(".") == 2:
            # First try verifying as a Nexyom delegated token; fall back to trusted IdP JWT verification.
            verified_local = verify_delegated_token(body.subjectToken)
            if verified_local.get("active"):
                subject = str(verified_local["sub"])
                tenant_key = verified_local.get("tenant_id") or actor.tenant_id
                source_scopes = str(verified_local.get("scope") or "").split()
            else:
                subject_principal = decode_token(body.subjectToken)
                subject = subject_principal.subject
                tenant_key = subject_principal.tenant_id or actor.tenant_id
                source_scopes = str(subject_principal.claims.get("scope") or "").split()
        else:
            raise HTTPException(status_code=400, detail="Malformed subject_token")
    else:
        subject = actor.subject
        tenant_key = actor.tenant_id
        source_scopes = str(actor.claims.get("scope") or "").split()

    requested_scopes = [s.strip() for s in body.scope.split() if s.strip()]
    if requested_scopes and source_scopes:
        denied = [s for s in requested_scopes if s not in source_scopes]
        if denied:
            raise HTTPException(status_code=403, detail=f"Cannot widen scopes during token exchange: {', '.join(denied)}")
        narrowed_scopes = requested_scopes
    else:
        narrowed_scopes = requested_scopes or source_scopes

    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        token, payload = mint_delegated_token(
            subject=subject,
            audience=body.audience,
            scopes=narrowed_scopes,
            actor_subject=actor.subject,
            tenant_key=tenant_key,
            ttl_seconds=body.ttlSeconds,
            token_type="exchanged-access-token",
        )
        db.add(AuditEvent(
            actor=actor.subject,
            subject=subject,
            tenant_key=tenant_key,
            action="oauth:token-exchange",
            target=body.audience,
            result="Allowed",
            source="Token Exchange",
            category="Authentication",
            metadata_json={"jti": payload["jti"], "scope": payload["scope"], "ttlSeconds": body.ttlSeconds},
        ))
        db.commit()
    return {
        "access_token": token,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "token_type": "Bearer",
        "expires_in": body.ttlSeconds,
        "scope": payload["scope"],
        "audience": payload["aud"],
        "jti": payload["jti"],
    }


@router.post("/oauth/introspect")
def oauth_introspect(body: TokenIntrospectRequest, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        return verify_delegated_token(body.token, db=db, expected_audience=body.audience)


@router.post("/oauth/revoke")
def oauth_revoke(body: TokenRevokeRequest, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "token.revoked", {"jti": body.jti, "subject": body.subject, "reason": body.reason})
        db.commit()
    return {"revoked": True, "jti": body.jti}


@router.get("/oauth/revoked")
def list_revoked_tokens(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        rows = db.scalars(select(RevokedToken).order_by(RevokedToken.created_at.desc()).limit(100)).all()
        return [
            {"id": r.id, "jti": r.jti, "subject": r.subject, "reason": r.reason, "revokedBy": r.revoked_by, "createdAt": r.created_at}
            for r in rows
        ]


# --- Role <-> Policy Many-to-Many ---

@router.get("/roles/{role_id}/policies")
def list_role_policies(role_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def attach_role_policy(role_id: str, body: RolePolicyAttach, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "policy.updated", {"roleId": role_id, "policyId": body.policyId, "action": "attached"})
        db.commit()
    return {"attached": True, "roleId": role_id, "policyId": body.policyId}


@router.delete("/roles/{role_id}/policies/{policy_id}")
def detach_role_policy(role_id: str, policy_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def list_webhooks(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        return [_serialize_webhook(r) for r in db.scalars(select(LifecycleWebhook).order_by(LifecycleWebhook.created_at.desc())).all()]


@router.post("/lifecycle/webhooks", status_code=201)
def create_webhook(body: WebhookWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    try:
        url = validate_http_url(body.url, "Webhook")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    app = ensure_primary_application(central, actor.subject)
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
def test_webhook(hook_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def delete_webhook(hook_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        row = db.get(LifecycleWebhook, hook_id)
        if not row:
            raise HTTPException(status_code=404, detail="Webhook not found")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="webhook:delete", target=hook_id, result="Changed", source="Admin API", category="Lifecycle"))
        db.commit()
    return {"deleted": True, "id": hook_id}
