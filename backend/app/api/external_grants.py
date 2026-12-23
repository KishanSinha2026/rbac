"""Delegated external access scopes, grants, evaluation, and short-lived credential issuance."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import fnmatch
from typing import Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query
import httpx
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import get_central_db
from app.core.security import Principal, current_principal, require_admin
from app.models.central import ExternalConnectionConfig
from app.models.tenant import (
    AuditEvent,
    AuthorizationDecision,
    ExternalAccessGrant,
    ExternalConnectorScope,
    GroupRoleMapping,
    GroupRoleScopeAssignment,
    RoleScopeAssignment,
    ServiceAccount,
    User,
    UserGroup,
    UserRole,
)
from app.services.cache import cache
from app.services.delegated_tokens import mint_delegated_token
from app.services.external_connections import _http_client, _parse_aws_error, _parse_aws_xml, _sign_aws_sts_request, _xml_text
from app.services.lifecycle_webhooks import dispatch_lifecycle_event
from app.services.tenants import ensure_primary_application, tenant_db
from app.services.vault_client import decrypt_dict


router = APIRouter(prefix="/external-grants", tags=["Delegated External Access"])

DEFAULT_CONNECTOR_SCOPES = [
    ("aws", "sts:assume_role", "Assume IAM Role", "Delegate short-lived STS AssumeRole access scoped to a Role ARN", "delegate"),
    ("aws", "s3:read", "S3 Read Access", "Read objects and metadata within the scoped bucket/prefix boundary", "read"),
    ("aws", "s3:write", "S3 Write Access", "Write objects within the scoped bucket/prefix boundary", "write"),
    ("github", "repo:read", "Repository Read", "Read code, metadata, and pull requests in the scoped repo/org", "read"),
    ("github", "repo:write", "Repository Write", "Create branches, commits, and pull requests in the scoped repo/org", "write"),
    ("github", "org:read", "Organization Read", "Read GitHub organization membership and teams", "read"),
    ("jira", "project:read", "Project Read", "Read Jira issues and metadata in the scoped project key", "read"),
    ("jira", "issue:write", "Issue Write", "Create and transition Jira issues in the scoped project key", "write"),
    ("confluence", "space:read", "Space Read", "Read Confluence pages in the scoped space key", "read"),
    ("confluence", "page:write", "Page Write", "Create and update Confluence pages in the scoped space key", "write"),
]


class ConnectorScopeWrite(BaseModel):
    connector: str = Field(min_length=2, max_length=64)
    scopeKey: str = Field(min_length=2, max_length=180)
    displayName: str = Field(min_length=2, max_length=180)
    description: str = ""
    actionType: Literal["read", "write", "admin", "delegate"] = "read"


class ExternalGrantWrite(BaseModel):
    connector: str = Field(min_length=2, max_length=64)
    principalType: Literal["user", "group", "role", "service_account"]
    principalId: str = Field(min_length=1, max_length=180)
    scopeKey: str = Field(min_length=2, max_length=180)
    resourceBoundary: str = Field(default="*", min_length=1, max_length=500)
    oauthScopes: list[str] = Field(default_factory=list)
    effect: Literal["Allow", "Deny"] = "Allow"
    maxTtlSeconds: int = Field(default=900, ge=60, le=3600)
    expiresInHours: int | None = Field(default=None, ge=1, le=8760)
    tenantKey: str | None = Field(default=None, max_length=120)


class GrantRevokeRequest(BaseModel):
    reason: str = Field(default="Revoked by administrator", max_length=500)


class GrantEvaluateRequest(BaseModel):
    subject: str | None = None
    connector: str = Field(min_length=2, max_length=64)
    scopeKey: str = Field(min_length=2, max_length=180)
    resource: str = Field(default="*", min_length=1, max_length=500)
    tenantKey: str | None = None


class IssueCredentialsRequest(BaseModel):
    grantId: str | None = None
    connector: str = Field(min_length=2, max_length=64)
    scopeKey: str = Field(min_length=2, max_length=180)
    resource: str = Field(default="*", min_length=1, max_length=500)
    ttlSeconds: int = Field(default=900, ge=60, le=3600)
    tenantKey: str | None = None


def _seed_default_scopes(db: Session) -> None:
    existing = {(s.connector, s.scope_key) for s in db.scalars(select(ExternalConnectorScope)).all()}
    added = False
    for connector, scope_key, name, desc, action_type in DEFAULT_CONNECTOR_SCOPES:
        if (connector, scope_key) not in existing:
            db.add(ExternalConnectorScope(
                connector=connector,
                scope_key=scope_key,
                display_name=name,
                description=desc,
                action_type=action_type,
                status="Active",
            ))
            added = True
    if added:
        db.flush()


def _serialize_scope(row: ExternalConnectorScope) -> dict:
    return {
        "id": row.id,
        "connector": row.connector,
        "scopeKey": row.scope_key,
        "displayName": row.display_name,
        "description": row.description,
        "actionType": row.action_type,
        "status": row.status,
    }


def _effective_status(grant: ExternalAccessGrant) -> str:
    if grant.status == "Revoked" or grant.revoked_at:
        return "Revoked"
    if grant.expires_at:
        exp = grant.expires_at if grant.expires_at.tzinfo else grant.expires_at.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc):
            return "Expired"
    return grant.status


def _serialize_grant(grant: ExternalAccessGrant) -> dict:
    return {
        "id": grant.id,
        "tenantKey": grant.tenant_key,
        "connector": grant.connector,
        "principalType": grant.principal_type,
        "principalId": grant.principal_id,
        "scopeKey": grant.scope_key,
        "resourceBoundary": grant.resource_boundary,
        "oauthScopes": list(grant.oauth_scopes or []),
        "effect": grant.effect,
        "maxTtlSeconds": grant.max_ttl_seconds,
        "expiresAt": grant.expires_at,
        "status": _effective_status(grant),
        "grantedBy": grant.granted_by,
        "revokedAt": grant.revoked_at,
        "revokedBy": grant.revoked_by,
        "revokedReason": grant.revoked_reason,
        "createdAt": grant.created_at,
    }


def _boundary_matches(boundary: str, requested: str) -> bool:
    pattern = (boundary or "*").strip()
    target = (requested or "*").strip()
    if pattern == "*":
        return True
    if pattern == target:
        return True
    return fnmatch.fnmatchcase(target, pattern)


def _evaluate_grants(
    db: Session,
    subject: str,
    connector: str,
    scope_key: str,
    resource: str,
    tenant_key: str | None = None,
) -> dict:
    """Default-deny delegated grant evaluator with Deny-overrides across user, groups, roles, and service accounts."""
    norm_connector = connector.strip().lower()
    norm_scope = scope_key.strip()
    now = datetime.now(timezone.utc)

    # Resolve matching principal identifiers
    principal_refs: list[tuple[str, set[str]]] = [("user", {subject})]
    user = db.scalar(select(User).where((User.subject == subject) | (User.id == subject) | (User.email == subject)))
    if user:
        if user.status != "Active" or getattr(user, "access_revoked", False) or getattr(user, "deleted_in_source", False):
            return {"decision": "DENY", "reason": "Principal is inactive or revoked", "matchedGrant": None, "trace": ["User inactive/revoked"]}
        principal_refs[0][1].update({user.id, user.subject})
        group_ids = set(db.scalars(select(UserGroup.group_id).where(UserGroup.user_id == user.id)).all())
        if group_ids:
            principal_refs.append(("group", group_ids))
        role_ids = set(db.scalars(select(UserRole.role_id).where(UserRole.user_id == user.id)).all())
        role_ids |= set(db.scalars(select(RoleScopeAssignment.role_id).where(RoleScopeAssignment.user_id == user.id)).all())
        if group_ids:
            role_ids |= set(db.scalars(select(GroupRoleMapping.role_id).where(GroupRoleMapping.group_id.in_(group_ids))).all())
            role_ids |= set(db.scalars(select(GroupRoleScopeAssignment.role_id).where(GroupRoleScopeAssignment.group_id.in_(group_ids))).all())
        if role_ids:
            principal_refs.append(("role", role_ids))

    sa = db.scalar(select(ServiceAccount).where((ServiceAccount.client_id == subject) | (ServiceAccount.id == subject)))
    if sa:
        if sa.status != "Active":
            return {"decision": "DENY", "reason": "Service account is inactive", "matchedGrant": None, "trace": ["Service account inactive"]}
        principal_refs.append(("service_account", {sa.id, sa.client_id}))

    candidates = db.scalars(
        select(ExternalAccessGrant).where(
            ExternalAccessGrant.connector == norm_connector,
            ExternalAccessGrant.status == "Active",
        )
    ).all()

    matched_allows: list[ExternalAccessGrant] = []
    matched_denies: list[ExternalAccessGrant] = []
    trace = [f"Connector: {norm_connector}", f"Scope: {norm_scope}", f"Resource: {resource}"]

    for g in candidates:
        if g.revoked_at:
            continue
        if g.expires_at:
            exp = g.expires_at if g.expires_at.tzinfo else g.expires_at.replace(tzinfo=timezone.utc)
            if exp <= now:
                continue
        if g.tenant_key and g.tenant_key != tenant_key:
            continue
        if g.scope_key != "*" and g.scope_key != norm_scope:
            continue
        if not _boundary_matches(g.resource_boundary, resource):
            continue
        if not any(g.principal_type == ptype and g.principal_id in pids for ptype, pids in principal_refs):
            continue
        if g.effect == "Deny":
            matched_denies.append(g)
            trace.append(f"Matched DENY grant {g.id} ({g.principal_type}:{g.scope_key} on {g.resource_boundary})")
        else:
            matched_allows.append(g)
            trace.append(f"Matched ALLOW grant {g.id} ({g.principal_type}:{g.scope_key} on {g.resource_boundary})")

    if matched_denies:
        top = matched_denies[0]
        return {
            "decision": "DENY",
            "reason": f"Explicitly denied by external grant {top.id}",
            "matchedGrant": _serialize_grant(top),
            "trace": trace + ["Deny-overrides applied"],
        }
    if matched_allows:
        top = matched_allows[0]
        return {
            "decision": "ALLOW",
            "reason": f"Allowed by delegated {norm_connector} grant ({top.principal_type}:{top.scope_key})",
            "matchedGrant": _serialize_grant(top),
            "trace": trace + ["Delegated grant matched"],
        }
    return {
        "decision": "DENY",
        "reason": f"No active delegated grant covers {norm_connector}:{norm_scope} on {resource}",
        "matchedGrant": None,
        "trace": trace + ["Default deny"],
    }


@router.get("/scopes")
def list_connector_scopes(
    connector: str | None = Query(None),
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        _seed_default_scopes(db)
        db.commit()
        stmt = select(ExternalConnectorScope)
        if connector:
            stmt = stmt.where(ExternalConnectorScope.connector == connector.strip().lower())
        rows = db.scalars(stmt.order_by(ExternalConnectorScope.connector.asc(), ExternalConnectorScope.scope_key.asc())).all()
        return [_serialize_scope(r) for r in rows]


@router.post("/scopes", status_code=201)
def register_connector_scope(
    body: ConnectorScopeWrite,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    """Extensibly register a new connector scope/capability without modifying the core authz model."""
    app = ensure_primary_application(central, actor.subject)
    connector = body.connector.strip().lower()
    scope_key = body.scopeKey.strip()
    with tenant_db(app.id, central) as db:
        existing = db.scalar(
            select(ExternalConnectorScope).where(
                ExternalConnectorScope.connector == connector,
                ExternalConnectorScope.scope_key == scope_key,
            )
        )
        if existing:
            raise HTTPException(status_code=409, detail="Connector scope already registered")
        row = ExternalConnectorScope(
            connector=connector,
            scope_key=scope_key,
            display_name=body.displayName.strip(),
            description=body.description.strip(),
            action_type=body.actionType,
            status="Active",
        )
        db.add(row)
        db.add(AuditEvent(
            actor=actor.subject,
            action="external-scope:register",
            target=f"{connector}:{scope_key}",
            result="Changed",
            source="Admin API",
            category="ExternalAccess",
        ))
        db.commit()
        return _serialize_scope(row)


@router.get("")
def list_grants(
    connector: str | None = Query(None),
    principalType: str | None = Query(None),
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        stmt = select(ExternalAccessGrant)
        if connector:
            stmt = stmt.where(ExternalAccessGrant.connector == connector.strip().lower())
        if principalType:
            stmt = stmt.where(ExternalAccessGrant.principal_type == principalType)
        rows = db.scalars(stmt.order_by(ExternalAccessGrant.created_at.desc())).all()
        return [_serialize_grant(r) for r in rows]


@router.post("", status_code=201)
def create_grant(
    body: ExternalGrantWrite,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    app = ensure_primary_application(central, actor.subject)
    connector = body.connector.strip().lower()
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=body.expiresInHours)) if body.expiresInHours else None
    with tenant_db(app.id, central) as db:
        grant = ExternalAccessGrant(
            tenant_key=(body.tenantKey or "").strip() or None,
            connector=connector,
            principal_type=body.principalType,
            principal_id=body.principalId.strip(),
            scope_key=body.scopeKey.strip(),
            resource_boundary=body.resourceBoundary.strip() or "*",
            oauth_scopes=[s.strip() for s in body.oauthScopes if s.strip()],
            effect=body.effect,
            max_ttl_seconds=body.maxTtlSeconds,
            expires_at=expires_at,
            status="Active",
            granted_by=actor.subject,
        )
        db.add(grant)
        db.flush()
        db.add(AuditEvent(
            actor=actor.subject,
            subject=grant.principal_id,
            tenant_key=grant.tenant_key,
            action="external-grant:create",
            target=f"{connector}:{grant.scope_key}",
            result="Changed",
            source="Admin API",
            category="ExternalAccess",
            metadata_json={
                "grantId": grant.id,
                "principalType": grant.principal_type,
                "resourceBoundary": grant.resource_boundary,
                "effect": grant.effect,
            },
        ))
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "grant.created", _serialize_grant(grant))
        db.commit()
        return _serialize_grant(grant)


@router.post("/{grant_id}/revoke")
def revoke_grant(
    grant_id: str,
    body: GrantRevokeRequest,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        grant = db.get(ExternalAccessGrant, grant_id)
        if not grant:
            raise HTTPException(status_code=404, detail="External access grant not found")
        grant.status = "Revoked"
        grant.revoked_at = datetime.now(timezone.utc)
        grant.revoked_by = actor.subject
        grant.revoked_reason = body.reason
        db.add(AuditEvent(
            actor=actor.subject,
            subject=grant.principal_id,
            tenant_key=grant.tenant_key,
            action="external-grant:revoke",
            target=f"{grant.connector}:{grant.scope_key}",
            result="Denied",
            source="Admin API",
            category="ExternalAccess",
            metadata_json={"grantId": grant.id, "reason": body.reason},
        ))
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "grant.revoked", {"grantId": grant.id, "connector": grant.connector, "principalId": grant.principal_id, "reason": body.reason})
        db.commit()
        return _serialize_grant(grant)


@router.delete("/{grant_id}")
def delete_grant(
    grant_id: str,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        grant = db.get(ExternalAccessGrant, grant_id)
        if not grant:
            raise HTTPException(status_code=404, detail="External access grant not found")
        db.delete(grant)
        db.add(AuditEvent(
            actor=actor.subject,
            subject=grant.principal_id,
            tenant_key=grant.tenant_key,
            action="external-grant:delete",
            target=grant_id,
            result="Changed",
            source="Admin API",
            category="ExternalAccess",
        ))
        cache.invalidate_app(app.id)
        db.commit()
        return {"deleted": True, "id": grant_id}


@router.post("/evaluate")
def evaluate_external_access(
    body: GrantEvaluateRequest,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(current_principal),
):
    subject = body.subject or actor.subject
    if not actor.platform_admin and subject != actor.subject and actor.claims.get("service_account") is not True:
        raise HTTPException(status_code=403, detail="Cannot evaluate external access for another principal")
    tenant_key = body.tenantKey or actor.tenant_id
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        result = _evaluate_grants(db, subject, body.connector, body.scopeKey, body.resource, tenant_key=tenant_key)
        db.add(AuthorizationDecision(
            actor=actor.subject,
            subject=subject,
            tenant_key=tenant_key,
            resource=f"connector:{body.connector.lower()}",
            action=body.scopeKey,
            scope=body.resource,
            decision=result["decision"],
            reason=result["reason"],
            enforcement_mode=app.enforcement_mode,
        ))
        db.add(AuditEvent(
            actor=actor.subject,
            subject=subject,
            tenant_key=tenant_key,
            action=f"{body.connector.lower()}:{body.scopeKey}",
            target=body.resource,
            result="Allowed" if result["decision"] == "ALLOW" else "Denied",
            source="External Access Evaluator",
            category="ExternalAccess",
        ))
        db.commit()
        return result


@router.post("/issue-credentials")
def issue_delegated_credentials(
    body: IssueCredentialsRequest,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(current_principal),
):
    """Issue short-lived delegated AWS STS credentials (for aws:sts:assume_role) or a scoped Nexyom delegated token."""
    app = ensure_primary_application(central, actor.subject)
    tenant_key = body.tenantKey or actor.tenant_id
    with tenant_db(app.id, central) as db:
        eval_res = _evaluate_grants(db, actor.subject, body.connector, body.scopeKey, body.resource, tenant_key=tenant_key)
        if eval_res["decision"] != "ALLOW" or not eval_res["matchedGrant"]:
            raise HTTPException(status_code=403, detail=eval_res["reason"])
        grant = eval_res["matchedGrant"]
        ttl = min(body.ttlSeconds, int(grant.get("maxTtlSeconds") or 900))
        norm_connector = body.connector.strip().lower()

        if norm_connector == "aws" and body.scopeKey == "sts:assume_role" and body.resource.startswith("arn:"):
            aws_conn = central.scalar(select(ExternalConnectionConfig).where(ExternalConnectionConfig.provider == "aws"))
            if not aws_conn or not aws_conn.enabled:
                raise HTTPException(status_code=503, detail="Platform AWS connection is not configured or enabled in Settings")
            secrets = decrypt_dict(aws_conn.encrypted_secrets)
            cfg = aws_conn.config_json or {}
            region = str(cfg.get("region") or "us-east-1").strip().lower()
            endpoint_url = aws_conn.base_url or f"https://sts.{region}.amazonaws.com"
            ak = str(secrets.get("accessKeyId") or "")
            sk = str(secrets.get("secretAccessKey") or "")
            st = str(secrets.get("sessionToken") or "")
            ext_id = str(secrets.get("externalId") or "")
            params = {
                "Action": "AssumeRole",
                "Version": "2011-06-15",
                "RoleArn": body.resource,
                "RoleSessionName": f"nx-{actor.subject[:40]}".replace(" ", "-"),
                "DurationSeconds": str(max(900, min(ttl, 3600))),
            }
            if ext_id:
                params["ExternalId"] = ext_id
            form_body = urlencode(params)
            req_url, req_headers = _sign_aws_sts_request(endpoint_url, region, form_body, ak, sk, st)
            try:
                with _http_client(aws_conn.verify_tls) as client:
                    resp = client.post(req_url, content=form_body, headers=req_headers)
                if resp.status_code != 200:
                    raise HTTPException(status_code=502, detail=f"STS AssumeRole failed ({_parse_aws_error(resp.text, resp.status_code)})")
                root = _parse_aws_xml(resp.text)
                creds = {
                    "accessKeyId": _xml_text(root, "AccessKeyId"),
                    "secretAccessKey": _xml_text(root, "SecretAccessKey"),
                    "sessionToken": _xml_text(root, "SessionToken"),
                    "expiration": _xml_text(root, "Expiration"),
                    "region": region,
                    "roleArn": body.resource,
                }
            except HTTPException:
                raise
            except (httpx.RequestError, ValueError) as exc:
                raise HTTPException(status_code=502, detail="Unable to obtain delegated AWS STS credentials") from exc
            db.add(AuditEvent(
                actor=actor.subject,
                subject=actor.subject,
                tenant_key=tenant_key,
                action="external-credentials:issue-aws-sts",
                target=body.resource,
                result="Allowed",
                source="External Access",
                category="ExternalAccess",
                metadata_json={"grantId": grant["id"], "ttlSeconds": ttl},
            ))
            db.commit()
            return {"kind": "aws_sts", "grantId": grant["id"], "credentials": creds}

        scopes = list(grant.get("oauthScopes") or []) or [f"{norm_connector}:{body.scopeKey}"]
        token, payload = mint_delegated_token(
            subject=actor.subject,
            audience=f"connector:{norm_connector}",
            scopes=scopes,
            tenant_key=tenant_key,
            ttl_seconds=ttl,
            token_type="delegated-connector-token",
            extra_claims={"resource_boundary": body.resource, "grant_id": grant["id"]},
        )
        db.add(AuditEvent(
            actor=actor.subject,
            subject=actor.subject,
            tenant_key=tenant_key,
            action="external-credentials:issue-token",
            target=f"{norm_connector}:{body.scopeKey}",
            result="Allowed",
            source="External Access",
            category="ExternalAccess",
            metadata_json={"grantId": grant["id"], "jti": payload["jti"], "ttlSeconds": ttl},
        ))
        db.commit()
        return {
            "kind": "delegated_token",
            "grantId": grant["id"],
            "accessToken": token,
            "tokenType": "Bearer",
            "expiresIn": ttl,
            "scope": payload["scope"],
            "audience": payload["aud"],
            "jti": payload["jti"],
        }
