"""Dynamic console authentication discovery, initial platform admin setup, and invitations.

Decouples the Nexyom Access console UI from hardcoded Keycloak settings:
- Supports Keycloak broker mode AND direct OIDC mode without requiring Keycloak.
- Never returns client secrets or sensitive config on public discovery endpoints.
- Supports secure one-time initial platform administrator bootstrap (only when zero admins exist).
- Supports invitation-based enterprise user onboarding with hashed single-use tokens.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, current_principal, require_admin
from app.models.central import (
    Application,
    IdentityProvider,
    PlatformAuditLog,
    PlatformRole,
    PlatformRoleAssignment,
    PlatformUser,
    UserInvitation,
)
from app.models.tenant import AuditEvent, Role, RoleScopeAssignment, ScopeInstance, User, UserRole
from app.services.cache import cache
from app.services.tenants import resolve_app_id, tenant_db


router = APIRouter(prefix="/auth", tags=["Dynamic Authentication & Onboarding"])


class BootstrapAdminRequest(BaseModel):
    displayName: str = Field(default="", max_length=180)


class InvitationCreate(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    displayName: str = Field(default="", max_length=180)
    appId: str | None = None
    roleId: str | None = None
    scopeInstanceId: str | None = None
    expiresInDays: int = Field(default=7, ge=1, le=90)


class InvitationAccept(BaseModel):
    token: str = Field(min_length=16, max_length=256)


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _public_oidc_endpoints(row: IdentityProvider) -> dict[str, str]:
    cfg = row.config or {}
    issuer = str(cfg.get("issuerUrl") or cfg.get("url") or "").strip().rstrip("/")
    if row.type == "Keycloak" and issuer and "/realms/" not in issuer:
        realm = str(cfg.get("realm") or get_settings().keycloak_realm).strip()
        issuer = f"{issuer}/realms/{realm}"
    auth_ep = str(cfg.get("authorizationEndpoint") or "").strip()
    token_ep = str(cfg.get("tokenEndpoint") or "").strip()
    logout_ep = str(cfg.get("endSessionEndpoint") or "").strip()
    if row.type == "Keycloak" and issuer:
        base = f"{issuer}/protocol/openid-connect"
        auth_ep = auth_ep or f"{base}/auth"
        token_ep = token_ep or f"{base}/token"
        logout_ep = logout_ep or f"{base}/logout"
    elif row.type == "Microsoft Entra ID" and issuer:
        base = issuer.removesuffix("/v2.0") + "/oauth2/v2.0"
        auth_ep = auth_ep or f"{base}/authorize"
        token_ep = token_ep or f"{base}/token"
        logout_ep = logout_ep or f"{base}/logout"
    elif row.type == "Okta" and issuer:
        auth_ep = auth_ep or f"{issuer}/v1/authorize"
        token_ep = token_ep or f"{issuer}/v1/token"
        logout_ep = logout_ep or f"{issuer}/v1/logout"
    elif row.type == "Google Workspace":
        auth_ep = auth_ep or "https://accounts.google.com/o/oauth2/v2/auth"
        token_ep = token_ep or "https://oauth2.googleapis.com/token"
    return {
        "issuerUrl": issuer,
        "authorizationEndpoint": auth_ep,
        "tokenEndpoint": token_ep,
        "logoutEndpoint": logout_ep,
    }


@router.get("/providers")
def discover_auth_providers(central: Session = Depends(get_central_db)):
    """Public runtime discovery of enabled authentication providers (never exposes secrets).

    Distinguishes auth-capable providers (OIDC/Keycloak/SAML) from directory-only sources (CSV/Graph-only).
    """
    settings = get_settings()
    providers: list[dict[str, Any]] = []

    # Configured default Keycloak broker (optional in on-prem direct OIDC deployments)
    if settings.keycloak_url and settings.keycloak_realm and settings.keycloak_ui_client_id:
        kc_auth = f"{settings.issuer}/protocol/openid-connect"
        providers.append({
            "id": "local-keycloak",
            "alias": "local-keycloak",
            "name": "Keycloak SSO",
            "type": "Keycloak",
            "protocol": "OIDC",
            "mode": "broker",
            "isDefault": not bool(settings.console_default_idp_alias),
            "issuerUrl": settings.issuer,
            "clientId": settings.keycloak_ui_client_id,
            "scopes": "openid profile email",
            "authorizationEndpoint": f"{kc_auth}/auth",
            "tokenEndpoint": f"{kc_auth}/token",
            "logoutEndpoint": f"{kc_auth}/logout",
            "pkceRequired": True,
            "capabilities": {"authentication": True, "directorySync": False, "provisioning": False},
        })

    # Dynamic OIDC / SAML IdPs registered in DB (never include CSV or Graph-only without auth endpoints).
    rows = central.scalars(
        select(IdentityProvider).where(
            IdentityProvider.status == "Active",
            IdentityProvider.protocol.in_(["OIDC", "SAML"]),
            IdentityProvider.supports_auth.is_(True),
        ).order_by(IdentityProvider.default_for_console.desc(), IdentityProvider.is_primary.desc(), IdentityProvider.name.asc())
    ).all()

    for row in rows:
        cfg = row.config or {}
        client_id = str(cfg.get("clientId") or "").strip()
        if row.protocol == "OIDC":
            eps = _public_oidc_endpoints(row)
            # Graph-only Entra registrations (no authorization endpoint / redirect) are not exposed as login providers.
            if not client_id or not eps["authorizationEndpoint"] or not eps["tokenEndpoint"]:
                continue
            is_default = bool(row.default_for_console or (settings.console_default_idp_alias and row.alias == settings.console_default_idp_alias))
            providers.append({
                "id": row.id,
                "alias": row.alias,
                "name": row.name,
                "type": row.type,
                "protocol": "OIDC",
                "mode": "direct",
                "isDefault": is_default,
                "issuerUrl": eps["issuerUrl"],
                "clientId": client_id,
                "scopes": str(cfg.get("scopes") or "openid profile email"),
                "authorizationEndpoint": eps["authorizationEndpoint"],
                "tokenEndpoint": eps["tokenEndpoint"],
                "logoutEndpoint": eps["logoutEndpoint"],
                "pkceRequired": True,
                "capabilities": {
                    "authentication": True,
                    "directorySync": bool(row.supports_directory_sync),
                    "provisioning": bool(row.supports_provisioning),
                },
            })
        elif row.protocol == "SAML" and settings.keycloak_url and settings.keycloak_realm:
            # SAML 2.0 authenticates via the Keycloak broker adapter.
            kc_auth = f"{settings.issuer}/protocol/openid-connect"
            providers.append({
                "id": row.id,
                "alias": row.alias,
                "name": f"{row.name} (SAML via Broker)",
                "type": row.type,
                "protocol": "SAML",
                "mode": "broker",
                "idpHint": row.alias,
                "isDefault": bool(row.default_for_console),
                "issuerUrl": settings.issuer,
                "clientId": settings.keycloak_ui_client_id,
                "scopes": "openid profile email",
                "authorizationEndpoint": f"{kc_auth}/auth",
                "tokenEndpoint": f"{kc_auth}/token",
                "logoutEndpoint": f"{kc_auth}/logout",
                "pkceRequired": True,
                "capabilities": {
                    "authentication": True,
                    "directorySync": bool(row.supports_directory_sync),
                    "provisioning": bool(row.supports_provisioning),
                },
            })

    # Ensure exactly one default if any provider exists
    if providers and not any(p.get("isDefault") for p in providers):
        providers[0]["isDefault"] = True

    admin_count = central.scalar(select(func.count()).select_from(PlatformRoleAssignment)) or 0
    return {
        "deploymentMode": settings.rbac,
        "bootstrapRequired": admin_count == 0,
        "providers": providers,
    }


@router.post("/bootstrap-admin")
def bootstrap_initial_admin(
    body: BootstrapAdminRequest,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(current_principal),
):
    """One-time secure initialization of the first Platform Administrator.

    Only succeeds when ZERO active PlatformRoleAssignments exist in the control-plane database.
    Never allows role-name spoofing or privilege escalation after initial setup is complete.
    """
    settings = get_settings()
    if settings.bootstrap_admin_issuer:
        tok_iss = str(actor.claims.get("iss") or "").rstrip("/")
        if tok_iss != settings.bootstrap_admin_issuer.rstrip("/"):
            raise HTTPException(status_code=403, detail="Bootstrap requires a token from the trusted bootstrap issuer")
    # Serialize concurrent bootstrap attempts in PostgreSQL to eliminate race conditions.
    if central.bind and central.bind.dialect.name == "postgresql":
        from sqlalchemy import text
        central.execute(text("LOCK TABLE platform_role_assignments IN SHARE ROW EXCLUSIVE MODE"))
    existing = central.scalar(select(func.count()).select_from(PlatformRoleAssignment)) or 0
    if existing > 0:
        raise HTTPException(status_code=403, detail="Initial platform administrator has already been configured")
    role_name = get_settings().bootstrap_admin_role
    role = central.scalar(select(PlatformRole).where(PlatformRole.name == role_name))
    if not role:
        role = PlatformRole(name=role_name, description="Initial platform super administrator", status="Active", type="System")
        central.add(role)
        central.flush()
    user = central.scalar(select(PlatformUser).where(PlatformUser.subject == actor.subject))
    if not user:
        user = PlatformUser(
            subject=actor.subject,
            email=actor.email,
            display_name=body.displayName.strip() or actor.email or actor.subject,
            active=True,
        )
        central.add(user)
        central.flush()
    central.add(PlatformRoleAssignment(user_id=user.id, role_id=role.id))
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="platform:bootstrap-admin",
        target=user.id,
        result="Allowed",
        metadata_json={"email": actor.email, "issuer": actor.claims.get("iss")},
    ))
    central.commit()
    return {"initialized": True, "subject": actor.subject, "role": role.name}


@router.get("/invitations")
def list_invitations(
    appId: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    stmt = select(UserInvitation).order_by(UserInvitation.created_at.desc())
    if appId:
        resolved = resolve_app_id(appId, central)
        stmt = stmt.where(UserInvitation.application_id == resolved)
    rows = central.scalars(stmt).all()
    return [
        {
            "id": r.id,
            "email": r.email,
            "displayName": r.display_name,
            "applicationId": r.application_id,
            "roleId": r.role_id,
            "scopeInstanceId": r.scope_instance_id,
            "status": r.status,
            "invitedBy": r.invited_by,
            "expiresAt": r.expires_at,
            "acceptedAt": r.accepted_at,
            "revokedAt": r.revoked_at,
            "createdAt": r.created_at,
        }
        for r in rows
    ]


@router.post("/invitations", status_code=201)
def create_invitation(
    body: InvitationCreate,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    email = body.email.strip().lower()
    if "@" not in email or "." not in email.split("@", 1)[1]:
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    resolved_app = resolve_app_id(body.appId, central) if body.appId else None
    if resolved_app:
        app = central.get(Application, resolved_app)
        if not app:
            raise HTTPException(status_code=404, detail="Application not found")
        if body.roleId or body.scopeInstanceId:
            with tenant_db(resolved_app, central) as db:
                if body.roleId:
                    role = db.get(Role, body.roleId)
                    if not role or role.status != "Active" or role.type in {"System", "Built-in"}:
                        raise HTTPException(status_code=422, detail="Choose an active assignable role")
                if body.scopeInstanceId and not db.get(ScopeInstance, body.scopeInstanceId):
                    raise HTTPException(status_code=422, detail="Unknown scope instance")

    raw_token = f"nx_inv_{secrets.token_urlsafe(32)}"
    inv = UserInvitation(
        email=email,
        display_name=body.displayName.strip() or email,
        application_id=resolved_app,
        role_id=body.roleId or None,
        scope_instance_id=body.scopeInstanceId or None,
        token_hash=_hash_token(raw_token),
        status="Pending",
        invited_by=actor.subject,
        expires_at=datetime.now(timezone.utc) + timedelta(days=body.expiresInDays),
    )
    central.add(inv)
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="invitation:create",
        target=email,
        result="Changed",
        metadata_json={"applicationId": resolved_app, "roleId": body.roleId, "expiresAt": inv.expires_at.isoformat()},
    ))
    central.commit()
    return {
        "id": inv.id,
        "email": inv.email,
        "applicationId": inv.application_id,
        "status": inv.status,
        "expiresAt": inv.expires_at,
        "invitationToken": raw_token,  # Shown once; only SHA-256 hash is stored at rest.
    }


@router.post("/invitations/accept")
def accept_invitation(
    body: InvitationAccept,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(current_principal),
):
    """Accept an enterprise invitation using a verified authenticated identity (never grants privileged roles)."""
    digest = _hash_token(body.token.strip())
    inv = central.scalar(select(UserInvitation).where(UserInvitation.token_hash == digest))
    if not inv or inv.status != "Pending" or inv.revoked_at is not None:
        raise HTTPException(status_code=404, detail="Invitation is invalid or already used")
    now = datetime.now(timezone.utc)
    exp = inv.expires_at if inv.expires_at.tzinfo else inv.expires_at.replace(tzinfo=timezone.utc)
    if exp <= now:
        inv.status = "Expired"
        central.commit()
        raise HTTPException(status_code=410, detail="Invitation has expired")
    if actor.email and actor.email.strip().lower() != inv.email.lower():
        raise HTTPException(status_code=403, detail="Authenticated email does not match this invitation")

    inv.status = "Accepted"
    inv.accepted_at = now
    inv.accepted_subject = actor.subject

    if inv.application_id:
        with tenant_db(inv.application_id, central) as db:
            user = db.scalar(select(User).where(User.subject == actor.subject))
            if user and (user.access_revoked or user.deleted_in_source or user.status != "Active"):
                raise HTTPException(status_code=403, detail="Revoked or deactivated users cannot regain access via invitation")
            if not user:
                user = User(
                    subject=actor.subject,
                    name=inv.display_name or actor.email or actor.subject,
                    email=actor.email or inv.email,
                    description=actor.email or inv.email,
                    type="Human",
                    status="Active",
                    external_source="invitation",
                    provisioned_at=now,
                )
                db.add(user)
                db.flush()
            if inv.role_id:
                role = db.get(Role, inv.role_id)
                if role and role.status == "Active" and role.type not in {"System", "Built-in"}:
                    if inv.scope_instance_id:
                        if not db.scalar(select(RoleScopeAssignment.id).where(RoleScopeAssignment.user_id == user.id, RoleScopeAssignment.role_id == role.id, RoleScopeAssignment.scope_instance_id == inv.scope_instance_id)):
                            db.add(RoleScopeAssignment(user_id=user.id, role_id=role.id, scope_instance_id=inv.scope_instance_id, assigned_by=f"invitation:{inv.invited_by}", status="Active"))
                    else:
                        if not db.scalar(select(UserRole.id).where(UserRole.user_id == user.id, UserRole.role_id == role.id)):
                            db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by=f"invitation:{inv.invited_by}", status="Active"))
            db.add(AuditEvent(actor=actor.subject, subject=actor.subject, action="invitation:accepted", target=inv.id, result="Allowed", source="Invitation Flow", category="Provisioning"))
            db.commit()
            try:
                cache.invalidate_app(inv.application_id)
            except RuntimeError:
                pass
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="invitation:accept", target=inv.id, result="Allowed", metadata_json={"email": inv.email, "applicationId": inv.application_id}))
    central.commit()
    return {"accepted": True, "applicationId": inv.application_id, "email": inv.email}


@router.delete("/invitations/{invitation_id}")
def revoke_invitation(invitation_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    inv = central.get(UserInvitation, invitation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Invitation not found")
    inv.status = "Revoked"
    inv.revoked_at = datetime.now(timezone.utc)
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="invitation:revoke", target=inv.id, result="Changed"))
    central.commit()
    return {"revoked": True, "id": inv.id}
