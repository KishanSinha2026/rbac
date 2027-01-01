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
import hmac
import secrets
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, assert_actor_authority, current_principal, require_admin, require_capability
from app.models.central import (
    Application,
    IdentityProvider,
    PlatformAuditLog,
    PlatformRole,
    PlatformRoleAssignment,
    PlatformSetting,
    PlatformUser,
    UserInvitation,
)
from app.models.tenant import AuditEvent, Role, RoleScopeAssignment, ScopeInstance, User, UserIdentity, UserRole
from app.services.cache import cache
from app.services.tenants import resolve_app_id, tenant_db


router = APIRouter(prefix="/auth", tags=["Dynamic Authentication & Onboarding"])


BOOTSTRAP_STATE_KEY = "bootstrap_admin_state"


class BootstrapAdminRequest(BaseModel):
    displayName: str = Field(default="", max_length=180)
    bootstrapToken: str = Field(default="", max_length=256)


class BreakGlassSetupRequest(BaseModel):
    firstName: str = Field(min_length=1, max_length=90)
    lastName: str = Field(default="", max_length=90)
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=12, max_length=256)
    bootstrapToken: str = Field(default="", max_length=256)


class BreakGlassLoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=256)


class InitialIdpSetupRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    type: str = Field(default="Microsoft Entra ID", min_length=2, max_length=80)
    protocol: str = Field(default="OIDC", pattern="^(OIDC|SAML)$")
    issuerUrl: str = Field(min_length=8, max_length=500)
    clientId: str = Field(min_length=1, max_length=240)
    clientSecret: str | None = Field(default=None, max_length=500)
    authorizationEndpoint: str | None = Field(default=None, max_length=500)
    tokenEndpoint: str | None = Field(default=None, max_length=500)
    jwksUri: str | None = Field(default=None, max_length=500)
    endSessionEndpoint: str | None = Field(default=None, max_length=500)
    bootstrapToken: str = Field(default="", max_length=256)


class InvitationCreate(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    displayName: str = Field(default="", max_length=180)
    appId: str | None = None
    roleId: str | None = None
    scopeInstanceId: str | None = None
    expectedIssuer: str | None = Field(default=None, max_length=500)
    expectedTenantId: str | None = Field(default=None, max_length=180)
    expectedSubject: str | None = Field(default=None, max_length=180)
    expiresInDays: int = Field(default=7, ge=1, le=90)


class InvitationAccept(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    appId: str | None = None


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

    # Configured default Keycloak broker — strictly local development mode ONLY (never in RBAC=on-premises)
    if not settings.is_on_premises:
        from app.services.keycloak_config import resolve_keycloak_config
        kc = resolve_keycloak_config(central)
        if kc.is_configured and kc.ui_client_id:
            kc_auth = f"{kc.issuer}/protocol/openid-connect"
            providers.append({
                "id": "local-keycloak",
                "alias": "local-keycloak",
                "name": "Keycloak SSO",
                "type": "Keycloak",
                "protocol": "OIDC",
                "mode": "broker",
                "isDefault": not bool(settings.console_default_idp_alias),
                "issuerUrl": kc.issuer,
                "clientId": kc.ui_client_id,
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
        if settings.is_on_premises and str(row.type or "").strip().lower() == "keycloak":
            continue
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

    from app.services.break_glass import is_break_glass_configured
    admin_count = central.scalar(select(func.count()).select_from(PlatformRoleAssignment)) or 0
    state_row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == BOOTSTRAP_STATE_KEY))
    initialized = bool((state_row.value or {}).get("initialized")) if state_row else False
    return {
        "deploymentMode": settings.rbac,
        "bootstrapRequired": admin_count == 0 and not initialized,
        "breakGlassConfigured": is_break_glass_configured(central),
        "providers": providers,
    }


@router.post("/break-glass/setup", status_code=201)
def break_glass_setup(
    body: BreakGlassSetupRequest,
    central: Session = Depends(get_central_db),
    x_nexyom_bootstrap_token: str = Header(default=""),
):
    """One-time creation of the single break-glass platform administrator (outside any IdP)."""
    from app.services.break_glass import setup_break_glass_admin

    token = (x_nexyom_bootstrap_token.strip() if isinstance(x_nexyom_bootstrap_token, str) else "") or (body.bootstrapToken or "").strip()
    return setup_break_glass_admin(
        central,
        first_name=body.firstName,
        last_name=body.lastName,
        email=body.email,
        password=body.password,
        bootstrap_token=token,
    )


@router.post("/break-glass/login")
def break_glass_login(
    body: BreakGlassLoginRequest,
    central: Session = Depends(get_central_db),
):
    """Authenticate the single local break-glass platform administrator."""
    from app.services.break_glass import login_break_glass_admin

    return login_break_glass_admin(central, email=body.email, password=body.password)


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text_val = raw.strip()
    if not text_val:
        return None
    try:
        dt = datetime.fromisoformat(text_val.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _is_service_account_principal(actor: Principal) -> bool:
    claims = actor.claims or {}
    return (
        claims.get("service_account") is True
        or claims.get("token_use") == "service-account-token"
        or str(claims.get("iss") or "").strip().rstrip("/") == "nexyom-access"
    )


def _audit_bootstrap(
    central: Session,
    actor_subject: str,
    result: str,
    reason: str,
    *,
    issuer: str | None = None,
    method: str | None = None,
    target: str | None = None,
    email: str | None = None,
) -> None:
    """Append a secret-free audit record for every bootstrap attempt."""
    meta: dict[str, Any] = {"reason": reason}
    if issuer:
        meta["issuer"] = issuer
    if method:
        meta["method"] = method
    if email:
        meta["email"] = email
    central.add(PlatformAuditLog(
        actor_subject=actor_subject or "unknown",
        action="platform:bootstrap-admin",
        target=target or actor_subject or "platform",
        result=result,
        metadata_json=meta,
    ))


def issue_bootstrap_credential(central: Session, *, ttl_minutes: int = 30) -> tuple[str, datetime]:
    """Generate and persist a single-use expiring local bootstrap credential (SHA-256 hash only).

    Intended exclusively for local CLI/server initialization — never exposed over public HTTP endpoints.
    """
    if ttl_minutes < 1 or ttl_minutes > 1440:
        raise ValueError("ttl_minutes must be between 1 and 1440")
    existing_admins = central.scalar(select(func.count()).select_from(PlatformRoleAssignment)) or 0
    state_row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == BOOTSTRAP_STATE_KEY))
    state = dict(state_row.value or {}) if state_row else {}
    if existing_admins > 0 or state.get("initialized") is True:
        raise RuntimeError("Platform administrator has already been initialized")
    raw_token = f"nx_boot_{secrets.token_urlsafe(32)}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)
    state.update({
        "initialized": False,
        "used": False,
        "tokenHash": _hash_token(raw_token),
        "expiresAt": expires_at.isoformat(),
    })
    if state_row:
        state_row.value = state
    else:
        central.add(PlatformSetting(key=BOOTSTRAP_STATE_KEY, value=state))
    central.add(PlatformAuditLog(
        actor_subject="system",
        action="platform:bootstrap-credential-issued",
        target="bootstrap_admin_state",
        result="Changed",
        metadata_json={"expiresAt": expires_at.isoformat()},
    ))
    central.commit()
    return raw_token, expires_at


@router.post("/setup/idp", status_code=201)
def setup_initial_idp(
    body: InitialIdpSetupRequest,
    central: Session = Depends(get_central_db),
    x_nexyom_bootstrap_token: str = Header(default=""),
):
    """Day-0 setup: register the first enterprise Identity Provider before any platform admin exists.

    Protected by the one-time expiring bootstrap credential (`X-Nexyom-Bootstrap-Token`).
    Does NOT mark the credential used so the operator can immediately sign in through this IdP and
    complete `POST /api/v1/auth/bootstrap-admin`. Permanently disabled once an admin exists.
    """
    import re
    from app.core.security import encrypt

    settings = get_settings()
    now = datetime.now(timezone.utc)
    if central.bind and central.bind.dialect.name == "postgresql":
        central.execute(text("SELECT pg_advisory_xact_lock(74192836501)"))

    existing_admins = central.scalar(select(func.count()).select_from(PlatformRoleAssignment)) or 0
    state_row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == BOOTSTRAP_STATE_KEY))
    state = dict(state_row.value or {}) if state_row else {}
    if existing_admins > 0 or state.get("initialized") is True:
        _audit_bootstrap(central, "day0-setup", "Denied", "setup_idp_already_initialized")
        central.commit()
        raise HTTPException(status_code=403, detail="Platform administrator is already initialized; add identity providers inside the console")

    provided = (x_nexyom_bootstrap_token.strip() if isinstance(x_nexyom_bootstrap_token, str) else "") or (body.bootstrapToken or "").strip()
    if not provided:
        _audit_bootstrap(central, "day0-setup", "Denied", "setup_idp_missing_credential")
        central.commit()
        raise HTTPException(status_code=403, detail="One-time bootstrap credential is required")

    consumed_hashes: set[str] = {str(h) for h in (state.get("consumedTokenHashes") or []) if h}
    provided_digest = _hash_token(provided)
    expected_hash = ""
    expires_at: datetime | None = None
    already_used = provided_digest in consumed_hashes
    if state.get("tokenHash"):
        expected_hash = str(state.get("tokenHash") or "").strip().lower()
        expires_at = _parse_iso_utc(str(state.get("expiresAt") or ""))
        already_used = already_used or bool(state.get("used"))
    elif settings.bootstrap_admin_token_hash.strip():
        expected_hash = settings.bootstrap_admin_token_hash.strip().lower()
        expires_at = _parse_iso_utc(settings.bootstrap_admin_token_expires_at)

    if not expected_hash or already_used or not expires_at or expires_at <= now or not hmac.compare_digest(provided_digest, expected_hash):
        _audit_bootstrap(central, "day0-setup", "Denied", "setup_idp_invalid_or_expired_credential")
        central.commit()
        raise HTTPException(status_code=403, detail="Invalid, used, or expired bootstrap credential")

    if settings.is_on_premises and body.type.strip().lower() == "keycloak":
        raise HTTPException(status_code=422, detail="Keycloak is disabled in on-premises mode; configure an enterprise IdP (Entra ID, Okta, Google Workspace, OIDC, or SAML)")

    issuer = body.issuerUrl.strip().rstrip("/")
    if not issuer.startswith("https://") and not (settings.environment != "production" and issuer.startswith("http://")):
        raise HTTPException(status_code=422, detail="Issuer URL must use HTTPS")

    jwks_uri = (body.jwksUri or "").strip()
    if not jwks_uri and body.protocol == "OIDC":
        if body.type == "Microsoft Entra ID":
            jwks_uri = f"{issuer}/discovery/v2.0/keys"
        elif body.type == "Okta":
            jwks_uri = f"{issuer}/v1/keys"
        elif body.type == "Google Workspace":
            jwks_uri = "https://www.googleapis.com/oauth2/v3/certs"

    cfg: dict[str, Any] = {
        "issuerUrl": issuer,
        "clientId": body.clientId.strip(),
        "authorizationEndpoint": (body.authorizationEndpoint or "").strip(),
        "tokenEndpoint": (body.tokenEndpoint or "").strip(),
        "jwksUri": jwks_uri,
        "endSessionEndpoint": (body.endSessionEndpoint or "").strip(),
    }
    temp_row = IdentityProvider(name=body.name.strip(), alias="tmp", type=body.type.strip(), protocol=body.protocol, status="Active", config=cfg)
    if body.protocol == "OIDC":
        derived = _public_oidc_endpoints(temp_row)
        if not derived["authorizationEndpoint"] or not derived["tokenEndpoint"]:
            raise HTTPException(status_code=422, detail="For Other OIDC, provide authorizationEndpoint and tokenEndpoint (or use Entra ID, Okta, or Google Workspace)")
        cfg["authorizationEndpoint"] = derived["authorizationEndpoint"]
        cfg["tokenEndpoint"] = derived["tokenEndpoint"]
        if derived["logoutEndpoint"]:
            cfg["endSessionEndpoint"] = derived["logoutEndpoint"]
        if not cfg["jwksUri"]:
            raise HTTPException(status_code=422, detail="JWKS URI is required for Other OIDC")

    base_alias = re.sub(r"[^a-z0-9]+", "-", body.name.strip().lower()).strip("-")[:80] or "enterprise-idp"
    alias = base_alias
    suffix = 1
    while central.scalar(select(IdentityProvider.id).where(IdentityProvider.alias == alias)):
        suffix += 1
        alias = f"{base_alias}-{suffix}"

    idp = IdentityProvider(
        name=body.name.strip(),
        alias=alias,
        type=body.type.strip(),
        protocol=body.protocol,
        status="Active",
        deployment_mode=settings.rbac,
        is_primary=True,
        default_for_console=True,
        supports_auth=True,
        supports_directory_sync=False,
        supports_provisioning=False,
        config=cfg,
        encrypted_secret=encrypt(body.clientSecret.strip()) if body.clientSecret and body.clientSecret.strip() else None,
    )
    central.add(idp)
    central.flush()
    central.add(PlatformAuditLog(
        actor_subject="day0-setup",
        action="platform:setup-idp",
        target=idp.id,
        result="Allowed",
        metadata_json={"alias": idp.alias, "type": idp.type, "protocol": idp.protocol, "issuer": issuer},
    ))
    central.commit()
    return {
        "id": idp.id,
        "alias": idp.alias,
        "name": idp.name,
        "type": idp.type,
        "protocol": idp.protocol,
        "issuerUrl": issuer,
        "nextStep": "Sign in through this identity provider and complete initial administrator bootstrap.",
    }


@router.post("/bootstrap-admin")
def bootstrap_initial_admin(
    body: BootstrapAdminRequest,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(current_principal),
    x_nexyom_bootstrap_token: str = Header(default=""),
):
    """Fail-closed, one-time initialization of the first Platform Administrator.

    Requires EITHER:
    1. Enterprise bootstrap: explicitly configured trusted issuer AND immutable group ID present in the verified token.
    2. Local bootstrap: a valid, unexpired, single-use bootstrap credential (SHA-256 hash stored server-side).

    Never grants Super Admin based solely on authentication, role names, or email addresses.
    Rejects service accounts, expired tokens, revoked administrators, replays, and post-initialization requests.
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    claims = actor.claims or {}
    tok_iss = str(claims.get("iss") or "").strip().rstrip("/")
    actor_subject = str(actor.subject or "").strip()

    # 1. Reject service-account tokens unconditionally.
    if _is_service_account_principal(actor):
        _audit_bootstrap(central, actor_subject, "Denied", "service_account_forbidden", issuer=tok_iss)
        central.commit()
        raise HTTPException(status_code=403, detail="Service accounts cannot bootstrap platform administrator access")

    # 2. Verify non-empty immutable subject, issuer, and token expiration (defense in depth).
    if not actor_subject or not tok_iss:
        _audit_bootstrap(central, actor_subject, "Denied", "missing_identity_claims", issuer=tok_iss)
        central.commit()
        raise HTTPException(status_code=401, detail="Verified issuer and immutable subject are required")
    exp_claim = claims.get("exp")
    if exp_claim is not None:
        try:
            if float(exp_claim) <= now.timestamp():
                _audit_bootstrap(central, actor_subject, "Denied", "expired_token", issuer=tok_iss)
                central.commit()
                raise HTTPException(status_code=401, detail="Access token has expired")
        except (TypeError, ValueError):
            _audit_bootstrap(central, actor_subject, "Denied", "invalid_token_expiry", issuer=tok_iss)
            central.commit()
            raise HTTPException(status_code=401, detail="Invalid token expiration claim")

    # 3. Serialize concurrent bootstrap attempts in PostgreSQL before checking state.
    if central.bind and central.bind.dialect.name == "postgresql":
        central.execute(text("LOCK TABLE platform_role_assignments, platform_settings IN SHARE ROW EXCLUSIVE MODE"))

    state_row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == BOOTSTRAP_STATE_KEY))
    state: dict[str, Any] = dict(state_row.value or {}) if state_row else {}
    existing_admins = central.scalar(select(func.count()).select_from(PlatformRoleAssignment)) or 0

    # 4. Permanently disabled after successful initialization.
    if state.get("initialized") is True or existing_admins > 0:
        _audit_bootstrap(central, actor_subject, "Denied", "already_initialized", issuer=tok_iss, email=actor.email)
        central.commit()
        raise HTTPException(status_code=403, detail="Initial platform administrator has already been configured")

    # 5. Revoked/disabled administrators can never regain access through bootstrap (including legacy un-issued rows).
    existing_user = central.scalar(
        select(PlatformUser).where(PlatformUser.subject == actor_subject, PlatformUser.issuer == tok_iss)
    )
    legacy_revoked = central.scalar(
        select(PlatformUser).where(
            PlatformUser.subject == actor_subject,
            PlatformUser.issuer.is_(None),
            PlatformUser.active.is_(False),
        )
    )
    if (existing_user and not existing_user.active) or legacy_revoked:
        rev_target = existing_user or legacy_revoked
        _audit_bootstrap(central, actor_subject, "Denied", "revoked_user", issuer=tok_iss, target=rev_target.id, email=actor.email)
        central.commit()
        raise HTTPException(status_code=403, detail="Revoked administrators cannot regain access through bootstrap")

    # 6. If a trusted bootstrap issuer is configured, reject tokens from any other issuer unconditionally.
    trusted_issuer = settings.bootstrap_admin_issuer.strip().rstrip("/")
    trusted_group_id = settings.bootstrap_admin_group_id.strip()
    if trusted_issuer and tok_iss != trusted_issuer:
        _audit_bootstrap(central, actor_subject, "Denied", "invalid_issuer", issuer=tok_iss, email=actor.email)
        central.commit()
        raise HTTPException(status_code=403, detail="Bootstrap requires a token from the trusted bootstrap issuer")

    # 7. Authorize via either (a) trusted issuer + immutable group ID, OR (b) unexpired single-use bootstrap credential.
    header_token = x_nexyom_bootstrap_token.strip() if isinstance(x_nexyom_bootstrap_token, str) else ""
    body_token = (body.bootstrapToken or "").strip()
    provided_token = header_token or body_token
    consumed_hashes: set[str] = {str(h) for h in (state.get("consumedTokenHashes") or []) if h}

    raw_groups = claims.get("groups", []) or []
    if isinstance(raw_groups, str):
        raw_groups = [raw_groups]
    token_groups = {str(g) for g in raw_groups}

    method: str | None = None
    consumed_digest: str | None = None
    deny_reason = "unauthorized"
    deny_detail = "Administrator bootstrap requires a trusted issuer and group ID or a valid single-use bootstrap credential"

    if trusted_issuer and trusted_group_id and tok_iss == trusted_issuer and trusted_group_id in token_groups:
        method = "enterprise_group"
    elif provided_token:
        provided_digest = _hash_token(provided_token)
        if provided_digest in consumed_hashes:
            deny_reason = "credential_replayed"
            deny_detail = "Bootstrap credential has already been used"
        else:
            # Prefer server-issued DB credential; fall back to env-configured hashed credential.
            expected_hash = ""
            expires_at: datetime | None = None
            already_used = False
            if state.get("tokenHash"):
                expected_hash = str(state.get("tokenHash") or "").strip().lower()
                expires_at = _parse_iso_utc(str(state.get("expiresAt") or ""))
                already_used = bool(state.get("used"))
            elif settings.bootstrap_admin_token_hash.strip():
                expected_hash = settings.bootstrap_admin_token_hash.strip().lower()
                expires_at = _parse_iso_utc(settings.bootstrap_admin_token_expires_at)
                already_used = False

            if not expected_hash:
                deny_reason = "invalid_credential"
                deny_detail = "Invalid bootstrap credential"
            elif already_used:
                deny_reason = "credential_replayed"
                deny_detail = "Bootstrap credential has already been used"
            elif not expires_at or expires_at <= now:
                deny_reason = "credential_expired"
                deny_detail = "Bootstrap credential is expired or missing an expiration timestamp"
            elif not hmac.compare_digest(provided_digest, expected_hash):
                deny_reason = "invalid_credential"
                deny_detail = "Invalid bootstrap credential"
            else:
                method = "bootstrap_credential"
                consumed_digest = provided_digest
    elif trusted_issuer and trusted_group_id:
        deny_reason = "invalid_group"
        deny_detail = "Token does not belong to the authorized bootstrap administrator group"
    else:
        deny_reason = "bootstrap_not_configured"
        deny_detail = "Administrator bootstrap is not authorized: configure trusted issuer and group ID or provide a valid bootstrap credential"

    if not method:
        _audit_bootstrap(central, actor_subject, "Denied", deny_reason, issuer=tok_iss, email=actor.email)
        central.commit()
        raise HTTPException(status_code=403, detail=deny_detail)

    # 8. Grant the platform admin role bound to the verified immutable subject and issuer.
    role_name = settings.bootstrap_admin_role
    role = central.scalar(select(PlatformRole).where(PlatformRole.name == role_name))
    if not role:
        role = PlatformRole(name=role_name, description="Initial platform super administrator", status="Active", type="System")
        central.add(role)
        central.flush()
    user = existing_user
    if not user:
        user = PlatformUser(
            issuer=tok_iss,
            subject=actor_subject,
            email=actor.email,
            display_name=body.displayName.strip() or actor.email or actor_subject,
            active=True,
        )
        central.add(user)
        central.flush()
    central.add(PlatformRoleAssignment(user_id=user.id, role_id=role.id))

    # 9. Permanently disable bootstrap and record consumed credential digest to prevent replay.
    if consumed_digest:
        consumed_hashes.add(consumed_digest)
    new_state = {
        "initialized": True,
        "used": True,
        "subject": actor_subject,
        "issuer": tok_iss,
        "email": actor.email,
        "method": method,
        "groupId": trusted_group_id if method == "enterprise_group" else None,
        "tokenHash": None,
        "expiresAt": None,
        "consumedTokenHashes": sorted(consumed_hashes),
        "initializedAt": now.isoformat(),
    }
    if state_row:
        state_row.value = new_state
    else:
        central.add(PlatformSetting(key=BOOTSTRAP_STATE_KEY, value=new_state))

    _audit_bootstrap(
        central,
        actor_subject,
        "Allowed",
        "initialized",
        issuer=tok_iss,
        method=method,
        target=user.id,
        email=actor.email,
    )
    central.commit()
    return {"initialized": True, "subject": actor_subject, "issuer": tok_iss, "role": role.name, "method": method}


def _audit_invitation(
    central: Session,
    actor_subject: str,
    action: str,
    target: str,
    result: str,
    reason: str,
    **extra: Any,
) -> None:
    """Append a secret-free audit record for invitation lifecycle events (never logs tokens or hashes)."""
    meta: dict[str, Any] = {"reason": reason}
    for k, v in extra.items():
        if v is not None and k.lower() not in {"token", "tokenhash", "token_hash", "rawtoken", "invitationtoken"}:
            meta[k] = v
    central.add(PlatformAuditLog(
        actor_subject=actor_subject or "unknown",
        action=action,
        target=target or "invitation",
        result=result,
        metadata_json=meta,
    ))


def _is_active_platform_admin(central: Session, subject: str, issuer: str | None = None) -> bool:
    norm_subject = str(subject or "").strip()
    norm_issuer = str(issuer or "").strip().rstrip("/")
    if not norm_subject or not norm_issuer:
        return False
    role_name = get_settings().bootstrap_admin_role
    row = central.scalar(
        select(PlatformRoleAssignment.id)
        .join(PlatformUser, PlatformRoleAssignment.user_id == PlatformUser.id)
        .join(PlatformRole, PlatformRoleAssignment.role_id == PlatformRole.id)
        .where(
            PlatformUser.subject == norm_subject,
            PlatformUser.issuer == norm_issuer,
            PlatformUser.active.is_(True),
            PlatformRole.name == role_name,
            PlatformRole.status == "Active",
        )
    )
    return bool(row)


def _extract_tenant_id(actor: Principal) -> str | None:
    claims = actor.claims or {}
    val = actor.tenant_id or claims.get("tenant_id") or claims.get("org_id") or claims.get("tid") or claims.get("organization")
    cleaned = str(val).strip() if val else ""
    return cleaned or None


def _validate_invitation_role_and_scope(
    db: Session,
    role_id: str | None,
    scope_instance_id: str | None,
    expected_tenant_id: str | None,
) -> tuple[Role | None, ScopeInstance | None]:
    role = None
    if role_id:
        role = db.get(Role, role_id)
        if not role or role.status != "Active":
            raise HTTPException(status_code=422, detail="Choose an active assignable role")
        if str(role.type or "").strip().lower() in {"system", "built-in"}:
            raise HTTPException(status_code=403, detail="System or built-in roles cannot be assigned via invitation")
        if role.name.strip().lower() == get_settings().bootstrap_admin_role.strip().lower():
            raise HTTPException(status_code=403, detail="Privileged platform administrator role cannot be assigned via invitation")
    scope_inst = None
    if scope_instance_id:
        scope_inst = db.get(ScopeInstance, scope_instance_id)
        if not scope_inst:
            raise HTTPException(status_code=422, detail="Unknown scope instance")
        if expected_tenant_id:
            meta = scope_inst.metadata_json or {}
            scope_tenant = meta.get("tenant_id") or meta.get("tenantId") or meta.get("org_id") or meta.get("orgId") or meta.get("tenantKey")
            if scope_tenant and str(scope_tenant).strip() != expected_tenant_id:
                raise HTTPException(status_code=403, detail="Target scope instance does not belong to the expected tenant/organization")
    return role, scope_inst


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
            "expectedIssuer": r.expected_issuer,
            "expectedTenantId": r.expected_tenant_id,
            "expectedSubject": r.expected_subject,
            "status": r.status,
            "invitedBy": r.invited_by,
            "expiresAt": r.expires_at,
            "acceptedAt": r.accepted_at,
            "acceptedIssuer": r.accepted_issuer,
            "revokedAt": r.revoked_at,
            "lastError": r.last_error,
            "createdAt": r.created_at,
        }
        for r in rows
    ]


@router.post("/invitations", status_code=201)
def create_invitation(
    body: InvitationCreate,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_capability("users:create")),
):
    if _is_service_account_principal(actor):
        _audit_invitation(central, actor.subject, "invitation:create", body.email, "Denied", "service_account_forbidden")
        central.commit()
        raise HTTPException(status_code=403, detail="Service accounts cannot create user invitations")
    email = body.email.strip().lower()
    if "@" not in email or "." not in email.split("@", 1)[1]:
        raise HTTPException(status_code=422, detail="Enter a valid email address")

    resolved_app = resolve_app_id(body.appId, central) if body.appId else None
    if (body.roleId or body.scopeInstanceId) and not resolved_app:
        raise HTTPException(status_code=422, detail="appId is required when assigning a role or scope via invitation")

    expected_issuer = (body.expectedIssuer or "").strip().rstrip("/") or None
    expected_tenant_id = (body.expectedTenantId or "").strip() or None
    expected_subject = (body.expectedSubject or "").strip() or None
    is_plat_admin = bool(actor.platform_admin or _is_active_platform_admin(central, actor.subject, str((actor.claims or {}).get("iss") or "")))
    inviter_issuer = str((actor.claims or {}).get("iss") or "").strip().rstrip("/") or None

    if not is_plat_admin and not resolved_app:
        _audit_invitation(central, actor.subject, "invitation:create", email, "Denied", "delegated_admin_requires_app")
        central.commit()
        raise HTTPException(status_code=403, detail="Delegated administrators must specify an authorized application")

    if resolved_app:
        app = central.get(Application, resolved_app)
        if not app or app.status not in {"Active", "Draft"}:
            raise HTTPException(status_code=404, detail="Application not found or inactive")
        if body.roleId or body.scopeInstanceId or not is_plat_admin:
            with tenant_db(resolved_app, central) as db:
                role, _ = _validate_invitation_role_and_scope(db, body.roleId, body.scopeInstanceId, expected_tenant_id)
                if not is_plat_admin:
                    assert_actor_authority(
                        db,
                        actor,
                        required_capabilities="users:create",
                        target_scope_instance_id=body.scopeInstanceId,
                        target_role=role,
                        operation="invite",
                    )

    raw_token = f"nx_inv_{secrets.token_urlsafe(32)}"
    inv = UserInvitation(
        email=email,
        display_name=body.displayName.strip() or email,
        application_id=resolved_app,
        role_id=body.roleId or None,
        scope_instance_id=body.scopeInstanceId or None,
        expected_issuer=expected_issuer,
        expected_tenant_id=expected_tenant_id,
        expected_subject=expected_subject,
        token_hash=_hash_token(raw_token),
        status="Pending",
        invited_by=actor.subject,
        invited_by_issuer=inviter_issuer,
        invited_by_is_platform_admin=is_plat_admin,
        expires_at=datetime.now(timezone.utc) + timedelta(days=body.expiresInDays),
    )
    central.add(inv)
    central.flush()
    _audit_invitation(
        central,
        actor.subject,
        "invitation:create",
        inv.id,
        "Changed",
        "created",
        email=email,
        applicationId=resolved_app,
        roleId=body.roleId,
        scopeInstanceId=body.scopeInstanceId,
        expectedIssuer=expected_issuer,
        expectedTenantId=expected_tenant_id,
        expectedSubject=expected_subject,
        expiresAt=inv.expires_at.isoformat(),
    )
    central.commit()
    return {
        "id": inv.id,
        "email": inv.email,
        "applicationId": inv.application_id,
        "expectedIssuer": inv.expected_issuer,
        "expectedTenantId": inv.expected_tenant_id,
        "expectedSubject": inv.expected_subject,
        "status": inv.status,
        "expiresAt": inv.expires_at,
        "invitationToken": raw_token,  # Shown once; only SHA-256 hash is stored at rest.
    }


@router.post("/invitations/accept")
def accept_invitation(
    body: InvitationAccept,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(current_principal),
    x_nexyom_app_id: str = Header(default=""),
):
    """Accept an enterprise invitation using a verified identity bound to issuer, app, tenant, and subject."""
    now = datetime.now(timezone.utc)
    claims = actor.claims or {}
    actor_subject = str(actor.subject or "").strip()
    tok_iss = str(claims.get("iss") or "").strip().rstrip("/")
    actor_email = (actor.email or "").strip().lower()
    actor_tenant = _extract_tenant_id(actor)

    # 1. Reject service-account tokens unconditionally.
    if _is_service_account_principal(actor):
        _audit_invitation(central, actor_subject, "invitation:accept", "unknown", "Denied", "service_account_forbidden", issuer=tok_iss)
        central.commit()
        raise HTTPException(status_code=403, detail="Service accounts cannot accept user invitations")

    # 2. Require verified immutable identity claims (subject, issuer, unexpired token, verified email).
    if not actor_subject or not tok_iss:
        _audit_invitation(central, actor_subject, "invitation:accept", "unknown", "Denied", "missing_identity_claims", issuer=tok_iss)
        central.commit()
        raise HTTPException(status_code=401, detail="Verified issuer and immutable subject claims are required")
    exp_claim = claims.get("exp")
    if exp_claim is not None:
        try:
            if float(exp_claim) <= now.timestamp():
                _audit_invitation(central, actor_subject, "invitation:accept", "unknown", "Denied", "expired_token", issuer=tok_iss)
                central.commit()
                raise HTTPException(status_code=401, detail="Access token has expired")
        except (TypeError, ValueError):
            _audit_invitation(central, actor_subject, "invitation:accept", "unknown", "Denied", "invalid_token_expiry", issuer=tok_iss)
            central.commit()
            raise HTTPException(status_code=401, detail="Invalid token expiration claim")
    if not actor_email:
        _audit_invitation(central, actor_subject, "invitation:accept", "unknown", "Denied", "missing_email", issuer=tok_iss)
        central.commit()
        raise HTTPException(status_code=403, detail="Verified email claim is required to accept an invitation")
    if claims.get("email_verified") is not True:
        _audit_invitation(central, actor_subject, "invitation:accept", "unknown", "Denied", "unverified_email", issuer=tok_iss, email=actor_email)
        central.commit()
        raise HTTPException(status_code=403, detail="Only identities with a verified email claim can accept invitations")

    # 3. Lock the invitation row in PostgreSQL to serialize concurrent acceptance attempts.
    digest = _hash_token(body.token.strip())
    stmt = select(UserInvitation).where(UserInvitation.token_hash == digest)
    if central.bind and central.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    inv = central.scalar(stmt)
    if not inv:
        _audit_invitation(central, actor_subject, "invitation:accept", "unknown", "Denied", "invalid_token", issuer=tok_iss, email=actor_email)
        central.commit()
        raise HTTPException(status_code=404, detail="Invitation is invalid or not found")

    if inv.status == "Revoked" or inv.revoked_at is not None:
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "revoked", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
        central.commit()
        raise HTTPException(status_code=410, detail="Invitation has been revoked")

    exp = inv.expires_at if inv.expires_at.tzinfo else inv.expires_at.replace(tzinfo=timezone.utc)
    if exp <= now:
        inv.status = "Expired"
        _audit_invitation(central, actor_subject, "invitation:expire", inv.id, "Denied", "expired", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
        central.commit()
        raise HTTPException(status_code=410, detail="Invitation has expired")

    if inv.status == "Accepted":
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "replay", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
        central.commit()
        raise HTTPException(status_code=409, detail="Invitation has already been accepted")

    is_recovery = inv.status == "PendingRecovery"
    if is_recovery:
        if inv.accepted_subject != actor_subject or (inv.accepted_issuer or "") != tok_iss:
            _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "recovery_identity_mismatch", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
            central.commit()
            raise HTTPException(status_code=403, detail="Only the original accepting identity may retry recovery")
    elif inv.status != "Pending":
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "concurrent_conflict", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
        central.commit()
        raise HTTPException(status_code=409, detail="Invitation acceptance is already in progress")

    # 4. Enforce email, issuer, tenant, immutable subject, and application bindings.
    if actor_email != inv.email.lower():
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "email_mismatch", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
        central.commit()
        raise HTTPException(status_code=403, detail="Authenticated email does not match this invitation")

    if inv.expected_issuer and tok_iss != inv.expected_issuer.rstrip("/"):
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "invalid_issuer", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
        central.commit()
        raise HTTPException(status_code=403, detail="Authenticated identity provider does not match this invitation")

    if inv.expected_tenant_id and actor_tenant != inv.expected_tenant_id:
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "invalid_tenant", issuer=tok_iss, email=actor_email, tenantId=actor_tenant, applicationId=inv.application_id)
        central.commit()
        raise HTTPException(status_code=403, detail="Authenticated tenant/organization does not match this invitation")

    if inv.expected_subject and actor_subject != inv.expected_subject:
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "invalid_subject", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
        central.commit()
        raise HTTPException(status_code=403, detail="Authenticated identity does not match the bound invitation subject")

    header_app = x_nexyom_app_id.strip() if isinstance(x_nexyom_app_id, str) else ""
    requested_app_raw = (body.appId or "").strip() or header_app
    if requested_app_raw and inv.application_id:
        requested_app = resolve_app_id(requested_app_raw, central)
        if requested_app != inv.application_id:
            _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "cross_application_mismatch", issuer=tok_iss, email=actor_email, applicationId=inv.application_id, requestedAppId=requested_app)
            central.commit()
            raise HTTPException(status_code=403, detail="Invitation cannot be accepted for a different application")

    token_app_id = str(claims.get("application_id") or "").strip()
    if token_app_id and inv.application_id and token_app_id != inv.application_id:
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "cross_application_token_mismatch", issuer=tok_iss, email=actor_email, applicationId=inv.application_id, tokenAppId=token_app_id)
        central.commit()
        raise HTTPException(status_code=403, detail="Access token application context does not match this invitation")

    if inv.application_id:
        app = central.get(Application, inv.application_id)
        if not app or app.status not in {"Active", "Draft"}:
            _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "application_unavailable", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
            central.commit()
            raise HTTPException(status_code=404, detail="Target application is unavailable or inactive")

    # 5. Revalidate inviter authority at acceptance time (central control-plane check, provider-bound).
    if inv.invited_by_issuer:
        inviter_platform_user = central.scalar(
            select(PlatformUser).where(PlatformUser.subject == inv.invited_by, PlatformUser.issuer == inv.invited_by_issuer.rstrip("/"))
        )
    else:
        inviter_platform_user = central.scalar(select(PlatformUser).where(PlatformUser.subject == inv.invited_by))
    if inviter_platform_user and not inviter_platform_user.active:
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "inviter_revoked", issuer=tok_iss, email=actor_email, applicationId=inv.application_id, inviter=inv.invited_by)
        central.commit()
        raise HTTPException(status_code=403, detail="Inviter account has been revoked; invitation is no longer valid")
    if inv.invited_by_is_platform_admin:
        if not _is_active_platform_admin(central, inv.invited_by, inv.invited_by_issuer):
            _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "inviter_lost_authority", issuer=tok_iss, email=actor_email, applicationId=inv.application_id, inviter=inv.invited_by)
            central.commit()
            raise HTTPException(status_code=403, detail="Inviter no longer holds platform administrator authority")
    elif not inv.application_id:
        _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "inviter_lost_authority", issuer=tok_iss, email=actor_email, inviter=inv.invited_by)
        central.commit()
        raise HTTPException(status_code=403, detail="Delegated invitation lacks a target application")

    # 6. Atomically claim the invitation before touching the tenant DB (prevents concurrent double acceptance).
    prev_status = inv.status
    inv.status = "Accepting"
    inv.accepted_subject = actor_subject
    inv.accepted_issuer = tok_iss
    inv.accepted_tenant_id = actor_tenant
    inv.last_error = None
    central.commit()

    # 7. Provision tenant user, immutable UserIdentity binding, and validated role/scope assignment.
    if inv.application_id:
        try:
            with tenant_db(inv.application_id, central) as db:
                role, _ = _validate_invitation_role_and_scope(db, inv.role_id, inv.scope_instance_id, inv.expected_tenant_id)

                # Revalidate delegated inviter's current tenant authority, scope, and role dominance.
                if not inv.invited_by_is_platform_admin:
                    inviter_tenant_user = db.scalar(select(User).where(User.subject == inv.invited_by))
                    if not inviter_tenant_user or inviter_tenant_user.access_revoked or inviter_tenant_user.deleted_in_source or inviter_tenant_user.status != "Active":
                        raise HTTPException(status_code=403, detail="Inviter is revoked or inactive in target application")
                    inviter_principal = Principal(
                        subject=inv.invited_by,
                        email=inviter_tenant_user.email,
                        client_id=None,
                        platform_admin=False,
                        claims={"iss": inv.invited_by_issuer or ""},
                    )
                    assert_actor_authority(
                        db,
                        inviter_principal,
                        required_capabilities="users:create",
                        target_scope_instance_id=inv.scope_instance_id,
                        target_role=role,
                        operation="invite",
                    )

                # Prevent revoked/disabled/deleted users from regaining access via (issuer, subject), User.subject, OR email.
                identity = db.scalar(
                    select(UserIdentity).where(UserIdentity.issuer == tok_iss, UserIdentity.subject == actor_subject)
                )
                user_by_sub = db.scalar(select(User).where(User.subject == actor_subject))
                if identity:
                    id_user = db.get(User, identity.user_id)
                    if id_user and (id_user.access_revoked or id_user.deleted_in_source or id_user.status != "Active"):
                        raise HTTPException(status_code=403, detail="Revoked, disabled, or deleted users cannot regain access via invitation")
                    user = id_user
                elif user_by_sub:
                    # Never silently merge a different issuer's user sharing the same bare subject.
                    other_iss = db.scalar(
                        select(UserIdentity.id).where(
                            UserIdentity.user_id == user_by_sub.id,
                            UserIdentity.issuer.is_not(None),
                            UserIdentity.issuer != tok_iss,
                        )
                    )
                    if other_iss:
                        raise HTTPException(status_code=409, detail="Subject belongs to a different identity provider")
                    if user_by_sub.access_revoked or user_by_sub.deleted_in_source or user_by_sub.status != "Active":
                        raise HTTPException(status_code=403, detail="Revoked, disabled, or deleted users cannot regain access via invitation")
                    user = user_by_sub
                else:
                    user = None

                # Also reject if another record with the same email is revoked/disabled/deleted.
                blocked_by_email = db.scalar(
                    select(User.id).where(
                        func.lower(User.email) == actor_email,
                        (User.access_revoked.is_(True)) | (User.deleted_in_source.is_(True)) | (User.status != "Active"),
                    )
                )
                if blocked_by_email:
                    raise HTTPException(status_code=403, detail="Revoked, disabled, or deleted users cannot regain access via invitation")

                if not user:
                    user = User(
                        subject=actor_subject,
                        name=inv.display_name or actor_email or actor_subject,
                        email=actor_email,
                        description=actor_email,
                        type="Human",
                        status="Active",
                        external_source="invitation",
                        provisioned_at=now,
                    )
                    db.add(user)
                    db.flush()

                if not identity:
                    db.add(UserIdentity(user_id=user.id, issuer=tok_iss, subject=actor_subject, tenant_id=actor_tenant, verified_at=now))
                    db.flush()

                # Idempotent role/scope assignment; never reactivate revoked/paused assignments.
                if inv.role_id and role is not None:
                    if inv.scope_instance_id:
                        existing_rsa = db.scalar(
                            select(RoleScopeAssignment).where(
                                RoleScopeAssignment.user_id == user.id,
                                RoleScopeAssignment.role_id == role.id,
                                RoleScopeAssignment.scope_instance_id == inv.scope_instance_id,
                            )
                        )
                        if existing_rsa:
                            if existing_rsa.status != "Active" or existing_rsa.revoked_at is not None:
                                raise HTTPException(status_code=403, detail="Existing revoked assignment cannot be reactivated via invitation")
                        else:
                            db.add(RoleScopeAssignment(
                                user_id=user.id,
                                role_id=role.id,
                                scope_instance_id=inv.scope_instance_id,
                                assigned_by=f"invitation:{inv.invited_by}",
                                status="Active",
                            ))
                    else:
                        existing_ur = db.scalar(select(UserRole).where(UserRole.user_id == user.id, UserRole.role_id == role.id))
                        if existing_ur:
                            if existing_ur.status != "Active" or existing_ur.revoked_at is not None:
                                raise HTTPException(status_code=403, detail="Existing revoked role assignment cannot be reactivated via invitation")
                        else:
                            db.add(UserRole(
                                user_id=user.id,
                                role_id=role.id,
                                assigned_by=f"invitation:{inv.invited_by}",
                                status="Active",
                            ))

                db.add(AuditEvent(
                    actor=actor_subject,
                    subject=actor_subject,
                    tenant_key=actor_tenant,
                    action="invitation:accepted",
                    target=inv.id,
                    result="Allowed",
                    source="Invitation Flow",
                    category="Provisioning",
                    metadata_json={
                        "issuer": tok_iss,
                        "recovered": is_recovery,
                        "roleId": inv.role_id,
                        "scopeInstanceId": inv.scope_instance_id,
                    },
                ))
                db.commit()
        except HTTPException as exc:
            inv.status = prev_status
            if prev_status == "Pending":
                inv.accepted_subject = None
                inv.accepted_issuer = None
                inv.accepted_tenant_id = None
            inv.last_error = str(exc.detail)[:500]
            _audit_invitation(central, actor_subject, "invitation:accept", inv.id, "Denied", "rejected_in_tenant", issuer=tok_iss, email=actor_email, applicationId=inv.application_id, detail=str(exc.detail)[:200])
            central.commit()
            raise
        except Exception as exc:
            inv.status = "PendingRecovery"
            inv.last_error = str(exc)[:1000]
            _audit_invitation(central, actor_subject, "invitation:accept-failed", inv.id, "Denied", "partial_failure", issuer=tok_iss, email=actor_email, applicationId=inv.application_id)
            central.commit()
            raise HTTPException(status_code=503, detail="Invitation provisioning failed; retry acceptance to recover") from exc

        try:
            cache.invalidate_app(inv.application_id)
        except RuntimeError:
            pass

    # 8. Mark accepted only after tenant provisioning and role assignment commit cleanly.
    inv.status = "Accepted"
    inv.accepted_at = now
    inv.last_error = None
    _audit_invitation(
        central,
        actor_subject,
        "invitation:accept",
        inv.id,
        "Allowed",
        "recovered" if is_recovery else "accepted",
        email=actor_email,
        issuer=tok_iss,
        tenantId=actor_tenant,
        applicationId=inv.application_id,
        roleId=inv.role_id,
        scopeInstanceId=inv.scope_instance_id,
    )
    central.commit()
    return {
        "accepted": True,
        "applicationId": inv.application_id,
        "email": actor_email,
        "subject": actor_subject,
        "issuer": tok_iss,
        "recovered": is_recovery,
    }


@router.delete("/invitations/{invitation_id}")
def revoke_invitation(invitation_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    inv = central.get(UserInvitation, invitation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Invitation not found")
    if inv.status == "Accepted":
        _audit_invitation(central, actor.subject, "invitation:revoke", inv.id, "Denied", "already_accepted", applicationId=inv.application_id)
        central.commit()
        raise HTTPException(status_code=409, detail="Accepted invitations cannot be revoked")
    if inv.status == "Revoked":
        return {"revoked": True, "id": inv.id, "alreadyRevoked": True}
    inv.status = "Revoked"
    inv.revoked_at = datetime.now(timezone.utc)
    _audit_invitation(central, actor.subject, "invitation:revoke", inv.id, "Changed", "revoked", email=inv.email, applicationId=inv.application_id)
    central.commit()
    return {"revoked": True, "id": inv.id}
