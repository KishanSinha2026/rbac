from dataclasses import dataclass, replace
from functools import lru_cache
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from cryptography.fernet import Fernet, InvalidToken
import jwt
from jwt import PyJWKClient
from app.core.config import get_settings


bearer = HTTPBearer(auto_error=False)
ALLOWED_JWT_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384"]


@dataclass(frozen=True)
class Principal:
    subject: str
    email: str | None
    client_id: str | None
    platform_admin: bool
    claims: dict
    tenant_id: str | None = None


@lru_cache(maxsize=16)
def jwks_client_for(url: str) -> PyJWKClient:
    return PyJWKClient(url, cache_jwk_set=True, lifespan=300)


def jwks_client() -> PyJWKClient:
    return jwks_client_for(get_settings().jwks_url)


def _trusted_oidc_sources() -> list[tuple[str, str, str]]:
    """Return list of (issuer, jwks_url, audience) for local Keycloak and configured enterprise OIDC IdPs."""
    settings = get_settings()
    sources: list[tuple[str, str, str]] = []
    if settings.keycloak_url and settings.keycloak_realm:
        sources.append((settings.issuer, settings.jwks_url, settings.keycloak_audience))
    if settings.entra_issuer and settings.entra_client_id:
        sources.append((settings.entra_issuer, f"{settings.entra_issuer}/discovery/v2.0/keys", settings.entra_client_id))
    if settings.okta_issuer and settings.okta_client_id:
        sources.append((settings.okta_issuer, f"{settings.okta_issuer}/v1/keys", settings.okta_client_id))
    if settings.oidc_issuer_url and settings.oidc_jwks_uri and settings.oidc_client_id:
        sources.append((settings.oidc_issuer_url.rstrip("/"), settings.oidc_jwks_uri, settings.oidc_client_id))
    if settings.google_client_id and settings.google_issuer_url:
        sources.append((settings.google_issuer_url.rstrip("/"), "https://www.googleapis.com/oauth2/v3/certs", settings.google_client_id))

    # Include dynamically registered active OIDC IdentityProviders from the central DB.
    try:
        from sqlalchemy import select
        from app.core.db import CentralSession
        from app.models.central import IdentityProvider

        with CentralSession() as db:
            rows = db.scalars(
                select(IdentityProvider).where(
                    IdentityProvider.protocol == "OIDC",
                    IdentityProvider.status == "Active",
                )
            ).all()
            for row in rows:
                cfg = row.config or {}
                issuer = str(cfg.get("issuerUrl") or cfg.get("url") or "").strip().rstrip("/")
                jwks_uri = str(cfg.get("jwksUri") or "").strip()
                client_id = str(cfg.get("clientId") or "").strip()
                if issuer and jwks_uri and client_id:
                    entry = (issuer, jwks_uri, client_id)
                    if entry not in sources:
                        sources.append(entry)
    except Exception:
        pass
    return sources


def decode_token(token: str) -> Principal:
    settings = get_settings()
    unverified_issuer = ""
    try:
        unverified_claims = jwt.decode(token, options={"verify_signature": False})
        unverified_issuer = str(unverified_claims.get("iss") or "").rstrip("/")
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed access token") from exc

    sources = _trusted_oidc_sources()
    selected = next((src for src in sources if src[0].rstrip("/") == unverified_issuer), None)
    if selected is None:
        # Always attempt default Keycloak verification if no match so existing tests/errors behave predictably.
        selected = (settings.issuer, settings.jwks_url, settings.keycloak_audience)

    expected_issuer, target_jwks, expected_audience = selected
    try:
        key = jwks_client_for(target_jwks).get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            key,
            algorithms=ALLOWED_JWT_ALGORITHMS,
            audience=expected_audience,
            issuer=expected_issuer,
            options={"require": ["exp", "iat", "iss", "sub", "aud"]},
            leeway=30,
        )
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired access token") from exc

    realm_roles = claims.get("realm_access", {}).get("roles", []) or []
    client_roles = claims.get("resource_access", {}).get(settings.keycloak_audience, {}).get("roles", []) or []
    generic_roles = claims.get("roles", []) or []
    if isinstance(generic_roles, str):
        generic_roles = [generic_roles]
    is_admin = (
        settings.bootstrap_admin_role in realm_roles
        or settings.bootstrap_admin_role in client_roles
        or settings.bootstrap_admin_role in generic_roles
    )
    tenant_id = (
        claims.get("tenant_id")
        or claims.get("org_id")
        or claims.get("tid")
        or claims.get("organization")
    )
    return Principal(
        subject=claims["sub"],
        email=claims.get("email"),
        client_id=claims.get("azp") or claims.get("client_id"),
        platform_admin=is_admin,
        claims=claims,
        tenant_id=str(tenant_id) if tenant_id else None,
    )


def current_principal(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
    if credentials is None:
        raise HTTPException(status_code=401, detail="Bearer token required")
    return decode_token(credentials.credentials)


def require_admin(principal: Principal = Depends(current_principal)) -> Principal:
    if not principal.platform_admin:
        from sqlalchemy import select
        from app.core.db import CentralSession
        from app.models.central import PlatformRole, PlatformRoleAssignment, PlatformUser

        with CentralSession() as db:
            permitted = db.scalar(
                select(PlatformRoleAssignment.id)
                .join(PlatformUser, PlatformRoleAssignment.user_id == PlatformUser.id)
                .join(PlatformRole, PlatformRoleAssignment.role_id == PlatformRole.id)
                .where(
                    PlatformUser.subject == principal.subject,
                    PlatformUser.active.is_(True),
                    PlatformRole.name == get_settings().bootstrap_admin_role,
                    PlatformRole.status == "Active",
                )
            )
        if not permitted:
            raise HTTPException(status_code=403, detail="Platform administrator role required")
        return replace(principal, platform_admin=True)
    return principal


def require_tenant_access(app_id: str, principal: Principal) -> None:
    if principal.platform_admin:
        return
    if get_settings().single_application_mode and app_id in {"default", "primary", "global"}:
        return
    if principal.claims.get("application_id") != app_id:
        raise HTTPException(status_code=403, detail="Application boundary violation")


def cipher() -> Fernet:
    settings = get_settings()
    if not settings.fernet_key or (
        settings.environment == "production" and settings.fernet_key == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    ):
        raise RuntimeError("A unique FERNET_KEY is required")
    return Fernet(settings.fernet_key.encode())


def encrypt(value: str) -> str:
    return cipher().encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    try:
        return cipher().decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("Encrypted configuration could not be decrypted") from exc
