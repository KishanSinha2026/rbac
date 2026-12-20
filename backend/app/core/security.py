from dataclasses import dataclass, replace
from functools import lru_cache
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from cryptography.fernet import Fernet, InvalidToken
import jwt
from jwt import PyJWKClient
from app.core.config import get_settings


bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    subject: str
    email: str | None
    client_id: str | None
    platform_admin: bool
    claims: dict


@lru_cache
def jwks_client() -> PyJWKClient:
    return PyJWKClient(get_settings().jwks_url, cache_jwk_set=True, lifespan=300)


def decode_token(token: str) -> Principal:
    settings = get_settings()
    try:
        key = jwks_client().get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=settings.keycloak_audience, issuer=settings.issuer, options={"require": ["exp", "iat", "iss", "sub", "aud"]}, leeway=30)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired access token") from exc
    realm_roles = claims.get("realm_access", {}).get("roles", [])
    client_roles = claims.get("resource_access", {}).get(settings.keycloak_audience, {}).get("roles", [])
    return Principal(subject=claims["sub"], email=claims.get("email"), client_id=claims.get("azp"), platform_admin=settings.bootstrap_admin_role in realm_roles or settings.bootstrap_admin_role in client_roles, claims=claims)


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
            permitted = db.scalar(select(PlatformRoleAssignment.id).join(PlatformUser, PlatformRoleAssignment.user_id == PlatformUser.id).join(PlatformRole, PlatformRoleAssignment.role_id == PlatformRole.id).where(PlatformUser.subject == principal.subject, PlatformUser.active.is_(True), PlatformRole.name == get_settings().bootstrap_admin_role, PlatformRole.status == "Active"))
        if not permitted:
            raise HTTPException(status_code=403, detail="Platform administrator role required")
        return replace(principal, platform_admin=True)
    return principal


def require_tenant_access(app_id: str, principal: Principal) -> None:
    if principal.platform_admin:
        return
    if principal.claims.get("application_id") != app_id:
        raise HTTPException(status_code=403, detail="Application boundary violation")


def cipher() -> Fernet:
    settings = get_settings()
    if not settings.fernet_key or (settings.environment == "production" and settings.fernet_key == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="):
        raise RuntimeError("A unique FERNET_KEY is required")
    return Fernet(settings.fernet_key.encode())


def encrypt(value: str) -> str:
    return cipher().encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    try:
        return cipher().decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("Encrypted configuration could not be decrypted") from exc
