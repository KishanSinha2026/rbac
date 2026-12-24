"""Self-contained OIDC JWT verification for the embedded RBAC SDK."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from jwt import PyJWKClient

from nexyom_rbac_sdk.config import RBACConfig


_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class SDKPrincipal:
    subject: str
    email: str | None
    is_admin: bool
    claims: dict[str, Any]


class JWTVerifier:
    def __init__(self, config: RBACConfig):
        self.config = config
        self._jwks: PyJWKClient | None = None

    def _jwks_client(self) -> PyJWKClient:
        if self._jwks is None:
            if not self.config.jwks_url:
                raise HTTPException(status_code=503, detail="RBAC JWKS URL is not configured")
            self._jwks = PyJWKClient(self.config.jwks_url, cache_jwk_set=True, lifespan=300)
        return self._jwks

    def verify(self, token: str) -> SDKPrincipal:
        if not self.config.jwt_issuer or not self.config.jwt_audience:
            raise HTTPException(status_code=503, detail="RBAC JWT issuer/audience not configured")
        try:
            signing_key = self._jwks_client().get_signing_key_from_jwt(token).key
            claims = jwt.decode(
                token,
                signing_key,
                algorithms=list(self.config.jwt_algorithms),
                issuer=self.config.jwt_issuer.rstrip("/"),
                audience=self.config.jwt_audience,
                options={"require": ["exp", "iat", "iss", "sub", "aud"]},
                leeway=30,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired access token") from exc

        realm_roles = (claims.get("realm_access") or {}).get("roles") or []
        client_roles = ((claims.get("resource_access") or {}).get(self.config.jwt_audience) or {}).get("roles") or []
        generic_roles = claims.get("roles") or []
        if isinstance(generic_roles, str):
            generic_roles = [generic_roles]
        all_roles = set(realm_roles) | set(client_roles) | set(generic_roles)
        return SDKPrincipal(
            subject=str(claims["sub"]),
            email=claims.get("email"),
            is_admin=self.config.admin_role in all_roles,
            claims=claims,
        )

    def current_principal_dep(self):
        def _dep(credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> SDKPrincipal:
            if credentials is None or credentials.scheme.lower() != "bearer":
                raise HTTPException(status_code=401, detail="Bearer token required")
            return self.verify(credentials.credentials)
        return _dep

    def require_admin_dep(self):
        current = self.current_principal_dep()

        def _dep(principal: SDKPrincipal = Depends(current)) -> SDKPrincipal:
            if not principal.is_admin:
                raise HTTPException(status_code=403, detail="RBAC administrator role required")
            return principal
        return _dep
