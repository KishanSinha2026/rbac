"""Dynamic FastAPI RBAC Middleware Kit for Nexyom Access.

Validates Keycloak/OIDC Bearer JWTs and resolves endpoint permissions dynamically via
Nexyom Access `POST /api/v1/decisions/check-endpoint` (zero hardcoded route maps).

Respects the application's enforcementMode consistently with Apache APISIX:
- Disabled: request proceeds (observational)
- Shadow:   decision evaluated & logged; denied requests allowed through with X-RBAC-Shadow-Decision header
- Enforced: default-deny (401 invalid JWT, 403 DENY/unmapped, 503 RBAC unavailable)

Install dependencies:
    pip install pyjwt[crypto] httpx
"""
from __future__ import annotations

import os
from typing import Callable

import httpx
import jwt
from fastapi import Header, HTTPException, Request
from fastapi.responses import JSONResponse
from jwt import PyJWKClient
from starlette.middleware.base import BaseHTTPMiddleware

# --- Configuration from environment (no hardcoded application IDs) ---
RBAC_APP_ID = os.environ.get("RBAC_APP_ID", "").strip()
RBAC_API_URL = os.environ.get("RBAC_API_URL", "http://host.docker.internal:8000/api/v1").rstrip("/")
KEYCLOAK_ISSUER_URL = os.environ.get("KEYCLOAK_ISSUER_URL", "http://localhost:8080/realms/nexyom").rstrip("/")
KEYCLOAK_JWKS_URL = os.environ.get(
    "KEYCLOAK_JWKS_URL",
    "http://host.docker.internal:8080/realms/nexyom/protocol/openid-connect/certs",
)
KEYCLOAK_AUDIENCE = os.environ.get("KEYCLOAK_AUDIENCE", "nexyom-access-api")
KEYCLOAK_CLIENT_ID = os.environ.get("KEYCLOAK_CLIENT_ID", "")
REQUEST_TIMEOUT_SECONDS = float(os.environ.get("RBAC_TIMEOUT_SECONDS", "4.0"))

_jwks_client: PyJWKClient | None = None

EXEMPT_PATHS = {
    "/api/health",
    "/api/auth/login",
    "/api/auth/signup",
    "/docs",
    "/redoc",
    "/openapi.json",
}


def _get_jwks_client() -> PyJWKClient:
    global _jwks_client
    if _jwks_client is None:
        _jwks_client = PyJWKClient(KEYCLOAK_JWKS_URL, cache_jwk_set=True, lifespan=300)
    return _jwks_client


def _verify_bearer_token(authorization: str) -> dict:
    if not RBAC_APP_ID:
        raise HTTPException(status_code=503, detail="RBAC_APP_ID is not configured")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer token required")
    token = authorization[7:].strip()
    try:
        key = _get_jwks_client().get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256", "RS384", "RS512", "ES256", "ES384"],
            issuer=KEYCLOAK_ISSUER_URL,
            audience=KEYCLOAK_AUDIENCE,
            options={"require": ["exp", "iat", "sub", "iss", "aud"]},
            leeway=30,
        )
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired access token") from exc

    if KEYCLOAK_CLIENT_ID and (claims.get("azp") or claims.get("client_id")) != KEYCLOAK_CLIENT_ID:
        raise HTTPException(status_code=403, detail="Token issued for unexpected OIDC client")
    app_claim = claims.get("application_id")
    if app_claim and app_claim != RBAC_APP_ID:
        raise HTTPException(status_code=403, detail="Token application_id mismatch")
    return claims


def _check_endpoint_decision(
    authorization: str,
    principal: str,
    method: str,
    path: str,
    scope: str = "",
) -> dict:
    """Delegate endpoint-to-resource/action resolution & policy evaluation to Nexyom Access."""
    try:
        resp = httpx.post(
            f"{RBAC_API_URL}/decisions/check-endpoint",
            headers={"Authorization": authorization},
            json={
                "appId": RBAC_APP_ID,
                "principal": principal,
                "method": method.upper(),
                "path": path,
                "scope": scope,
            },
            timeout=REQUEST_TIMEOUT_SECONDS,
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail="RBAC authorization service unavailable") from exc

    if resp.status_code in (401, 403):
        raise HTTPException(status_code=403, detail="Authorization rejected by RBAC")
    if resp.status_code != 200:
        raise HTTPException(status_code=503, detail="RBAC authorization service error")
    body = resp.json()
    mode = str(body.get("enforcementMode") or "Enforced")
    if mode == "Disabled":
        return body
    if body.get("decision") != "ALLOW":
        if mode == "Shadow":
            return body
        raise HTTPException(status_code=403, detail=body.get("reason") or "Access denied")
    return body


def _check_resource_decision(authorization: str, principal: str, resource: str, action: str, scope: str = "") -> dict:
    try:
        resp = httpx.post(
            f"{RBAC_API_URL}/decisions",
            headers={"Authorization": authorization},
            json={
                "appId": RBAC_APP_ID,
                "principal": principal,
                "resource": resource,
                "action": action,
                "scope": scope,
            },
            timeout=REQUEST_TIMEOUT_SECONDS,
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail="RBAC authorization service unavailable") from exc
    if resp.status_code in (401, 403):
        raise HTTPException(status_code=403, detail="Authorization rejected by RBAC")
    if resp.status_code != 200:
        raise HTTPException(status_code=503, detail="RBAC authorization service error")
    body = resp.json()
    mode = str(body.get("enforcementMode") or "Enforced")
    if mode == "Disabled":
        return body
    if body.get("decision") != "ALLOW" and mode != "Shadow":
        raise HTTPException(status_code=403, detail=body.get("reason") or "Access denied")
    return body


class NexyomControlPlaneRBACMiddleware(BaseHTTPMiddleware):
    """Attach directly to a FastAPI app. API mappings are updated in Nexyom Access UI with no redeploy:

        app.add_middleware(NexyomControlPlaneRBACMiddleware, scope_resolver=resolve_scope_from_db)
    """

    def __init__(self, app, scope_resolver: Callable[[Request, dict], str] | None = None, exempt_paths: set[str] | None = None):
        super().__init__(app)
        self.scope_resolver = scope_resolver
        self.exempt_paths = EXEMPT_PATHS | (exempt_paths or set())

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if request.method == "OPTIONS" or path in self.exempt_paths:
            return await call_next(request)

        # /api/auth/me requires valid authentication only (no RBAC resource grant required)
        if path.rstrip("/") == "/api/auth/me":
            try:
                request.state.identity = _verify_bearer_token(request.headers.get("Authorization", ""))
            except HTTPException as exc:
                return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
            return await call_next(request)

        if not path.startswith("/api/"):
            return await call_next(request)

        authorization = request.headers.get("Authorization", "")
        shadow_denied = False
        try:
            claims = _verify_bearer_token(authorization)
            # Only trust server-side scope_resolver; never blindly forward client X-RBAC-Scope headers.
            scope = self.scope_resolver(request, claims) if self.scope_resolver else ""
            result = _check_endpoint_decision(authorization, claims["sub"], request.method, path, scope=scope)
            if str(result.get("enforcementMode") or "Enforced") == "Shadow" and result.get("decision") != "ALLOW":
                shadow_denied = True
            request.state.identity = claims
        except HTTPException as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

        response = await call_next(request)
        if shadow_denied:
            response.headers["X-RBAC-Shadow-Decision"] = "DENY"
        return response


def require_permission(resource: str, action: str, scope_from_server: Callable[[Request], str] = lambda _req: ""):
    """Optional route-level FastAPI dependency alternative to global middleware."""

    def _authorize(request: Request, authorization: str = Header(default="")):
        claims = _verify_bearer_token(authorization)
        _check_resource_decision(authorization, claims["sub"], resource, action, scope=scope_from_server(request))
        return claims

    return _authorize
