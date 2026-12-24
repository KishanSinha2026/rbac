"""Ready-to-use FastAPI RBAC Middleware Kit for Nexyom Control Plane API (nexyomai-backend).

Validates Keycloak RS256 JWTs and enforces centralized Nexyom Access RBAC decisions
on every protected endpoint (fail-closed: 401 on missing/invalid token, 403 on DENY,
503 if Nexyom Access is unreachable).

Install dependencies in nexyomai-backend:
    pip install pyjwt[crypto] httpx
"""
from __future__ import annotations

import os
import re
from typing import Callable

import httpx
import jwt
from fastapi import Header, HTTPException, Request
from fastapi.responses import JSONResponse
from jwt import PyJWKClient
from starlette.middleware.base import BaseHTTPMiddleware

# --- Configuration from environment ---
RBAC_APP_ID = os.environ.get("RBAC_APP_ID", "d6e9e952-a167-4b78-bfac-b185745d7331")
RBAC_API_URL = os.environ.get("RBAC_API_URL", "http://host.docker.internal:8000/api/v1").rstrip("/")
KEYCLOAK_ISSUER_URL = os.environ.get("KEYCLOAK_ISSUER_URL", "http://localhost:8080/realms/nexyom").rstrip("/")
KEYCLOAK_JWKS_URL = os.environ.get(
    "KEYCLOAK_JWKS_URL",
    "http://host.docker.internal:8080/realms/nexyom/protocol/openid-connect/certs",
)
KEYCLOAK_AUDIENCE = os.environ.get("KEYCLOAK_AUDIENCE", "nexyom-access-api")
KEYCLOAK_CLIENT_ID = os.environ.get("KEYCLOAK_CLIENT_ID", "")  # Set if verifying azp/client_id strictly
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

# Exact + parameterized route map for Nexyom Control Plane API (21 protected business operations).
# Note: /api/auth/me only requires valid authentication (not RBAC permission mapping).
ROUTE_PERMISSIONS: list[tuple[str, re.Pattern[str], str, str]] = [
    ("GET", re.compile(r"^/api/summary/?$"), "summary", "read"),
    # Organizations
    ("GET", re.compile(r"^/api/orgs/?$"), "orgs", "read"),
    ("POST", re.compile(r"^/api/orgs/?$"), "orgs", "write"),
    ("GET", re.compile(r"^/api/orgs/[^/]+/?$"), "orgs", "read"),
    ("PUT", re.compile(r"^/api/orgs/[^/]+/?$"), "orgs", "update"),
    ("DELETE", re.compile(r"^/api/orgs/[^/]+/?$"), "orgs", "delete"),
    # Managers
    ("GET", re.compile(r"^/api/managers/?$"), "managers", "read"),
    ("POST", re.compile(r"^/api/managers/?$"), "managers", "write"),
    ("GET", re.compile(r"^/api/managers/[^/]+/?$"), "managers", "read"),
    ("PUT", re.compile(r"^/api/managers/[^/]+/?$"), "managers", "update"),
    ("DELETE", re.compile(r"^/api/managers/[^/]+/?$"), "managers", "delete"),
    # Platforms
    ("GET", re.compile(r"^/api/platforms/?$"), "platforms", "read"),
    ("POST", re.compile(r"^/api/platforms/?$"), "platforms", "write"),
    ("GET", re.compile(r"^/api/platforms/[^/]+/?$"), "platforms", "read"),
    ("PUT", re.compile(r"^/api/platforms/[^/]+/?$"), "platforms", "update"),
    ("DELETE", re.compile(r"^/api/platforms/[^/]+/?$"), "platforms", "delete"),
    # Projects
    ("GET", re.compile(r"^/api/projects/?$"), "projects", "read"),
    ("POST", re.compile(r"^/api/projects/?$"), "projects", "write"),
    ("GET", re.compile(r"^/api/projects/[^/]+/?$"), "projects", "read"),
    ("PUT", re.compile(r"^/api/projects/[^/]+/?$"), "projects", "update"),
    ("DELETE", re.compile(r"^/api/projects/[^/]+/?$"), "projects", "delete"),
]


def _get_jwks_client() -> PyJWKClient:
    global _jwks_client
    if _jwks_client is None:
        _jwks_client = PyJWKClient(KEYCLOAK_JWKS_URL, cache_jwk_set=True, lifespan=300)
    return _jwks_client


def _verify_bearer_token(authorization: str) -> dict:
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
        raise HTTPException(status_code=401, detail="Invalid or expired Keycloak access token") from exc

    if KEYCLOAK_CLIENT_ID and (claims.get("azp") or claims.get("client_id")) != KEYCLOAK_CLIENT_ID:
        raise HTTPException(status_code=403, detail="Token issued for unexpected OIDC client")
    app_claim = claims.get("application_id")
    if app_claim and app_claim != RBAC_APP_ID:
        raise HTTPException(status_code=403, detail="Token application_id mismatch")
    return claims


def _check_decision(authorization: str, principal: str, resource: str, action: str, scope: str = "") -> None:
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
    if body.get("decision") != "ALLOW":
        raise HTTPException(status_code=403, detail=body.get("reason") or "Access denied")


def _resolve_permission(method: str, path: str) -> tuple[str, str] | None:
    verb = method.upper()
    for route_method, pattern, resource, action in ROUTE_PERMISSIONS:
        if route_method == verb and pattern.match(path):
            return resource, action
    return None


class NexyomControlPlaneRBACMiddleware(BaseHTTPMiddleware):
    """Attach directly to FastAPI app:
        app.add_middleware(NexyomControlPlaneRBACMiddleware)
    """

    def __init__(self, app, scope_resolver: Callable[[Request, dict], str] | None = None):
        super().__init__(app)
        self.scope_resolver = scope_resolver

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if request.method == "OPTIONS" or path in EXEMPT_PATHS:
            return await call_next(request)

        # /api/auth/me requires authentication only (no RBAC resource grant required)
        if path.rstrip("/") == "/api/auth/me":
            try:
                request.state.identity = _verify_bearer_token(request.headers.get("Authorization", ""))
            except HTTPException as exc:
                return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
            return await call_next(request)

        perm = _resolve_permission(request.method, path)
        if perm is None:
            # Default-deny any unregistered /api/* route; allow non-API static paths if any.
            if path.startswith("/api/"):
                return JSONResponse({"detail": "Endpoint not registered in RBAC middleware"}, status_code=403)
            return await call_next(request)

        authorization = request.headers.get("Authorization", "")
        try:
            claims = _verify_bearer_token(authorization)
            scope = self.scope_resolver(request, claims) if self.scope_resolver else ""
            _check_decision(authorization, claims["sub"], perm[0], perm[1], scope=scope)
            request.state.identity = claims
        except HTTPException as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

        return await call_next(request)


def require_permission(resource: str, action: str, scope_from_server: Callable[[Request], str] = lambda _req: ""):
    """Optional route-level FastAPI dependency alternative to global middleware."""

    def _authorize(request: Request, authorization: str = Header(default="")):
        claims = _verify_bearer_token(authorization)
        _check_decision(authorization, claims["sub"], resource, action, scope=scope_from_server(request))
        return claims

    return _authorize
