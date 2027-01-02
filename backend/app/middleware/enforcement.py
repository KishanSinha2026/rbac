"""Reusable FastAPI/Starlette Authorization Enforcement Middleware.

Protected applications can attach this middleware to enforce centralized Nexyom Access decisions
automatically on incoming HTTP requests using the caller's Bearer JWT.
"""
from collections.abc import Callable
import httpx
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware


class NexyomEnforcementMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app,
        rbac_api_url: str,
        app_id: str = "primary",
        exempt_paths: tuple[str, ...] = ("/health/live", "/health/ready", "/docs", "/openapi.json"),
        timeout_seconds: float = 3.0,
        fail_closed: bool = True,
        scope_resolver: Callable[[Request], str] | None = None,
        trust_scope_header: bool = False,
    ):
        super().__init__(app)
        if not fail_closed:
            raise ValueError("fail_closed=False is not permitted; NexyomEnforcementMiddleware must fail closed")
        self.rbac_api_url = rbac_api_url.rstrip("/")
        self.app_id = app_id
        self.exempt_paths = exempt_paths
        self.timeout_seconds = timeout_seconds
        self.fail_closed = True
        self.scope_resolver = scope_resolver
        self.trust_scope_header = trust_scope_header

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if any(path == exempt or path.startswith(exempt + "/") for exempt in self.exempt_paths):
            return await call_next(request)

        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse({"detail": "Bearer token required"}, status_code=401)

        # Always prefer server-side resource scope resolution; never trust caller X-RBAC-Scope by default.
        if self.scope_resolver is not None:
            scope = str(self.scope_resolver(request) or "").strip()
        elif self.trust_scope_header:
            scope = request.headers.get("X-RBAC-Scope", "").strip()
        else:
            scope = ""
        payload = {
            "appId": self.app_id,
            "method": request.method,
            "path": path,
            "scope": scope,
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=False, trust_env=False) as client:
                resp = await client.post(
                    f"{self.rbac_api_url}/api/v1/decisions/check-endpoint",
                    headers={"Authorization": auth_header},
                    json=payload,
                )
            if resp.status_code == 401:
                return JSONResponse({"detail": "Unauthorized"}, status_code=401)
            if resp.status_code >= 500:
                return JSONResponse({"detail": "Authorization service unavailable"}, status_code=503)
            data = resp.json()
            if data.get("decision") != "ALLOW":
                return JSONResponse({"detail": data.get("reason") or "Access denied"}, status_code=403)
        except (httpx.HTTPError, ValueError):
            return JSONResponse({"detail": "Authorization service unavailable"}, status_code=503)
        return await call_next(request)
