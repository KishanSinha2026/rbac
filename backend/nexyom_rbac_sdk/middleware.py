"""Drop-in FastAPI middleware and route dependency for the Embedded RBAC SDK."""
from __future__ import annotations

from typing import Callable

from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.middleware.base import BaseHTTPMiddleware

from nexyom_rbac_sdk.engine import EmbeddedRBAC


_bearer = HTTPBearer(auto_error=False)


def create_rbac_middleware(
    rbac: EmbeddedRBAC,
    scope_resolver: Callable[[Request, dict], str] | None = None,
):
    """Return a Starlette middleware class enforcing embedded RBAC inside the host FastAPI app.

    HTTP 401 = missing/invalid token, 403 = denied/unmapped, 503 = RBAC DB error (fail-closed).
    """
    admin_prefix = rbac.config.api_prefix.rstrip("/")

    class EmbeddedRBACMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            path = request.url.path
            if request.method == "OPTIONS":
                return await call_next(request)
            if path.startswith(admin_prefix) or any(path == ex or path.startswith(ex + "/") for ex in rbac.config.exempt_paths):
                return await call_next(request)

            auth = request.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return JSONResponse({"detail": "Bearer token required"}, status_code=401)
            try:
                principal = rbac.verifier.verify(auth[7:].strip())
            except HTTPException as exc:
                return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

            scope = scope_resolver(request, principal.claims) if scope_resolver else request.headers.get("X-RBAC-Scope", "")
            try:
                result = rbac.check_and_audit_endpoint(
                    principal=principal.subject,
                    method=request.method,
                    path=path,
                    scope=scope,
                    actor=principal.subject,
                )
            except Exception:
                if rbac.config.fail_closed:
                    return JSONResponse({"detail": "Authorization service unavailable"}, status_code=503)
                return await call_next(request)

            if result.decision != "ALLOW":
                return JSONResponse({"detail": result.reason}, status_code=403)
            request.state.rbac_principal = principal
            return await call_next(request)

    return EmbeddedRBACMiddleware


def require_permission(
    rbac: EmbeddedRBAC,
    resource: str,
    action: str,
    scope_resolver: Callable[[Request, dict], str] | None = None,
):
    """Optional route-level FastAPI dependency: `Depends(require_permission(rbac, 'orders', 'write'))`."""

    def _guard(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)):
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(status_code=401, detail="Bearer token required")
        principal = rbac.verifier.verify(credentials.credentials)
        scope = scope_resolver(request, principal.claims) if scope_resolver else ""
        try:
            with rbac.session() as db:
                result = rbac.evaluate(db, principal.subject, resource, action, scope=scope)
        except Exception as exc:
            if rbac.config.fail_closed:
                raise HTTPException(status_code=503, detail="Authorization service unavailable") from exc
            return principal
        if result.decision != "ALLOW":
            raise HTTPException(status_code=403, detail=result.reason)
        return principal

    return _guard
