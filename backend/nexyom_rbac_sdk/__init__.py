"""Embeddable Nexyom RBAC SDK — zero separate RBAC server required.

Mount directly inside any FastAPI + PostgreSQL application using a dedicated `rbac`
schema inside the host app's own database, with an optional headless Admin API router
at `/rbac/api/v1` so teams can build their own custom management screens.
"""
from nexyom_rbac_sdk.config import RBACConfig
from nexyom_rbac_sdk.engine import DecisionResult, EmbeddedRBAC
from nexyom_rbac_sdk.middleware import create_rbac_middleware, require_permission
from nexyom_rbac_sdk.router import create_rbac_router

__all__ = [
    "DecisionResult",
    "EmbeddedRBAC",
    "RBACConfig",
    "create_rbac_middleware",
    "create_rbac_router",
    "require_permission",
]
