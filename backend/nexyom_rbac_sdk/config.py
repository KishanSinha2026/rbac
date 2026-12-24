"""Configuration for the embeddable Nexyom RBAC SDK."""
from __future__ import annotations

from dataclasses import dataclass, field
import os


DEFAULT_METHOD_ACTION_MAP: dict[str, str] = {
    "GET": "read",
    "POST": "write",
    "PUT": "update",
    "PATCH": "update",
    "DELETE": "delete",
}


@dataclass
class RBACConfig:
    """Self-contained configuration for running RBAC directly inside any FastAPI app.

    Uses a dedicated PostgreSQL schema (default: ``rbac``) inside the host app's
    database so RBAC tables never collide with application tables.
    """

    database_url: str
    schema: str = "rbac"
    jwt_issuer: str = ""
    jwt_audience: str = ""
    jwks_url: str = ""
    jwt_algorithms: tuple[str, ...] = ("RS256", "RS384", "RS512", "ES256", "ES384")
    admin_role: str = "rbac-admin"
    api_prefix: str = "/rbac/api/v1"
    fail_closed: bool = True
    auto_create_schema: bool = True
    auto_discover_routes: bool = True
    cache_ttl_seconds: int = 30
    method_action_map: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_METHOD_ACTION_MAP))
    exempt_paths: tuple[str, ...] = (
        "/health",
        "/health/live",
        "/health/ready",
        "/api/health",
        "/docs",
        "/redoc",
        "/openapi.json",
    )

    @classmethod
    def from_env(cls, database_url: str | None = None) -> "RBACConfig":
        """Build configuration from environment variables (with safe defaults)."""
        url = database_url or os.environ.get("RBAC_DATABASE_URL") or os.environ.get("DATABASE_URL") or ""
        if not url:
            raise ValueError("Set database_url, RBAC_DATABASE_URL, or DATABASE_URL for EmbeddedRBAC")
        return cls(
            database_url=url,
            schema=os.environ.get("RBAC_DB_SCHEMA", "rbac").strip() or "rbac",
            jwt_issuer=os.environ.get("RBAC_JWT_ISSUER") or os.environ.get("KEYCLOAK_ISSUER_URL", ""),
            jwt_audience=os.environ.get("RBAC_JWT_AUDIENCE") or os.environ.get("KEYCLOAK_AUDIENCE", ""),
            jwks_url=os.environ.get("RBAC_JWKS_URL") or os.environ.get("KEYCLOAK_JWKS_URL", ""),
            admin_role=os.environ.get("RBAC_ADMIN_ROLE", "rbac-admin"),
            api_prefix=os.environ.get("RBAC_API_PREFIX", "/rbac/api/v1"),
            fail_closed=os.environ.get("RBAC_FAIL_CLOSED", "true").lower() != "false",
            auto_create_schema=os.environ.get("RBAC_AUTO_CREATE_SCHEMA", "true").lower() != "false",
            auto_discover_routes=os.environ.get("RBAC_AUTO_DISCOVER_ROUTES", "true").lower() != "false",
            cache_ttl_seconds=int(os.environ.get("RBAC_CACHE_TTL_SECONDS", "30")),
        )
