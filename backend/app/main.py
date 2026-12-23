from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import ORJSONResponse
from app.api import (
    access,
    access_import,
    apisix_discovery,
    application,
    application_integration,
    authz_discovery,
    catalog,
    directory,
    discovery,
    external_connections,
    external_grants,
    governance,
    governance_flows,
    identity,
    operations,
    provisioning,
    rbac,
)
from app.core.config import get_settings


settings = get_settings()
app = FastAPI(
    title="Nexyom Access API",
    version="2.0.0",
    default_response_class=ORJSONResponse,
    description=(
        "Enterprise single-application RBAC and policy management control plane. "
        "Supports local Keycloak (RBAC=local) and on-premises AD/LDAP/LDAPS/OIDC/SAML (RBAC=on-premises)."
    ),
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.cors_origins.split(",") if origin.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-RBAC-Scope", "X-Forwarded-Method", "X-Forwarded-Uri"],
    expose_headers=["X-Total-Count"],
)

for router in (
    application.router,
    application_integration.router,
    identity.router,
    provisioning.router,
    apisix_discovery.router,
    authz_discovery.router,
    rbac.router,
    catalog.router,
    access.router,
    access_import.router,
    directory.router,
    discovery.router,
    governance.router,
    operations.router,
    external_connections.router,
    external_grants.router,
    governance_flows.router,
):
    app.include_router(router, prefix="/api/v1")


@app.get("/health/live", tags=["Health"])
def live():
    return {"status": "ok", "mode": settings.rbac, "singleApplicationMode": settings.single_application_mode}
