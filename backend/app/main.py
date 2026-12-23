from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import ORJSONResponse
from app.api import access, access_import, catalog, directory, discovery, governance, operations
from app.core.config import get_settings


settings = get_settings()
app = FastAPI(title="Nexyom Access API", version="1.0.0", default_response_class=ORJSONResponse, description="Multi-application authorization control plane. Keycloak issues tokens; this service evaluates access.")
app.add_middleware(CORSMiddleware, allow_origins=[origin.strip() for origin in settings.cors_origins.split(",")], allow_credentials=True, allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"], expose_headers=["X-Total-Count"])
for router in (catalog.router, access.router, access_import.router, directory.router, discovery.router, governance.router, operations.router):
    app.include_router(router, prefix="/api/v1")


@app.get("/health/live", tags=["Health"])
def live():
    return {"status": "ok"}
