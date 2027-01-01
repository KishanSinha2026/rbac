import asyncio
from contextlib import asynccontextmanager
import logging
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import ORJSONResponse
from app.api import (
    access,
    access_import,
    apisix_discovery,
    application,
    applications,
    application_integration,
    auth,
    authz_discovery,
    catalog,
    directory,
    discovery,
    governance,
    governance_flows,
    identity,
    operations,
    provisioning,
    rbac,
    scim,
)
from app.core.config import get_settings


logger = logging.getLogger(__name__)
settings = get_settings()


def _run_outbox_worker_tick() -> None:
    """Process one isolated outbox sweep per application database off the async event loop."""
    from sqlalchemy import select
    from app.core.db import CentralSession
    from app.models.central import Application
    from app.services.outbox import process_pending_outbox
    from app.services.tenants import tenant_db

    lease_seconds = max(60, int(os.getenv("OUTBOX_LEASE_SECONDS", "300")))
    try:
        with CentralSession() as central:
            app_ids = list(central.scalars(select(Application.id).where(Application.status.in_(["Active", "Draft"]))).all())
    except Exception:
        logger.debug("Outbox worker could not list applications", exc_info=True)
        return

    seen_dbs: set[str] = set()
    for app_id in app_ids:
        # Isolate each application's central + tenant session so one unavailable DB never blocks others.
        try:
            with CentralSession() as app_central:
                with tenant_db(app_id, app_central) as db:
                    db_name = str(db.bind.url.database) if db.bind is not None else app_id
                    if db_name in seen_dbs:
                        continue
                    seen_dbs.add(db_name)
                    process_pending_outbox(db, limit=25, actor_subject="system:outbox-worker", lease_seconds=lease_seconds)
        except Exception:
            logger.debug("Outbox worker skipped app %s", app_id, exc_info=True)


async def _outbox_worker_loop(stop_event: asyncio.Event, interval_seconds: int = 30) -> None:
    """Automatic durable outbox retry loop that never blocks the FastAPI event loop."""
    while not stop_event.is_set():
        try:
            await asyncio.to_thread(_run_outbox_worker_tick)
        except Exception:
            logger.debug("Outbox worker tick failed", exc_info=True)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_seconds)
        except TimeoutError:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    stop_event = asyncio.Event()
    worker_task = None
    if os.getenv("DISABLE_OUTBOX_WORKER") != "1":
        interval = max(5, int(os.getenv("OUTBOX_WORKER_INTERVAL_SECONDS", "30")))
        worker_task = asyncio.create_task(_outbox_worker_loop(stop_event, interval_seconds=interval))
    try:
        yield
    finally:
        stop_event.set()
        if worker_task is not None:
            worker_task.cancel()
            try:
                await worker_task
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title="Nexyom Access API",
    version="2.0.0",
    default_response_class=ORJSONResponse,
    lifespan=lifespan,
    description=(
        "Enterprise multi-application RBAC and policy management control plane. "
        "Supports local Keycloak (RBAC=local) and on-premises AD/LDAP/LDAPS/OIDC/SAML (RBAC=on-premises)."
    ),
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.cors_origins.split(",") if origin.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Nexyom-App-Id", "X-Forwarded-Method", "X-Forwarded-Uri"],
    expose_headers=["X-Total-Count"],
)

for router in (
    auth.router,
    applications.router,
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
    governance_flows.router,
    scim.router,
):
    app.include_router(router, prefix="/api/v1")


@app.get("/health/live", tags=["Health"])
def live():
    return {"status": "ok", "mode": settings.rbac, "singleApplicationMode": settings.single_application_mode}
