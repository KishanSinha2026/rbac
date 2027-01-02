from typing import Any, Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.tenant import AuthzDiscoveryItem, AuthzDiscoveryRun
from app.services.authz_discovery import apply_discovery_run, stage_connector_bundle, stage_keycloak_discovery
from app.services.tenants import resolve_target_application, tenant_db


router = APIRouter(prefix="/authorization-discovery", tags=["Authorization Discovery"])


class KeycloakScanRequest(BaseModel):
    clientId: str | None = None


class ConnectorBundleRequest(BaseModel):
    connectorName: str = Field(default="generic-connector", min_length=2, max_length=40)
    bundle: dict[str, Any]


class ItemReviewUpdate(BaseModel):
    reviewAction: Literal["Approve", "Skip", "Pending"]


class ApplyRunRequest(BaseModel):
    overwriteConflicts: bool = False


def _serialize_run(run: AuthzDiscoveryRun) -> dict:
    return {
        "id": run.id,
        "connector": run.connector,
        "sourceRef": run.source_ref,
        "status": run.status,
        "totalItems": run.total_items,
        "newCount": run.new_count,
        "conflictCount": run.conflict_count,
        "unsupportedCount": run.unsupported_count,
        "importedCount": run.imported_count,
        "actor": run.actor,
        "appliedAt": run.applied_at,
        "createdAt": run.created_at,
    }


@router.get("/runs")
def list_runs(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        runs = db.scalars(select(AuthzDiscoveryRun).order_by(AuthzDiscoveryRun.created_at.desc()).limit(50)).all()
        return [_serialize_run(r) for r in runs]


@router.get("/runs/{run_id}")
def get_run_items(run_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        run = db.get(AuthzDiscoveryRun, run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Discovery run not found")
        items = db.scalars(select(AuthzDiscoveryItem).where(AuthzDiscoveryItem.run_id == run_id).order_by(AuthzDiscoveryItem.item_kind, AuthzDiscoveryItem.name)).all()
        return {
            "run": _serialize_run(run),
            "items": [
                {
                    "id": i.id,
                    "kind": i.item_kind,
                    "externalId": i.external_id,
                    "name": i.name,
                    "status": i.status,
                    "reviewAction": i.review_action,
                    "warning": i.warning,
                    "payload": i.payload,
                }
                for i in items
            ],
        }


@router.post("/keycloak/scan", status_code=201)
def scan_keycloak(body: KeycloakScanRequest, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        run = stage_keycloak_discovery(db, actor.subject, client_id_filter=body.clientId)
        return _serialize_run(run)


@router.post("/connector/stage", status_code=201)
def stage_connector(body: ConnectorBundleRequest, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        run = stage_connector_bundle(db, actor.subject, body.connectorName, body.bundle)
        return _serialize_run(run)


@router.patch("/items/{item_id}")
def update_item_review(item_id: str, body: ItemReviewUpdate, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        item = db.get(AuthzDiscoveryItem, item_id)
        if not item:
            raise HTTPException(status_code=404, detail="Discovery item not found")
        if item.status == "Unsupported" and body.reviewAction == "Approve":
            raise HTTPException(status_code=422, detail="Unsupported policy conditions cannot be approved for automatic import")
        item.review_action = body.reviewAction
        db.commit()
        return {"id": item.id, "reviewAction": item.review_action}


@router.post("/runs/{run_id}/apply")
def apply_run(run_id: str, body: ApplyRunRequest, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        return apply_discovery_run(db, run_id, app.id, actor.subject, overwrite_conflicts=body.overwriteConflicts)
