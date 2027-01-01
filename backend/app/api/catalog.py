from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session
from app.api.schemas import BulkWrite, RecordPatch, RecordRead, RecordWrite
from app.core.db import get_central_db
from app.core.security import Principal, current_principal, enforce_capability, require_admin
from app.services import catalog


router = APIRouter(prefix="/records", tags=["Administration"])


def _authorize_record_write(
    request: Request,
    kind: str,
    actor: Principal,
    *,
    central: Session | None = None,
    explicit_app_id: str | None = None,
) -> Principal:
    """Enforce delegated administrative capabilities per collection strictly within the target application."""
    cap_map = {
        "users": ("users:add", "users:invite", "users:revoke"),
        "groups": ("groups:manage",),
        "roles": ("roles:create", "roles:custom_create"),
        "policies": ("policies:manage",),
    }
    required = cap_map.get(kind)
    if not required:
        return require_admin(actor)
    return enforce_capability(request, actor, required, explicit_app_id=explicit_app_id, central=central)


@router.post("/applications/{app_id}/connection-check")
def check_application_connection(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    return catalog.check_application_connection(app_id, central)


@router.get("/{kind}", response_model=list[RecordRead])
def list_records(kind: str, response: Response, appId: str | None = None, page: int = Query(1, ge=1), page_size: int = Query(100, ge=1, le=500), search: str | None = None, status: str | None = None, sort: str = "updated", central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    if kind in {"applications", "identity-providers"}:
        actor = require_admin(actor)
    elif not actor.platform_admin:
        # Allow delegated administrators to read only within their authorized application.
        from app.core.security import get_actor_authority, require_tenant_access
        from app.services.tenants import resolve_app_id, tenant_db
        resolved = resolve_app_id(appId, central)
        require_tenant_access(resolved, actor, central=central)
        with tenant_db(resolved, central) as db:
            auth = get_actor_authority(db, actor)
        if not auth["capabilities"]:
            raise HTTPException(status_code=403, detail="Platform administrator or delegated role required")
    items, total = catalog.list_records(kind, appId, central, page, page_size, search, status, sort)
    response.headers["X-Total-Count"] = str(total)
    return items


@router.post("/{kind}", response_model=RecordRead, status_code=201)
def create_record(kind: str, body: RecordWrite, request: Request, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    actor = _authorize_record_write(request, kind, actor, central=central, explicit_app_id=body.appId)
    return catalog.create_record(kind, body, central, actor)


@router.patch("/{kind}/{id}", response_model=RecordRead)
def update_record(kind: str, id: str, body: RecordPatch, request: Request, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    actor = _authorize_record_write(request, kind, actor, central=central, explicit_app_id=appId)
    return catalog.update_record(kind, id, body, appId, central, actor)


@router.delete("/{kind}/{id}")
def delete_record(kind: str, id: str, request: Request, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    actor = _authorize_record_write(request, kind, actor, central=central, explicit_app_id=appId)
    catalog.delete_record(kind, id, appId, central, actor)
    return {"success": True}


@router.post("/{kind}/bulk/status")
def bulk_status(kind: str, body: BulkWrite, request: Request, appId: str, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    actor = _authorize_record_write(request, kind, actor, central=central, explicit_app_id=appId)
    results = [catalog.update_record(kind, id, RecordPatch(status=body.status), appId, central, actor) for id in body.ids]
    return {"updated": len(results)}
