from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session
from app.api.schemas import BulkWrite, RecordPatch, RecordRead, RecordWrite
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.services import catalog


router = APIRouter(prefix="/records", tags=["Administration"])


@router.post("/applications/{app_id}/connection-check")
def check_application_connection(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    return catalog.check_application_connection(app_id, central)


@router.get("/{kind}", response_model=list[RecordRead])
def list_records(kind: str, response: Response, appId: str | None = None, page: int = Query(1, ge=1), page_size: int = Query(100, ge=1, le=100), search: str | None = None, status: str | None = None, sort: str = "updated", central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    items, total = catalog.list_records(kind, appId, central, page, page_size, search, status, sort)
    response.headers["X-Total-Count"] = str(total)
    return items


@router.post("/{kind}", response_model=RecordRead, status_code=201)
def create_record(kind: str, body: RecordWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    return catalog.create_record(kind, body, central, actor)


@router.patch("/{kind}/{id}", response_model=RecordRead)
def update_record(kind: str, id: str, body: RecordPatch, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    return catalog.update_record(kind, id, body, appId, central, actor)


@router.delete("/{kind}/{id}")
def delete_record(kind: str, id: str, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    catalog.delete_record(kind, id, appId, central, actor)
    return {"success": True}


@router.post("/{kind}/bulk/status")
def bulk_status(kind: str, body: BulkWrite, appId: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    results = [catalog.update_record(kind, id, RecordPatch(status=body.status), appId, central, actor) for id in body.ids]
    return {"updated": len(results)}
