from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.schemas import EndpointBulkMap, EndpointPatch, EndpointWrite, OpenAPIImport
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.tenant import Action, AuditEvent, Resource, ResourceAction, ResourceEndpoint
from app.services.cache import cache
from app.services.endpoint_rules import is_authentication_endpoint
from app.services.tenants import tenant_db


router = APIRouter(prefix="/endpoints", tags=["API discovery"])


def to_endpoint(row: ResourceEndpoint, db: Session) -> dict:
    if is_authentication_endpoint(row.path):
        return {"id": row.id, "method": row.method, "path": row.path, "operation": row.operation, "resource": "", "action": "", "status": "Excluded", "exclusionReason": "Authentication endpoints are not mapped to RBAC permissions"}
    resource_name, action_name = "", ""
    if row.resource_action_id:
        link = db.get(ResourceAction, row.resource_action_id)
        if link:
            resource_name = db.get(Resource, link.resource_id).name
            action_name = db.get(Action, link.action_id).name
    return {"id": row.id, "method": row.method, "path": row.path, "operation": row.operation, "resource": resource_name, "action": action_name, "status": "Mapped" if row.resource_action_id else "Unmapped"}


@router.get("")
def list_endpoints(appId: str, page: int = Query(1, ge=1), page_size: int = Query(100, ge=1, le=100), central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(appId, central) as db:
        rows = db.scalars(select(ResourceEndpoint).order_by(ResourceEndpoint.path).offset((page - 1) * page_size).limit(page_size)).all()
        return [to_endpoint(row, db) for row in rows]


@router.post("", status_code=201)
def create_endpoint(body: EndpointWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(body.appId, central) as db:
        if db.scalar(select(ResourceEndpoint).where(ResourceEndpoint.method == body.method, ResourceEndpoint.path == body.path)):
            raise HTTPException(status_code=409, detail="Endpoint already registered")
        row = ResourceEndpoint(method=body.method, path=body.path, operation=body.operation)
        db.add(row)
        db.flush()
        db.add(AuditEvent(actor=actor.subject, action="endpoint:create", target=row.id, result="Changed", source="Admin API"))
        db.commit()
        return to_endpoint(row, db)


@router.patch("/{id}")
def map_endpoint(id: str, body: EndpointPatch, appId: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(appId, central) as db:
        row = db.get(ResourceEndpoint, id)
        if not row:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        if is_authentication_endpoint(row.path):
            raise HTTPException(status_code=422, detail="Authentication endpoints cannot be mapped to RBAC permissions")
        resource = db.scalar(select(Resource).where(Resource.name == body.resource))
        action = db.scalar(select(Action).where(Action.name == body.action))
        if not resource or not action:
            raise HTTPException(status_code=422, detail="Unknown resource or action")
        link = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == resource.id, ResourceAction.action_id == action.id))
        if not link:
            raise HTTPException(status_code=422, detail="Action is not available on this resource")
        row.resource_action_id = link.id
        db.add(AuditEvent(actor=actor.subject, action="endpoint:map", target=id, result="Changed", source="Admin API"))
        cache.invalidate_app(appId)
        db.commit()
        return to_endpoint(row, db)


@router.post("/bulk-map")
def bulk_map_endpoints(body: EndpointBulkMap, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Apply one resource-action mapping to selected endpoints atomically within one application."""
    with tenant_db(body.appId, central) as db:
        rows = db.scalars(select(ResourceEndpoint).where(ResourceEndpoint.id.in_(body.ids)).with_for_update()).all()
        if len(rows) != len(body.ids):
            raise HTTPException(status_code=404, detail="One or more endpoints do not belong to this application")
        if any(is_authentication_endpoint(row.path) for row in rows):
            raise HTTPException(status_code=422, detail="Remove authentication endpoints from the bulk selection")
        resource = db.scalar(select(Resource).where(Resource.name == body.resource))
        action = db.scalar(select(Action).where(Action.name == body.action))
        if not resource or not action:
            raise HTTPException(status_code=422, detail="Unknown resource or action")
        link = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == resource.id, ResourceAction.action_id == action.id))
        if not link:
            raise HTTPException(status_code=422, detail="Action is not available on this resource")
        for row in rows:
            row.resource_action_id = link.id
        db.add(AuditEvent(actor=actor.subject, action="endpoint:bulk-map", target=resource.id, result="Changed", source="Admin API", metadata_json={"count": len(rows), "action": action.name}))
        cache.invalidate_app(body.appId)
        db.commit()
        return {"mapped": len(rows), "ids": body.ids, "resource": resource.name, "action": action.name}


@router.post("/import")
def import_openapi(body: OpenAPIImport, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    document = body.document
    if not (document.get("openapi") or document.get("swagger")) or not isinstance(document.get("paths"), dict):
        raise HTTPException(status_code=422, detail="Invalid OpenAPI/Swagger document")
    if len(document["paths"]) > 1000:
        raise HTTPException(status_code=413, detail="Document has too many paths")
    imported = 0
    with tenant_db(body.appId, central) as db:
        for path, methods in document["paths"].items():
            if not isinstance(path, str) or not path.startswith("/") or not isinstance(methods, dict):
                continue
            for method, operation in methods.items():
                if method.lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(operation, dict):
                    continue
                verb = method.upper()
                if db.scalar(select(ResourceEndpoint.id).where(ResourceEndpoint.method == verb, ResourceEndpoint.path == path)):
                    continue
                db.add(ResourceEndpoint(method=verb, path=path[:500], operation=(operation.get("summary") or operation.get("operationId") or f"{verb} {path}")[:180]))
                imported += 1
        db.add(AuditEvent(actor=actor.subject, action="openapi:import", target=str(imported), result="Changed", source="Admin API"))
        db.commit()
    return {"imported": imported}
