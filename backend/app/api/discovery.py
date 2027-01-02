from urllib.parse import urlsplit
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.schemas import EndpointBulkMap, EndpointBulkMapMulti, EndpointPatch, EndpointWrite, OpenAPIImport, OpenAPIUrlImport
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.tenant import Action, AuditEvent, Resource, ResourceAction, ResourceEndpoint
from app.services.apisix import normalize_path, reconcile_discovered_endpoints
from app.services.cache import cache
from app.services.endpoint_rules import is_authentication_endpoint
from app.core.url_validation import validate_http_url
from app.services.tenants import resolve_app_id, tenant_db


_BLOCKED_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "0.0.0.0"}
_MAX_OPENAPI_BYTES = 5 * 1024 * 1024


router = APIRouter(prefix="/endpoints", tags=["API discovery"])


def to_endpoint(row: ResourceEndpoint, db: Session) -> dict:
    if is_authentication_endpoint(row.path):
        return {
            "id": row.id,
            "method": row.method,
            "path": row.path,
            "operation": row.operation,
            "resource": "",
            "action": "",
            "source": row.source or "manual",
            "serviceName": row.service_name or "",
            "syncStatus": row.sync_status or "Active",
            "status": "Excluded",
            "exclusionReason": "Authentication endpoints are not mapped to RBAC permissions",
        }
    resource_name, action_name = "", ""
    if row.resource_action_id:
        link = db.get(ResourceAction, row.resource_action_id)
        if link:
            resource_name = db.get(Resource, link.resource_id).name
            action_name = db.get(Action, link.action_id).name
    return {
        "id": row.id,
        "method": row.method,
        "path": row.path,
        "operation": row.operation,
        "resource": resource_name,
        "action": action_name,
        "source": row.source or "manual",
        "serviceName": row.service_name or "",
        "syncStatus": row.sync_status or "Active",
        "status": "Mapped" if row.resource_action_id else "Unmapped",
    }


@router.get("")
def list_endpoints(response: Response, request: Request = None, appId: str | None = None, page: int = Query(1, ge=1), page_size: int = Query(100, ge=1, le=500), central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    from sqlalchemy import func
    from app.services.tenants import resolve_request_app_id
    from app.core.security import require_tenant_access
    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    with tenant_db(resolved, central) as db:
        total = db.scalar(select(func.count()).select_from(ResourceEndpoint)) or 0
        response.headers["X-Total-Count"] = str(total)
        rows = db.scalars(select(ResourceEndpoint).order_by(ResourceEndpoint.path.asc(), ResourceEndpoint.method.asc(), ResourceEndpoint.id.asc()).offset((page - 1) * page_size).limit(page_size)).all()
        return [to_endpoint(row, db) for row in rows]


@router.post("", status_code=201)
def create_endpoint(body: EndpointWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(body.appId, central)
    clean_path = normalize_path(body.path)
    with tenant_db(resolved, central) as db:
        if db.scalar(select(ResourceEndpoint).where(ResourceEndpoint.method == body.method, ResourceEndpoint.path == clean_path)):
            raise HTTPException(status_code=409, detail="Endpoint already registered")
        row = ResourceEndpoint(method=body.method, path=clean_path, operation=body.operation, source="manual", sync_status="Active")
        db.add(row)
        db.flush()
        db.add(AuditEvent(actor=actor.subject, action="endpoint:create", target=row.id, result="Changed", source="Admin API", category="Discovery"))
        db.commit()
        return to_endpoint(row, db)


@router.patch("/{id}")
def map_endpoint(id: str, body: EndpointPatch, appId: str = "primary", central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(appId, central)
    with tenant_db(resolved, central) as db:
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
        db.add(AuditEvent(actor=actor.subject, action="endpoint:map", target=id, result="Changed", source="Admin API", category="RBAC"))
        db.commit()
        cache.invalidate_app(resolved)
        return to_endpoint(row, db)


@router.post("/bulk-map")
def bulk_map_endpoints(body: EndpointBulkMap, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Apply one resource-action mapping to selected endpoints atomically within one application."""
    resolved = resolve_app_id(body.appId, central)
    with tenant_db(resolved, central) as db:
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
        db.add(AuditEvent(actor=actor.subject, action="endpoint:bulk-map", target=resource.id, result="Changed", source="Admin API", category="RBAC", metadata_json={"count": len(rows), "action": action.name}))
        db.commit()
        cache.invalidate_app(resolved)
        return {"mapped": len(rows), "ids": body.ids, "resource": resource.name, "action": action.name}


@router.post("/bulk-map-multi")
def bulk_map_endpoints_multi(body: EndpointBulkMapMulti, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Atomically map each selected endpoint to its own resource-action pair."""
    resolved = resolve_app_id(body.appId, central)
    ids = [m.id for m in body.mappings]
    with tenant_db(resolved, central) as db:
        rows_by_id = {
            row.id: row
            for row in db.scalars(select(ResourceEndpoint).where(ResourceEndpoint.id.in_(ids)).with_for_update()).all()
        }
        if len(rows_by_id) != len(ids):
            raise HTTPException(status_code=404, detail="One or more endpoints do not belong to this application")
        if any(is_authentication_endpoint(row.path) for row in rows_by_id.values()):
            raise HTTPException(status_code=422, detail="Remove authentication endpoints from the bulk selection")
        for mapping in body.mappings:
            resource = db.scalar(select(Resource).where(Resource.name == mapping.resource))
            action = db.scalar(select(Action).where(Action.name == mapping.action))
            if not resource or not action:
                raise HTTPException(status_code=422, detail=f"Unknown resource or action: {mapping.resource}:{mapping.action}")
            link = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == resource.id, ResourceAction.action_id == action.id))
            if not link:
                raise HTTPException(status_code=422, detail=f"Action '{mapping.action}' is not available on resource '{mapping.resource}'")
            rows_by_id[mapping.id].resource_action_id = link.id
        db.add(AuditEvent(
            actor=actor.subject,
            action="endpoint:bulk-map-multi",
            target=str(len(body.mappings)),
            result="Changed",
            source="Admin API",
            category="RBAC",
            metadata_json={"count": len(body.mappings)},
        ))
        db.commit()
        cache.invalidate_app(resolved)
        return {"mapped": len(body.mappings), "ids": ids}


def _extract_openapi_endpoints(document: dict) -> list[dict]:
    if not isinstance(document, dict) or not (document.get("openapi") or document.get("swagger")) or not isinstance(document.get("paths"), dict):
        raise HTTPException(status_code=422, detail="Invalid OpenAPI/Swagger document")
    if len(document["paths"]) > 1000:
        raise HTTPException(status_code=413, detail="Document has too many paths")
    discovered: list[dict] = []
    for path, methods in document["paths"].items():
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(methods, dict):
            continue
        for method, operation in methods.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(operation, dict):
                continue
            verb = method.upper()
            discovered.append({
                "method": verb,
                "path": path,
                "operation": (operation.get("summary") or operation.get("operationId") or f"{verb} {path}")[:180],
                "service_name": str((document.get("info") or {}).get("title") or "openapi"),
            })
    return discovered


@router.post("/import")
def import_openapi(body: OpenAPIImport, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    discovered = _extract_openapi_endpoints(body.document)
    resolved = resolve_app_id(body.appId, central)
    with tenant_db(resolved, central) as db:
        summary = reconcile_discovered_endpoints(db, "openapi", discovered, actor.subject, mark_missing_deprecated=False)
    cache.invalidate_app(resolved)
    return {"imported": summary["created"], **summary}


@router.post("/import-url")
def import_openapi_url(body: OpenAPIUrlImport, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Fetch and import an OpenAPI/Swagger JSON document directly from an external backend URL (no gateway required)."""
    try:
        safe_url = validate_http_url(body.url, "OpenAPI")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    host = (urlsplit(safe_url).hostname or "").lower()
    if host in _BLOCKED_METADATA_HOSTS or host.startswith("169.254."):
        raise HTTPException(status_code=422, detail="Blocked metadata or link-local host")

    # Reuse trusted DNS-resolution + IP-pinning guard (blocks metadata, link-local, mapped IPv6, DNS rebinding).
    from app.services.scope_resolution import _validate_and_pin_resolver_url
    try:
        pinned_url, host_header = _validate_and_pin_resolver_url(safe_url, allow_private=True)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    req_headers = {"Accept": "application/json"}
    if host_header:
        req_headers["Host"] = host_header
    extensions = {}
    if pinned_url.startswith("https://") and host_header:
        extensions["sni_hostname"] = host_header.split(":", 1)[0]

    # Refuse disabling TLS certificate verification in production environments.
    from app.core.config import get_settings
    is_prod = str(get_settings().environment).strip().lower() == "production"
    if is_prod and not body.verifyTls:
        raise HTTPException(status_code=422, detail="TLS certificate verification cannot be disabled in production")
    verify_tls = True if is_prod else body.verifyTls

    # Stream response and abort immediately if it exceeds _MAX_OPENAPI_BYTES (never buffer unbounded payloads).
    chunks: list[bytes] = []
    total_bytes = 0
    try:
        with httpx.Client(timeout=10.0, follow_redirects=False, verify=verify_tls, trust_env=False) as client:
            with client.stream("GET", pinned_url, headers=req_headers, extensions=extensions) as resp:
                if resp.status_code >= 400:
                    raise HTTPException(status_code=502, detail=f"OpenAPI URL returned HTTP {resp.status_code}")
                content_length = resp.headers.get("content-length")
                if content_length and content_length.isdigit() and int(content_length) > _MAX_OPENAPI_BYTES:
                    raise HTTPException(status_code=413, detail="OpenAPI document exceeds 5 MB limit")
                for chunk in resp.iter_bytes():
                    total_bytes += len(chunk)
                    if total_bytes > _MAX_OPENAPI_BYTES:
                        raise HTTPException(status_code=413, detail="OpenAPI document exceeds 5 MB limit")
                    chunks.append(chunk)
    except HTTPException:
        raise
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Failed to fetch OpenAPI URL") from exc

    import json as _json
    try:
        document = _json.loads(b"".join(chunks).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=422, detail="URL did not return valid JSON") from exc

    discovered = _extract_openapi_endpoints(document)
    resolved = resolve_app_id(body.appId, central)
    with tenant_db(resolved, central) as db:
        summary = reconcile_discovered_endpoints(db, "openapi-url", discovered, actor.subject, mark_missing_deprecated=False)
    cache.invalidate_app(resolved)
    return {"imported": summary["created"], "url": safe_url, **summary}
