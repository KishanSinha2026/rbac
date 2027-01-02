from datetime import datetime, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, decrypt, encrypt, require_admin
from app.models.central import GatewayConnectorConfig, PlatformAuditLog
from app.models.tenant import AuditEvent, DiscoverySyncRun, ResourceEndpoint
from app.services.apisix import APISIXClient, normalize_path, reconcile_discovered_endpoints
from app.services.cache import cache
from app.services.tenants import resolve_target_application, tenant_db


router = APIRouter(prefix="/discovery", tags=["Hybrid Resource Discovery"])


class APISIXConfigWrite(BaseModel):
    enabled: bool = False
    baseUrl: str = Field(default="", max_length=500)
    apiKey: str = ""
    verifyTls: bool = True


class BulkEndpointEntry(BaseModel):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    path: str = Field(min_length=1, max_length=500)
    operation: str = Field(default="", max_length=180)
    serviceName: str = Field(default="", max_length=180)


class BulkEndpointImport(BaseModel):
    endpoints: list[BulkEndpointEntry] = Field(min_length=1, max_length=500)
    source: str = Field(default="bulk-import", max_length=40)
    markMissingDeprecated: bool = False


class ReconcileAction(BaseModel):
    action: Literal["prune_deprecated", "restore_deprecated"]
    endpointIds: list[str] = Field(default_factory=list)


def _load_apisix(central: Session) -> tuple[bool, str, str, bool, GatewayConnectorConfig | None]:
    settings = get_settings()
    row = central.scalar(select(GatewayConnectorConfig).where(GatewayConnectorConfig.connector_type == "apisix"))
    if row:
        api_key = decrypt(row.encrypted_api_key) if row.encrypted_api_key else settings.apisix_admin_api_key
        return row.enabled, row.base_url or settings.apisix_admin_url, api_key, row.verify_tls, row
    return settings.apisix_enabled, settings.apisix_admin_url, settings.apisix_admin_api_key, settings.apisix_verify_tls, None


@router.get("/apisix/config")
def get_apisix_config(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    enabled, base_url, api_key, verify_tls, row = _load_apisix(central)
    return {
        "enabled": enabled,
        "baseUrl": base_url,
        "hasApiKey": bool(api_key),
        "verifyTls": verify_tls,
        "lastTestedAt": row.last_tested_at if row else None,
        "lastTestStatus": row.last_test_status if row else None,
        "lastTestMessage": row.last_test_message if row else None,
        "optional": True,
    }


@router.put("/apisix/config")
def save_apisix_config(body: APISIXConfigWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    if str(get_settings().environment).strip().lower() == "production" and not body.verifyTls:
        raise HTTPException(status_code=422, detail="TLS certificate verification cannot be disabled in production")
    row = central.scalar(select(GatewayConnectorConfig).where(GatewayConnectorConfig.connector_type == "apisix"))
    if not row:
        row = GatewayConnectorConfig(connector_type="apisix")
        central.add(row)
    row.enabled = body.enabled
    row.base_url = body.baseUrl.strip().rstrip("/")
    row.verify_tls = body.verifyTls
    if body.apiKey:
        row.encrypted_api_key = encrypt(body.apiKey)
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="apisix:configure", target="apisix", result="Changed", metadata_json={"enabled": row.enabled, "baseUrl": row.base_url}))
    central.commit()
    return {"enabled": row.enabled, "baseUrl": row.base_url, "hasApiKey": bool(row.encrypted_api_key), "verifyTls": row.verify_tls}


@router.post("/apisix/test")
def test_apisix(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    enabled, base_url, api_key, verify_tls, row = _load_apisix(central)
    if str(get_settings().environment).strip().lower() == "production":
        verify_tls = True
    result = APISIXClient(base_url, api_key, verify_tls).test_connection()
    if row:
        row.last_tested_at = datetime.now(timezone.utc)
        row.last_test_status = "Success" if result["success"] else "Failed"
        row.last_test_message = result["message"]
        central.commit()
    return result


@router.post("/apisix/sync")
def sync_apisix(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    enabled, base_url, api_key, verify_tls, _ = _load_apisix(central)
    if str(get_settings().environment).strip().lower() == "production":
        verify_tls = True
    if not base_url:
        raise HTTPException(status_code=422, detail="Configure APISIX Admin URL first (APISIX is optional)")
    discovered = APISIXClient(base_url, api_key, verify_tls).discover_endpoints()
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        summary = reconcile_discovered_endpoints(db, "apisix", discovered, actor.subject, mark_missing_deprecated=True)
    cache.invalidate_app(app.id)
    return summary


@router.post("/bulk-import")
def bulk_import_endpoints(body: BulkEndpointImport, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    normalized = [
        {
            "method": item.method,
            "path": normalize_path(item.path),
            "operation": item.operation or f"{item.method} {item.path}",
            "service_name": item.serviceName,
        }
        for item in body.endpoints
    ]
    with tenant_db(app.id, central) as db:
        summary = reconcile_discovered_endpoints(db, body.source, normalized, actor.subject, mark_missing_deprecated=body.markMissingDeprecated)
    cache.invalidate_app(app.id)
    return summary


@router.get("/history")
def discovery_history(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        runs = db.scalars(select(DiscoverySyncRun).order_by(DiscoverySyncRun.created_at.desc()).limit(50)).all()
        return [
            {
                "id": r.id,
                "source": r.source,
                "status": r.status,
                "discovered": r.discovered,
                "created": r.created_count,
                "updated": r.updated_count,
                "deprecated": r.deprecated_count,
                "unchanged": r.unchanged_count,
                "durationMs": r.duration_ms,
                "actor": r.actor,
                "createdAt": r.created_at,
            }
            for r in runs
        ]


@router.post("/reconcile")
def reconcile_endpoints(body: ReconcileAction, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        stmt = select(ResourceEndpoint).where(ResourceEndpoint.sync_status == "Deprecated")
        if body.endpointIds:
            stmt = stmt.where(ResourceEndpoint.id.in_(body.endpointIds))
        rows = db.scalars(stmt).all()
        count = len(rows)
        if body.action == "prune_deprecated":
            for row in rows:
                db.delete(row)
        else:
            for row in rows:
                row.sync_status = "Active"
        db.add(AuditEvent(actor=actor.subject, action=f"discovery:{body.action}", target=str(count), result="Changed", source="Admin API", category="Discovery"))
        db.commit()
        cache.invalidate_app(app.id)
    return {"action": body.action, "affected": count}
