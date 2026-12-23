from datetime import datetime, timedelta, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from app.api.schemas import SettingsWrite
from app.core.audit import redact_sensitive
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.central import Application, PlatformAuditLog, PlatformSetting
from app.models.tenant import (
    AuditEvent,
    AuthorizationDecision,
    AuthzDiscoveryRun,
    DiscoverySyncRun,
    Policy,
    ResourceEndpoint,
    Role,
    SyncRun,
    User,
)
from app.services.cache import cache
from app.services.platform_reset import reset_platform_data
from app.services.tenants import ensure_primary_application, resolve_app_id, tenant_db


router = APIRouter(tags=["Operations"])


class PlatformResetRequest(BaseModel):
    confirmation: Literal["FORMAT ALL DATA"]


@router.post("/platform/reset")
def reset_platform(body: PlatformResetRequest, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    settings = get_settings()
    realm_roles = actor.claims.get("realm_access", {}).get("roles", [])
    client_roles = actor.claims.get("resource_access", {}).get(settings.keycloak_audience, {}).get("roles", [])
    if settings.bootstrap_admin_role not in realm_roles and settings.bootstrap_admin_role not in client_roles:
        raise HTTPException(status_code=403, detail="Keycloak bootstrap administrator role required for platform reset")
    return reset_platform_data(central, actor.subject)


@router.get("/audit")
def audit_logs(
    response: Response,
    appId: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=200),
    result: str | None = None,
    category: str | None = None,
    search: str | None = None,
    from_date: str | None = None,
    to_date: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    settings = get_settings()
    use_app = (appId and appId != "global") or settings.single_application_mode
    if use_app:
        resolved = resolve_app_id(appId, central)
        application = central.get(Application, resolved)
        app_name = application.name if application else settings.default_app_name
        with tenant_db(resolved, central) as db:
            stmt = select(AuditEvent)
            if result:
                stmt = stmt.where(AuditEvent.result == result)
            if category:
                stmt = stmt.where(AuditEvent.category == category)
            if search:
                pattern = f"%{search}%"
                stmt = stmt.where(or_(AuditEvent.actor.ilike(pattern), AuditEvent.action.ilike(pattern), AuditEvent.target.ilike(pattern), AuditEvent.source.ilike(pattern)))
            if from_date:
                try:
                    stmt = stmt.where(AuditEvent.time >= datetime.fromisoformat(from_date))
                except ValueError:
                    pass
            if to_date:
                try:
                    stmt = stmt.where(AuditEvent.time <= datetime.fromisoformat(to_date))
                except ValueError:
                    pass
            total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
            rows = db.scalars(stmt.order_by(AuditEvent.time.desc()).offset((page - 1) * page_size).limit(page_size)).all()
            response.headers["X-Total-Count"] = str(total)
            return [
                {
                    "id": row.id,
                    "time": row.time,
                    "actor": row.actor,
                    "subject": getattr(row, "subject", None),
                    "tenantKey": getattr(row, "tenant_key", None),
                    "policyId": getattr(row, "policy_id", None),
                    "action": row.action,
                    "target": row.target,
                    "application": app_name,
                    "result": row.result,
                    "source": row.source,
                    "category": getattr(row, "category", "General"),
                    "durationMs": getattr(row, "duration_ms", None),
                    "metadata": redact_sensitive(row.metadata_json or {}),
                }
                for row in rows
            ]

    rows = central.scalars(select(PlatformAuditLog).order_by(PlatformAuditLog.time.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    response.headers["X-Total-Count"] = str(len(rows))
    return [
        {
            "id": row.id,
            "time": row.time,
            "actor": row.actor_subject,
            "action": row.action,
            "target": row.target,
            "application": "Global platform",
            "result": row.result,
            "source": "Admin API",
            "category": "Platform",
            "metadata": redact_sensitive(row.metadata_json or {}),
        }
        for row in rows
    ]


@router.get("/metrics")
def metrics(appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    points = []
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    settings = get_settings()
    if not settings.single_application_mode and (not appId or appId == "global"):
        return [{"label": (now - timedelta(hours=20 - i * 4)).strftime("%H:%M"), "allow": 0, "deny": 0} for i in range(6)]
    resolved = resolve_app_id(appId, central)
    with tenant_db(resolved, central) as db:
        for i in range(6):
            start = now - timedelta(hours=20 - i * 4)
            end = start + timedelta(hours=4)
            allow = db.scalar(select(func.count()).select_from(AuthorizationDecision).where(AuthorizationDecision.time >= start, AuthorizationDecision.time < end, AuthorizationDecision.decision == "ALLOW")) or 0
            deny = db.scalar(select(func.count()).select_from(AuthorizationDecision).where(AuthorizationDecision.time >= start, AuthorizationDecision.time < end, AuthorizationDecision.decision == "DENY")) or 0
            points.append({"label": start.strftime("%H:%M"), "allow": allow, "deny": deny})
    return points


@router.get("/metrics/summary")
def metrics_summary(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        total_decisions = db.scalar(select(func.count()).select_from(AuthorizationDecision)) or 0
        allow_count = db.scalar(select(func.count()).select_from(AuthorizationDecision).where(AuthorizationDecision.decision == "ALLOW")) or 0
        deny_count = db.scalar(select(func.count()).select_from(AuthorizationDecision).where(AuthorizationDecision.decision == "DENY")) or 0
        avg_latency = db.scalar(select(func.avg(AuthorizationDecision.duration_ms))) or 0
        users_active = db.scalar(select(func.count()).select_from(User).where(User.status == "Active")) or 0
        roles_active = db.scalar(select(func.count()).select_from(Role).where(Role.status == "Active")) or 0
        policies_active = db.scalar(select(func.count()).select_from(Policy).where(Policy.status == "Active")) or 0
        endpoints_total = db.scalar(select(func.count()).select_from(ResourceEndpoint)) or 0
        endpoints_mapped = db.scalar(select(func.count()).select_from(ResourceEndpoint).where(ResourceEndpoint.resource_action_id.is_not(None))) or 0
        last_dir_sync = db.scalar(select(SyncRun.created_at).order_by(SyncRun.created_at.desc()))
        last_disc_sync = db.scalar(select(DiscoverySyncRun.created_at).order_by(DiscoverySyncRun.created_at.desc()))
    cache_stats = cache.stats(app.id)
    return {
        "enforcementMode": app.enforcement_mode,
        "totalDecisions": total_decisions,
        "allowCount": allow_count,
        "denyCount": deny_count,
        "allowRate": round((allow_count / total_decisions) * 100, 1) if total_decisions else 0.0,
        "avgLatencyMs": round(float(avg_latency), 1),
        "usersActive": users_active,
        "rolesActive": roles_active,
        "policiesActive": policies_active,
        "endpointsTotal": endpoints_total,
        "endpointsMapped": endpoints_mapped,
        "endpointCoverage": round((endpoints_mapped / endpoints_total) * 100, 1) if endpoints_total else 0.0,
        "lastDirectorySync": last_dir_sync,
        "lastDiscoverySync": last_disc_sync,
        "cache": cache_stats,
    }


@router.get("/sync-history")
def unified_sync_history(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    entries: list[dict] = []
    with tenant_db(app.id, central) as db:
        for r in db.scalars(select(SyncRun).order_by(SyncRun.created_at.desc()).limit(25)).all():
            entries.append({"id": r.id, "kind": "Directory", "source": r.sync_mode, "status": r.status, "summary": f"{r.imported} imported, {r.disabled_count} disabled", "durationMs": r.duration_ms, "createdAt": r.created_at})
        for r in db.scalars(select(DiscoverySyncRun).order_by(DiscoverySyncRun.created_at.desc()).limit(25)).all():
            entries.append({"id": r.id, "kind": "Resource Discovery", "source": r.source, "status": r.status, "summary": f"{r.created_count} new, {r.updated_count} updated, {r.deprecated_count} deprecated", "durationMs": r.duration_ms, "createdAt": r.created_at})
        for r in db.scalars(select(AuthzDiscoveryRun).order_by(AuthzDiscoveryRun.created_at.desc()).limit(25)).all():
            entries.append({"id": r.id, "kind": "Authz Discovery", "source": r.connector, "status": r.status, "summary": f"{r.total_items} discovered ({r.conflict_count} conflicts, {r.unsupported_count} unsupported)", "durationMs": 0, "createdAt": r.created_at})
    entries.sort(key=lambda e: e["createdAt"], reverse=True)
    return entries[:50]


@router.get("/settings")
def get_platform_settings(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == "platform"))
    return row.value if row else {"organization": "Nexyom", "region": "US East", "defaultDecision": "Deny", "sessionMinutes": 60, "syncFrequency": "Hourly", "emailAlerts": True, "auditRetention": "90 days"}


@router.put("/settings")
def update_platform_settings(body: SettingsWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == "platform"))
    if not row:
        row = PlatformSetting(key="platform")
        central.add(row)
    row.value = body.model_dump()
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="settings:update", target="platform", result="Changed"))
    central.commit()
    return row.value
