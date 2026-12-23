from datetime import datetime, timedelta, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.api.schemas import SettingsWrite
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.central import Application, PlatformAuditLog, PlatformSetting
from app.models.tenant import AuditEvent, AuthorizationDecision
from app.services.tenants import tenant_db
from app.services.platform_reset import reset_platform_data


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
def audit_logs(appId: str | None = None, page: int = Query(1, ge=1), page_size: int = Query(100, ge=1, le=100), result: str | None = None, search: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    if appId and appId != "global":
        application = central.get(Application, appId)
        with tenant_db(appId, central) as db:
            stmt = select(AuditEvent)
            if result:
                stmt = stmt.where(AuditEvent.result == result)
            if search:
                stmt = stmt.where(AuditEvent.actor.ilike(f"%{search}%"))
            rows = db.scalars(stmt.order_by(AuditEvent.time.desc()).offset((page - 1) * page_size).limit(page_size)).all()
            return [{"id": row.id, "time": row.time, "actor": row.actor, "action": row.action, "target": row.target, "application": application.name, "result": row.result, "source": row.source} for row in rows]
    rows = central.scalars(select(PlatformAuditLog).order_by(PlatformAuditLog.time.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    return [{"id": row.id, "time": row.time, "actor": row.actor_subject, "action": row.action, "target": row.target, "application": "Global platform", "result": row.result, "source": "Admin API"} for row in rows]


@router.get("/metrics")
def metrics(appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    points = []
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    if not appId or appId == "global":
        return [{"label": (now - timedelta(hours=20 - i * 4)).strftime("%H:%M"), "allow": 0, "deny": 0} for i in range(6)]
    with tenant_db(appId, central) as db:
        for i in range(6):
            start = now - timedelta(hours=20 - i * 4)
            end = start + timedelta(hours=4)
            allow = db.scalar(select(func.count()).select_from(AuthorizationDecision).where(AuthorizationDecision.time >= start, AuthorizationDecision.time < end, AuthorizationDecision.decision == "ALLOW")) or 0
            deny = db.scalar(select(func.count()).select_from(AuthorizationDecision).where(AuthorizationDecision.time >= start, AuthorizationDecision.time < end, AuthorizationDecision.decision == "DENY")) or 0
            points.append({"label": start.strftime("%H:%M"), "allow": allow, "deny": deny})
    return points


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
