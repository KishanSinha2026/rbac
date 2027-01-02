from datetime import datetime, timedelta, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from app.api.schemas import SettingsWrite
from app.core.audit import redact_sensitive
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, require_admin, require_tenant_access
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
from app.services.tenants import resolve_request_app_id, resolve_target_application, tenant_db


router = APIRouter(tags=["Operations"])


@router.get("/audit")
def audit_logs(
    response: Response,
    request: Request = None,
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
    hdr_app = request.headers.get("X-Nexyom-App-Id") if request is not None else None
    has_app = (appId and appId not in {"global", "default", "primary"}) or (hdr_app and hdr_app.strip() not in {"", "global", "default", "primary"})
    use_app = bool(has_app) or settings.single_application_mode
    if use_app:
        resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
        require_tenant_access(resolved, actor, central=central)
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
            rows = db.scalars(stmt.order_by(AuditEvent.time.desc())).all()
            merged: list[dict] = [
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
            # Include PlatformAuditLog ONLY for platform administrators (isolated from application/delegated admins).
            p_rows = []
            if actor.platform_admin and (not category or category == "Platform"):
                p_stmt = select(PlatformAuditLog)
                if search:
                    like = f"%{search}%"
                    p_stmt = p_stmt.where(or_(PlatformAuditLog.actor_subject.ilike(like), PlatformAuditLog.action.ilike(like), PlatformAuditLog.target.ilike(like)))
                if result:
                    p_stmt = p_stmt.where(PlatformAuditLog.result == result)
                if from_date:
                    try:
                        p_stmt = p_stmt.where(PlatformAuditLog.time >= datetime.fromisoformat(from_date))
                    except ValueError:
                        pass
                if to_date:
                    try:
                        p_stmt = p_stmt.where(PlatformAuditLog.time <= datetime.fromisoformat(to_date))
                    except ValueError:
                        pass
                p_rows = central.scalars(p_stmt.order_by(PlatformAuditLog.time.desc())).all()
            for row in p_rows:
                merged.append({
                    "id": row.id,
                    "time": row.time,
                    "actor": row.actor_subject,
                    "subject": None,
                    "tenantKey": None,
                    "policyId": None,
                    "action": row.action,
                    "target": row.target,
                    "application": "Global platform",
                    "result": row.result,
                    "source": "Admin API",
                    "category": "Platform",
                    "durationMs": None,
                    "metadata": redact_sensitive(row.metadata_json or {}),
                })
            merged.sort(key=lambda item: item["time"].isoformat() if item.get("time") else "", reverse=True)
            total = len(merged)
            response.headers["X-Total-Count"] = str(total)
            start = (page - 1) * page_size
            return merged[start : start + page_size]

    p_total = central.scalar(select(func.count()).select_from(PlatformAuditLog)) or 0
    rows = central.scalars(select(PlatformAuditLog).order_by(PlatformAuditLog.time.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    response.headers["X-Total-Count"] = str(p_total)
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
def metrics(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    points = []
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    settings = get_settings()
    hdr_app = request.headers.get("X-Nexyom-App-Id") if request is not None else None
    has_app = (appId and appId not in {"global", "default", "primary"}) or (hdr_app and hdr_app.strip() not in {"", "global", "default", "primary"})
    if not settings.single_application_mode and not has_app:
        return [{"label": (now - timedelta(hours=20 - i * 4)).strftime("%H:%M"), "allow": 0, "deny": 0} for i in range(6)]
    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    with tenant_db(resolved, central) as db:
        for i in range(6):
            start = now - timedelta(hours=20 - i * 4)
            end = start + timedelta(hours=4)
            allow = db.scalar(select(func.count()).select_from(AuthorizationDecision).where(AuthorizationDecision.time >= start, AuthorizationDecision.time < end, AuthorizationDecision.decision == "ALLOW")) or 0
            deny = db.scalar(select(func.count()).select_from(AuthorizationDecision).where(AuthorizationDecision.time >= start, AuthorizationDecision.time < end, AuthorizationDecision.decision == "DENY")) or 0
            points.append({"label": start.strftime("%H:%M"), "allow": allow, "deny": deny})
    return points


@router.get("/metrics/summary")
def metrics_summary(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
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
def unified_sync_history(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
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


def _retention_days(raw: str | None) -> int:
    import re
    text = str(raw or "").strip().lower()
    m = re.search(r"(\d+)\s*(day|month|year)", text)
    if not m:
        return 0
    num = int(m.group(1))
    unit = m.group(2)
    if unit == "year":
        return num * 365
    if unit == "month":
        return num * 30
    return num


def _normalize_platform_settings(value: dict | None) -> dict:
    defaults = {"organization": "Nexyom", "region": "US East", "defaultDecision": "Deny", "sessionMinutes": 60, "syncFrequency": "Hourly", "emailAlerts": True, "auditRetention": "365 days"}
    merged = {**defaults, **(value or {})}
    if _retention_days(merged.get("auditRetention")) < 365:
        merged["auditRetention"] = "365 days"
    return merged


@router.get("/settings")
def get_platform_settings(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == "platform"))
    return _normalize_platform_settings(row.value if row else None)


@router.put("/settings")
def update_platform_settings(body: SettingsWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    if _retention_days(body.auditRetention) < 365:
        raise HTTPException(status_code=422, detail="Audit retention must be at least 12 months (365 days)")
    row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == "platform"))
    if not row:
        row = PlatformSetting(key="platform")
        central.add(row)
    row.value = body.model_dump()
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="settings:update", target="platform", result="Changed", metadata_json={"auditRetention": body.auditRetention}))
    central.commit()
    return row.value


def _csv_safe(value: object) -> str:
    """Neutralize CSV/spreadsheet formula injection (OWASP: prefix leading = + - @ tab CR)."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


@router.get("/audit/export")
def export_audit_logs(
    request: Request = None,
    appId: str | None = None,
    result: str | None = None,
    category: str | None = None,
    tenantKey: str | None = None,
    search: str | None = None,
    from_date: str | None = None,
    to_date: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    """Complete secret-redacted, formula-safe CSV export of ALL matching audit events (no 100-record truncation)."""
    import csv
    import io

    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    application = central.get(Application, resolved)
    app_name = application.name if application else get_settings().default_app_name
    rows_out: list[list[str]] = []

    with tenant_db(resolved, central) as db:
        stmt = select(AuditEvent)
        if result:
            stmt = stmt.where(AuditEvent.result == result)
        if category:
            stmt = stmt.where(AuditEvent.category == category)
        if tenantKey:
            stmt = stmt.where(AuditEvent.tenant_key == tenantKey)
        if search:
            pat = f"%{search}%"
            stmt = stmt.where(or_(AuditEvent.actor.ilike(pat), AuditEvent.action.ilike(pat), AuditEvent.target.ilike(pat), AuditEvent.source.ilike(pat)))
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
        for ev in db.scalars(stmt.order_by(AuditEvent.time.desc())).all():
            rows_out.append([
                _csv_safe(ev.time.isoformat() if ev.time else ""),
                _csv_safe(app_name),
                _csv_safe(ev.actor),
                _csv_safe(getattr(ev, "subject", None) or ""),
                _csv_safe(getattr(ev, "tenant_key", None) or ""),
                _csv_safe(getattr(ev, "category", "General")),
                _csv_safe(ev.action),
                _csv_safe(ev.target),
                _csv_safe(ev.result),
                _csv_safe(ev.source),
                _csv_safe(getattr(ev, "duration_ms", "") or ""),
            ])

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Time", "Application", "Actor", "Subject", "Organization", "Category", "Action", "Target", "Result", "Source", "DurationMs"])
    writer.writerows(rows_out)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="nexyom-audit-{resolved[:8]}.csv"',
            "X-Total-Count": str(len(rows_out)),
        },
    )


@router.get("/audit/access-review/export")
def export_access_review(
    request: Request = None,
    appId: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    """Export complete formula-safe user/group role and scope assignments for compliance access review."""
    import csv
    import io
    from app.models.tenant import Group, GroupRoleMapping, GroupRoleScopeAssignment, RoleScopeAssignment, ScopeInstance, UserRole
    from app.services.decisions import _assignment_active

    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    application = central.get(Application, resolved)
    app_name = application.name if application else get_settings().default_app_name
    now = datetime.now(timezone.utc)
    rows_out: list[list[str]] = []

    with tenant_db(resolved, central) as db:
        users = {u.id: u for u in db.scalars(select(User)).all()}
        groups = {g.id: g for g in db.scalars(select(Group)).all()}
        roles = {r.id: r for r in db.scalars(select(Role)).all()}
        insts = {i.id: (i.display_name or i.value) for i in db.scalars(select(ScopeInstance)).all()}

        for ur in db.scalars(select(UserRole)).all():
            u, r = users.get(ur.user_id), roles.get(ur.role_id)
            rows_out.append([_csv_safe(app_name), "User", _csv_safe(u.name if u else ur.user_id), _csv_safe((u.email or "") if u else ""), _csv_safe(r.name if r else ur.role_id), "Global", "Active" if _assignment_active(ur, now) else _csv_safe(ur.status or "Inactive"), _csv_safe(ur.assigned_by), _csv_safe(ur.expires_at.isoformat() if ur.expires_at else "")])
        for rsa in db.scalars(select(RoleScopeAssignment)).all():
            u, r = users.get(rsa.user_id), roles.get(rsa.role_id)
            rows_out.append([_csv_safe(app_name), "User", _csv_safe(u.name if u else rsa.user_id), _csv_safe((u.email or "") if u else ""), _csv_safe(r.name if r else rsa.role_id), _csv_safe(insts.get(rsa.scope_instance_id, rsa.scope_instance_id)), "Active" if _assignment_active(rsa, now) else _csv_safe(rsa.status or "Inactive"), _csv_safe(rsa.assigned_by), _csv_safe(rsa.expires_at.isoformat() if rsa.expires_at else "")])
        for gm in db.scalars(select(GroupRoleMapping)).all():
            g, r = groups.get(gm.group_id), roles.get(gm.role_id)
            rows_out.append([_csv_safe(app_name), "Group", _csv_safe(g.name if g else gm.group_id), "", _csv_safe(r.name if r else gm.role_id), "Global", "Active" if _assignment_active(gm, now) else _csv_safe(gm.status or "Inactive"), _csv_safe(gm.assigned_by), _csv_safe(gm.expires_at.isoformat() if gm.expires_at else "")])
        for gsm in db.scalars(select(GroupRoleScopeAssignment)).all():
            g, r = groups.get(gsm.group_id), roles.get(gsm.role_id)
            rows_out.append([_csv_safe(app_name), "Group", _csv_safe(g.name if g else gsm.group_id), "", _csv_safe(r.name if r else gsm.role_id), _csv_safe(insts.get(gsm.scope_instance_id, gsm.scope_instance_id)), "Active" if _assignment_active(gsm, now) else _csv_safe(gsm.status or "Inactive"), _csv_safe(gsm.assigned_by), _csv_safe(gsm.expires_at.isoformat() if gsm.expires_at else "")])

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Application", "PrincipalType", "PrincipalName", "Email", "Role", "Scope", "Status", "AssignedBy", "ExpiresAt"])
    writer.writerows(rows_out)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="nexyom-access-review-{resolved[:8]}.csv"',
            "X-Total-Count": str(len(rows_out)),
        },
    )


@router.get("/audit/retention/status")
def get_audit_retention_status(
    request: Request = None,
    appId: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    from app.services.audit_archive import MIN_RETENTION_DAYS, effective_retention_days

    hdr_app = request.headers.get("X-Nexyom-App-Id") if request is not None else None
    has_app = (appId and appId not in {"global", "default", "primary"}) or (hdr_app and hdr_app.strip() not in {"", "global", "default", "primary"})
    if has_app:
        resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
        require_tenant_access(resolved, actor, central=central)
        app_row = central.get(Application, resolved)
    else:
        app_row = None
    status_row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == "audit_retention_status"))
    status_val = dict(status_row.value) if (status_row and isinstance(status_row.value, dict)) else {}
    return {
        "retentionDays": effective_retention_days(central, app_row),
        "minimumDays": MIN_RETENTION_DAYS,
        "lastRunAt": status_val.get("lastRunAt"),
        "lastSuccessAt": status_val.get("lastSuccessAt"),
        "lastStatus": status_val.get("lastStatus"),
        "lastArchivedCount": status_val.get("lastArchivedCount", 0),
        "lastError": status_val.get("lastError"),
    }


@router.post("/audit/retention/run")
def run_audit_retention_archive(
    request: Request = None,
    appId: str | None = None,
    retentionDays: int = Query(365, ge=1),
    includeCentral: bool = False,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    """Run deterministic, atomic gzip JSONL archival for audit records older than configured >= 12-month retention."""
    from app.services.audit_archive import (
        MIN_RETENTION_DAYS,
        archive_central_audit_logs,
        archive_tenant_audit_events,
        effective_retention_days,
        record_retention_status,
    )

    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    app_row = central.get(Application, resolved)
    min_days = max(MIN_RETENTION_DAYS, effective_retention_days(central, app_row))
    if retentionDays < min_days:
        raise HTTPException(status_code=422, detail=f"Audit retention cannot be shorter than {min_days} days (minimum 12 months)")

    try:
        with tenant_db(resolved, central) as db:
            result = archive_tenant_audit_events(db, resolved, retention_days=retentionDays, actor_subject=actor.subject)
        if includeCentral and actor.platform_admin:
            result["central"] = archive_central_audit_logs(central, retention_days=retentionDays, actor_subject=actor.subject)
        record_retention_status(central, status="Success", archived=int(result.get("archived", 0)))
        return result
    except HTTPException:
        raise
    except Exception as exc:
        record_retention_status(central, status="Failed", archived=0, error=str(exc))
        raise HTTPException(status_code=500, detail="Audit retention archival failed; original records preserved") from exc


@router.get("/audit/archives")
def list_audit_archives(
    request: Request = None,
    appId: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    import hashlib
    from pathlib import Path
    from app.models.tenant import AuditArchive

    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    with tenant_db(resolved, central) as db:
        rows = db.scalars(select(AuditArchive).order_by(AuditArchive.created_at.desc())).all()
        out = []
        for r in rows:
            fpath = Path(r.storage_location) if r.storage_location else None
            exists = bool(fpath and fpath.is_file())
            integrity_ok = None
            if exists and fpath is not None:
                try:
                    integrity_ok = hashlib.sha256(fpath.read_bytes()).hexdigest() == r.sha256_checksum
                except OSError:
                    integrity_ok = False
            out.append({
                "id": r.id,
                "windowKey": getattr(r, "window_key", None),
                "windowStart": r.window_start,
                "windowEnd": r.window_end,
                "recordCount": r.record_count,
                "sha256Checksum": r.sha256_checksum,
                "fileExists": exists,
                "integrityOk": integrity_ok,
                "archivedBy": r.archived_by,
                "status": r.status,
                "createdAt": r.created_at,
            })
        return out


@router.get("/audit/archives/{archive_id}/download")
def download_audit_archive(
    archive_id: str,
    request: Request = None,
    appId: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    from pathlib import Path
    from app.models.tenant import AuditArchive
    from app.services.audit_archive import verify_archive_file

    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    with tenant_db(resolved, central) as db:
        row = db.get(AuditArchive, archive_id)
        if not row or not row.storage_location:
            raise HTTPException(status_code=404, detail="Archive not found")
        raw = verify_archive_file(row.storage_location, row.sha256_checksum)
        fname = Path(row.storage_location).name
        db.add(AuditEvent(
            actor=actor.subject,
            action="audit:archive-download",
            target=fname,
            result="Allowed",
            source="Compliance API",
            category="Compliance",
            metadata_json={"archiveId": row.id, "sha256": row.sha256_checksum, "bytes": len(raw)},
        ))
        db.commit()
        return Response(
            content=raw,
            media_type="application/gzip",
            headers={
                "Content-Disposition": f'attachment; filename="{fname}"',
                "X-Archive-SHA256": row.sha256_checksum,
            },
        )


@router.get("/lifecycle/outbox")
def list_lifecycle_outbox(
    request: Request = None,
    appId: str | None = None,
    status: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    from app.models.tenant import LifecycleOutbox
    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    with tenant_db(resolved, central) as db:
        stmt = select(LifecycleOutbox).order_by(LifecycleOutbox.created_at.desc()).limit(200)
        if status:
            stmt = stmt.where(LifecycleOutbox.status == status)
        rows = db.scalars(stmt).all()
        return [
            {
                "id": r.id,
                "eventType": r.event_type,
                "targetSystem": r.target_system,
                "targetRef": r.target_ref,
                "status": r.status,
                "attempts": r.attempts,
                "maxAttempts": r.max_attempts,
                "nextRetryAt": r.next_retry_at,
                "lastError": r.last_error,
                "completedAt": r.completed_at,
                "updatedAt": r.updated_at,
                "createdAt": r.created_at,
            }
            for r in rows
        ]


@router.get("/lifecycle/outbox/summary")
def get_lifecycle_outbox_summary(
    request: Request = None,
    appId: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    from app.services.outbox import outbox_status_counts
    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    with tenant_db(resolved, central) as db:
        return outbox_status_counts(db)


@router.post("/lifecycle/outbox/process")
def process_lifecycle_outbox(
    request: Request = None,
    appId: str | None = None,
    includeFailed: bool = False,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    from app.services.outbox import process_pending_outbox
    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    with tenant_db(resolved, central) as db:
        return process_pending_outbox(db, include_failed=includeFailed, actor_subject=actor.subject)


@router.post("/lifecycle/outbox/{entry_id}/retry")
def retry_lifecycle_outbox_entry(
    entry_id: str,
    request: Request = None,
    appId: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    from app.services.outbox import retry_outbox_entry
    resolved = resolve_request_app_id(request, central, explicit_app_id=appId, actor_subject=actor.subject)
    require_tenant_access(resolved, actor, central=central)
    with tenant_db(resolved, central) as db:
        entry = retry_outbox_entry(db, entry_id, actor_subject=actor.subject)
        if not entry:
            raise HTTPException(status_code=404, detail="Lifecycle outbox operation not found")
        return {
            "id": entry.id,
            "eventType": entry.event_type,
            "targetSystem": entry.target_system,
            "targetRef": entry.target_ref,
            "status": entry.status,
            "attempts": entry.attempts,
            "maxAttempts": entry.max_attempts,
            "nextRetryAt": entry.next_retry_at,
            "lastError": entry.last_error,
            "completedAt": entry.completed_at,
            "updatedAt": entry.updated_at,
            "createdAt": entry.created_at,
        }
