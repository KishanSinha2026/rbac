"""Durable PostgreSQL-backed outbox for external IdP and webhook lifecycle operations.

Ensures local revocation/permission changes and outbox rows commit in the SAME DB transaction,
cache is invalidated immediately after commit (with PostgreSQL trigger revision consistency),
and external IdP logouts, broker cleanups, and webhooks retry idempotently with FOR UPDATE SKIP LOCKED
and abandoned-job recovery.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit import redact_sensitive
from app.models.tenant import AuditEvent, LifecycleOutbox, LifecycleWebhook
from app.services.identity_brokering import IdentityBroker
from app.services.keycloak import KeycloakAdminClient
from app.services.lifecycle_webhooks import _send_webhook


_SECRET_PATTERNS = [
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)((?:client_?secret|secret|password|api_?token|access_?token|refresh_?token|authorization)\s*[=:]\s*)[^\s&,;'\"]+"),
]


def _sanitize_error(message: str | None) -> str:
    text = str(message or "").strip()
    if not text:
        return ""
    for pat in _SECRET_PATTERNS:
        text = pat.sub(r"\1[REDACTED]", text)
    return text[:500]


def _idempotency_key(event_type: str, target_system: str, target_ref: str, payload: dict) -> str:
    raw = json.dumps({"e": event_type, "s": target_system, "r": target_ref, "p": payload}, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:64]


def _supports_skip_locked(db: Session) -> bool:
    try:
        bind = db.get_bind()
        return bool(bind is not None and bind.dialect.name == "postgresql")
    except Exception:
        return False


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def enqueue_outbox_operation(
    db: Session,
    *,
    event_type: str,
    target_system: str,
    target_ref: str,
    payload: dict,
    idempotency_key: str | None = None,
    max_attempts: int = 5,
) -> LifecycleOutbox:
    key = idempotency_key or _idempotency_key(event_type, target_system, target_ref, payload)
    existing = db.scalar(select(LifecycleOutbox).where(LifecycleOutbox.idempotency_key == key))
    if existing:
        return existing
    entry = LifecycleOutbox(
        event_type=event_type,
        target_system=target_system,
        target_ref=target_ref,
        payload_json=redact_sensitive(payload or {}),
        idempotency_key=key,
        status="Pending",
        attempts=0,
        max_attempts=max_attempts,
        next_retry_at=datetime.now(timezone.utc),
    )
    db.add(entry)
    db.flush()
    return entry


def enqueue_webhook_outbox_events(
    db: Session,
    event_type: str,
    payload: dict,
    *,
    idempotency_scope: str | None = None,
    max_attempts: int = 5,
) -> list[LifecycleOutbox]:
    """Enqueue matching enabled lifecycle webhooks inside the caller's active transaction."""
    hooks = db.scalars(select(LifecycleWebhook).where(LifecycleWebhook.enabled.is_(True))).all()
    created: list[LifecycleOutbox] = []
    for hook in hooks:
        subscribed = hook.events or []
        if subscribed and "*" not in subscribed and event_type not in subscribed:
            continue
        idem = (
            f"wh:{hook.id}:{event_type}:{idempotency_scope}"
            if idempotency_scope
            else None
        )
        created.append(
            enqueue_outbox_operation(
                db,
                event_type=event_type,
                target_system="webhook",
                target_ref=hook.id,
                payload=payload,
                idempotency_key=idem,
                max_attempts=max_attempts,
            )
        )
    return created


def recover_abandoned_outbox_jobs(db: Session, *, lease_seconds: int = 300, actor_subject: str = "system:outbox") -> int:
    """Reset Processing entries whose worker lease expired back to Pending (or Failed if exhausted)."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=max(1, lease_seconds))
    stmt = (
        select(LifecycleOutbox)
        .where(
            LifecycleOutbox.status == "Processing",
            LifecycleOutbox.updated_at < cutoff,
        )
        .order_by(LifecycleOutbox.updated_at.asc())
        .limit(100)
    )
    if _supports_skip_locked(db):
        stmt = stmt.with_for_update(skip_locked=True)
    stuck = db.scalars(stmt).all()
    recovered = 0
    for row in stuck:
        if row.attempts >= row.max_attempts:
            row.status = "Failed"
            row.last_error = _sanitize_error(row.last_error or "Worker lease expired after max attempts")
            db.add(AuditEvent(
                actor=actor_subject,
                action=f"outbox:failed:{row.event_type}",
                target=f"{row.target_system}:{row.target_ref}",
                result="Denied",
                source="Lifecycle Outbox",
                category="Lifecycle",
                metadata_json={"outboxId": row.id, "attempts": row.attempts, "error": row.last_error, "recoveredAbandoned": True},
            ))
        else:
            row.status = "Pending"
            row.next_retry_at = now
            row.last_error = _sanitize_error(row.last_error or "Recovered abandoned Processing job")
            db.add(AuditEvent(
                actor=actor_subject,
                action=f"outbox:recovered:{row.event_type}",
                target=f"{row.target_system}:{row.target_ref}",
                result="Changed",
                source="Lifecycle Outbox",
                category="Lifecycle",
                metadata_json={"outboxId": row.id, "attempts": row.attempts},
            ))
        row.updated_at = now
        recovered += 1
    if recovered:
        db.commit()
    return recovered


def _execute_delivery(db: Session, entry: LifecycleOutbox, now: datetime) -> tuple[bool, str]:
    target = entry.target_system
    if target == "keycloak_logout":
        # Serialize against concurrent restore/re-revoke via row lock (PostgreSQL) and check monotonic revocation epoch.
        from app.models.tenant import User, UserIdentity
        payload = entry.payload_json or {}
        bind = db.get_bind()
        is_pg = bind is not None and bind.dialect.name == "postgresql"
        user_row = None
        if payload.get("userId"):
            q = select(User).where(User.id == str(payload["userId"]))
            if is_pg:
                q = q.with_for_update()
            user_row = db.scalar(q)
        if user_row is None and entry.target_ref:
            q = select(User).where(User.subject == entry.target_ref)
            if is_pg:
                q = q.with_for_update()
            user_row = db.scalar(q)
            if user_row is None:
                uid_link = db.scalar(select(UserIdentity.user_id).where(UserIdentity.subject == entry.target_ref))
                if uid_link:
                    q2 = select(User).where(User.id == uid_link)
                    if is_pg:
                        q2 = q2.with_for_update()
                    user_row = db.scalar(q2)
        if user_row is not None:
            if not user_row.access_revoked and user_row.status == "Active" and not user_row.deleted_in_source:
                return True, "Skipped stale revocation: user access already restored"
            entry_epoch = payload.get("revocationEpoch")
            if entry_epoch is not None and getattr(user_row, "revoked_at", None) is not None:
                rev_dt = user_row.revoked_at if user_row.revoked_at.tzinfo else user_row.revoked_at.replace(tzinfo=timezone.utc)
                current_epoch = int(rev_dt.timestamp() * 1_000_000)
                if int(entry_epoch) < current_epoch:
                    return True, "Skipped superseded revocation: newer revocation event exists"
        res = KeycloakAdminClient().logout_user_sessions(entry.target_ref)
        return bool(res.get("revoked", res.get("ok", True))), _sanitize_error(res.get("message") or "")
    if target == "keycloak_broker_delete":
        IdentityBroker().delete(entry.target_ref)
        return True, ""
    if target == "keycloak_broker_disable":
        broker = IdentityBroker()
        existing = broker._request("GET", f"/{entry.target_ref}", allow_missing=True)
        if existing is None:
            return True, "Broker provider already absent"
        existing["enabled"] = False
        broker._request("PUT", f"/{entry.target_ref}", existing)
        return True, ""
    if target == "webhook":
        hook = db.get(LifecycleWebhook, entry.target_ref)
        if not hook or not hook.enabled:
            return True, "Webhook disabled or removed"
        ok, error_msg = _send_webhook(hook, entry.event_type, entry.payload_json or {}, max_attempts=1)
        hook.last_sent_at = now
        hook.last_status = "Success" if ok else "Failed"
        hook.last_message = _sanitize_error(error_msg)
        return ok, _sanitize_error(error_msg)
    return False, f"Unsupported outbox target_system: {target}"


def _finalize_entry(db: Session, entry: LifecycleOutbox, ok: bool, error_msg: str, actor_subject: str, now: datetime) -> LifecycleOutbox:
    clean_err = _sanitize_error(error_msg)
    entry.updated_at = now
    if ok:
        entry.status = "Completed"
        entry.completed_at = now
        entry.last_error = None
        db.add(AuditEvent(
            actor=actor_subject,
            action=f"outbox:completed:{entry.event_type}",
            target=f"{entry.target_system}:{entry.target_ref}",
            result="Allowed",
            source="Lifecycle Outbox",
            category="Lifecycle",
            metadata_json={"outboxId": entry.id, "attempts": entry.attempts},
        ))
    else:
        entry.last_error = clean_err
        if entry.attempts >= entry.max_attempts:
            entry.status = "Failed"
            db.add(AuditEvent(
                actor=actor_subject,
                action=f"outbox:failed:{entry.event_type}",
                target=f"{entry.target_system}:{entry.target_ref}",
                result="Denied",
                source="Lifecycle Outbox",
                category="Lifecycle",
                metadata_json={"outboxId": entry.id, "attempts": entry.attempts, "error": clean_err},
            ))
        else:
            entry.status = "Pending"
            delay_seconds = min(3600, 15 * (2 ** max(0, entry.attempts - 1)))
            entry.next_retry_at = now + timedelta(seconds=delay_seconds)
    db.flush()
    return entry


def process_outbox_entry(db: Session, entry: LifecycleOutbox, actor_subject: str = "system:outbox") -> LifecycleOutbox:
    """Attempt delivery of one claimed or pending outbox entry with exponential backoff and audit recording."""
    now = datetime.now(timezone.utc)
    if entry.status == "Completed":
        return entry
    # If caller passed an unclaimed Pending/Failed row directly, transition it to Processing here.
    if entry.status != "Processing":
        entry.status = "Processing"
        entry.attempts += 1
        entry.updated_at = now
    ok = False
    error_msg = ""
    try:
        ok, error_msg = _execute_delivery(db, entry, now)
    except Exception as exc:
        ok = False
        error_msg = _sanitize_error(str(exc))
    return _finalize_entry(db, entry, ok, error_msg, actor_subject, now)


def _claim_entries(db: Session, *, limit: int, include_failed: bool, entry_id: str | None = None) -> list[str]:
    """Atomically claim eligible outbox rows using SELECT ... FOR UPDATE SKIP LOCKED on PostgreSQL."""
    now = datetime.now(timezone.utc)
    statuses = ["Pending", "Failed"] if include_failed else ["Pending"]
    stmt = select(LifecycleOutbox).where(LifecycleOutbox.status.in_(statuses))
    if entry_id is not None:
        stmt = stmt.where(LifecycleOutbox.id == entry_id)
    elif not include_failed:
        stmt = stmt.where(LifecycleOutbox.next_retry_at <= now)
    stmt = stmt.order_by(LifecycleOutbox.next_retry_at.asc()).limit(limit)
    if _supports_skip_locked(db):
        stmt = stmt.with_for_update(skip_locked=True)
    rows = db.scalars(stmt).all()
    claimed_ids: list[str] = []
    for row in rows:
        if not include_failed and entry_id is None and _utc(row.next_retry_at) > now:
            continue
        row.status = "Processing"
        row.attempts += 1
        row.updated_at = now
        claimed_ids.append(row.id)
    if claimed_ids:
        db.commit()
    return claimed_ids


def process_pending_outbox(
    db: Session,
    *,
    limit: int = 50,
    include_failed: bool = False,
    actor_subject: str = "system:outbox",
    lease_seconds: int = 300,
) -> dict:
    recovered = recover_abandoned_outbox_jobs(db, lease_seconds=lease_seconds, actor_subject=actor_subject)
    claimed_ids = _claim_entries(db, limit=limit, include_failed=include_failed)
    completed = failed = pending = 0
    for eid in claimed_ids:
        row = db.get(LifecycleOutbox, eid)
        if not row or row.status != "Processing":
            continue
        process_outbox_entry(db, row, actor_subject=actor_subject)
        db.commit()
        if row.status == "Completed":
            completed += 1
        elif row.status == "Failed":
            failed += 1
        else:
            pending += 1
    return {
        "processed": completed + failed + pending,
        "completed": completed,
        "failed": failed,
        "pending": pending,
        "recovered": recovered,
    }


def retry_outbox_entry(db: Session, entry_id: str, *, actor_subject: str) -> LifecycleOutbox | None:
    """Authorized manual retry for a terminal Failed (or Pending) outbox operation."""
    now = datetime.now(timezone.utc)
    stmt = select(LifecycleOutbox).where(LifecycleOutbox.id == entry_id)
    if _supports_skip_locked(db):
        stmt = stmt.with_for_update(skip_locked=True)
    entry = db.scalar(stmt)
    if not entry:
        return None
    if entry.status == "Completed":
        return entry
    if entry.status == "Processing":
        return entry
    entry.status = "Pending"
    entry.next_retry_at = now
    if entry.attempts >= entry.max_attempts:
        entry.max_attempts = entry.attempts + 1
    entry.updated_at = now
    db.add(AuditEvent(
        actor=actor_subject,
        action=f"outbox:manual-retry:{entry.event_type}",
        target=f"{entry.target_system}:{entry.target_ref}",
        result="Changed",
        source="Lifecycle Outbox",
        category="Lifecycle",
        metadata_json={"outboxId": entry.id, "previousAttempts": entry.attempts, "newMaxAttempts": entry.max_attempts},
    ))
    db.commit()
    claimed = _claim_entries(db, limit=1, include_failed=False, entry_id=entry_id)
    if claimed:
        fresh = db.get(LifecycleOutbox, entry_id)
        if fresh and fresh.status == "Processing":
            process_outbox_entry(db, fresh, actor_subject=actor_subject)
            db.commit()
            return fresh
    db.refresh(entry)
    return entry


def outbox_status_counts(db: Session) -> dict[str, int]:
    rows = db.execute(select(LifecycleOutbox.status, func.count()).group_by(LifecycleOutbox.status)).all()
    counts = {"Pending": 0, "Processing": 0, "Completed": 0, "Failed": 0}
    for st, cnt in rows:
        counts[str(st)] = int(cnt)
    counts["total"] = sum(counts.values())
    return counts


def enqueue_platform_outbox_operation(
    central: Session,
    *,
    event_type: str,
    target_system: str,
    target_ref: str,
    payload: dict,
    idempotency_key: str | None = None,
    max_attempts: int = 5,
):
    """Persist shared/platform lifecycle retries in central platform_lifecycle_outbox."""
    from app.models.central import PlatformLifecycleOutbox

    key = idempotency_key or _idempotency_key(event_type, target_system, target_ref, payload)
    existing = central.scalar(select(PlatformLifecycleOutbox).where(PlatformLifecycleOutbox.idempotency_key == key))
    if existing:
        return existing
    entry = PlatformLifecycleOutbox(
        event_type=event_type,
        target_system=target_system,
        target_ref=target_ref,
        payload_json=redact_sensitive(payload or {}),
        idempotency_key=key,
        status="Pending",
        attempts=0,
        max_attempts=max_attempts,
        next_retry_at=datetime.now(timezone.utc),
    )
    central.add(entry)
    central.flush()
    return entry


def process_platform_outbox(
    central: Session,
    *,
    limit: int = 25,
    actor_subject: str = "system:platform-outbox",
    lease_seconds: int = 300,
) -> dict:
    """Process shared IdP broker cleanup retries independently of any application database."""
    from app.models.central import PlatformAuditLog, PlatformLifecycleOutbox

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=max(1, lease_seconds))
    # Recover abandoned Processing entries.
    rec_stmt = select(PlatformLifecycleOutbox).where(
        PlatformLifecycleOutbox.status == "Processing",
        PlatformLifecycleOutbox.updated_at < cutoff,
    ).limit(50)
    if _supports_skip_locked(central):
        rec_stmt = rec_stmt.with_for_update(skip_locked=True)
    recovered = 0
    for row in central.scalars(rec_stmt).all():
        row.status = "Failed" if row.attempts >= row.max_attempts else "Pending"
        row.next_retry_at = now
        row.updated_at = now
        recovered += 1
    if recovered:
        central.commit()

    claim_stmt = (
        select(PlatformLifecycleOutbox)
        .where(PlatformLifecycleOutbox.status == "Pending", PlatformLifecycleOutbox.next_retry_at <= now)
        .order_by(PlatformLifecycleOutbox.next_retry_at.asc())
        .limit(limit)
    )
    if _supports_skip_locked(central):
        claim_stmt = claim_stmt.with_for_update(skip_locked=True)
    claimed_ids: list[str] = []
    for row in central.scalars(claim_stmt).all():
        row.status = "Processing"
        row.attempts += 1
        row.updated_at = now
        claimed_ids.append(row.id)
    if claimed_ids:
        central.commit()

    completed = failed = pending = 0
    for eid in claimed_ids:
        entry = central.get(PlatformLifecycleOutbox, eid)
        if not entry or entry.status != "Processing":
            continue
        ok = False
        err = ""
        try:
            if entry.target_system == "keycloak_broker_delete":
                IdentityBroker().delete(entry.target_ref)
                ok = True
            elif entry.target_system == "keycloak_broker_disable":
                broker = IdentityBroker()
                existing = broker._request("GET", f"/{entry.target_ref}", allow_missing=True)
                if existing is not None:
                    existing["enabled"] = False
                    broker._request("PUT", f"/{entry.target_ref}", existing)
                ok = True
            else:
                err = f"Unsupported platform outbox target: {entry.target_system}"
        except Exception as exc:
            err = _sanitize_error(str(exc))

        t_now = datetime.now(timezone.utc)
        entry.updated_at = t_now
        if ok:
            entry.status = "Completed"
            entry.completed_at = t_now
            entry.last_error = None
            central.add(PlatformAuditLog(actor_subject=actor_subject, action=f"platform-outbox:completed:{entry.event_type}", target=f"{entry.target_system}:{entry.target_ref}", result="Allowed", metadata_json={"outboxId": entry.id, "attempts": entry.attempts}))
            completed += 1
        else:
            entry.last_error = err
            if entry.attempts >= entry.max_attempts:
                entry.status = "Failed"
                central.add(PlatformAuditLog(actor_subject=actor_subject, action=f"platform-outbox:failed:{entry.event_type}", target=f"{entry.target_system}:{entry.target_ref}", result="Denied", metadata_json={"outboxId": entry.id, "attempts": entry.attempts, "error": err}))
                failed += 1
            else:
                entry.status = "Pending"
                entry.next_retry_at = t_now + timedelta(seconds=min(3600, 15 * (2 ** max(0, entry.attempts - 1))))
                pending += 1
        central.commit()
    return {"processed": completed + failed + pending, "completed": completed, "failed": failed, "pending": pending, "recovered": recovered}

