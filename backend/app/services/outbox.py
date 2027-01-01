"""Durable PostgreSQL-backed outbox for external IdP and webhook lifecycle operations.

Ensures local revocation/permission changes commit FIRST, cache is invalidated immediately,
and external IdP logouts / webhooks are retried idempotently with full visibility.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.tenant import AuditEvent, LifecycleOutbox, LifecycleWebhook
from app.services.keycloak import KeycloakAdminClient
from app.services.lifecycle_webhooks import _send_webhook


def _idempotency_key(event_type: str, target_system: str, target_ref: str, payload: dict) -> str:
    raw = json.dumps({"e": event_type, "s": target_system, "r": target_ref, "p": payload}, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:64]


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
        payload_json=payload,
        idempotency_key=key,
        status="Pending",
        attempts=0,
        max_attempts=max_attempts,
        next_retry_at=datetime.now(timezone.utc),
    )
    db.add(entry)
    db.flush()
    return entry


def process_outbox_entry(db: Session, entry: LifecycleOutbox, actor_subject: str = "system:outbox") -> LifecycleOutbox:
    """Attempt delivery of one outbox entry with exponential backoff and audit recording."""
    now = datetime.now(timezone.utc)
    if entry.status == "Completed":
        return entry
    entry.status = "Processing"
    entry.attempts += 1
    ok = False
    error_msg = ""
    try:
        if entry.target_system == "keycloak_logout":
            res = KeycloakAdminClient().logout_user_sessions(entry.target_ref)
            ok = bool(res.get("revoked", res.get("ok", True)))
            error_msg = str(res.get("message") or "")
        elif entry.target_system == "webhook":
            hook = db.get(LifecycleWebhook, entry.target_ref)
            if not hook or not hook.enabled:
                ok = True
                error_msg = "Webhook disabled or removed"
            else:
                ok, error_msg = _send_webhook(hook, entry.event_type, entry.payload_json or {}, max_attempts=1)
                hook.last_sent_at = now
                hook.last_status = "Success" if ok else "Failed"
                hook.last_message = error_msg
        else:
            ok = False
            error_msg = f"Unsupported outbox target_system: {entry.target_system}"
    except Exception as exc:
        ok = False
        error_msg = str(exc)[:500]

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
        entry.last_error = error_msg
        if entry.attempts >= entry.max_attempts:
            entry.status = "Failed"
            db.add(AuditEvent(
                actor=actor_subject,
                action=f"outbox:failed:{entry.event_type}",
                target=f"{entry.target_system}:{entry.target_ref}",
                result="Denied",
                source="Lifecycle Outbox",
                category="Lifecycle",
                metadata_json={"outboxId": entry.id, "attempts": entry.attempts, "error": error_msg},
            ))
        else:
            entry.status = "Pending"
            delay_seconds = min(3600, 15 * (2 ** (entry.attempts - 1)))
            entry.next_retry_at = now + timedelta(seconds=delay_seconds)
    db.flush()
    return entry


def process_pending_outbox(db: Session, *, limit: int = 50, include_failed: bool = False, actor_subject: str = "system:outbox") -> dict:
    now = datetime.now(timezone.utc)
    statuses = ["Pending", "Failed"] if include_failed else ["Pending"]
    rows = db.scalars(
        select(LifecycleOutbox)
        .where(LifecycleOutbox.status.in_(statuses))
        .order_by(LifecycleOutbox.next_retry_at.asc())
        .limit(limit)
    ).all()
    completed = failed = pending = 0
    for row in rows:
        nxt = row.next_retry_at if row.next_retry_at.tzinfo else row.next_retry_at.replace(tzinfo=timezone.utc)
        if not include_failed and nxt > now:
            continue
        process_outbox_entry(db, row, actor_subject=actor_subject)
        if row.status == "Completed":
            completed += 1
        elif row.status == "Failed":
            failed += 1
        else:
            pending += 1
    db.commit()
    return {"processed": completed + failed + pending, "completed": completed, "failed": failed, "pending": pending}
