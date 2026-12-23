"""Lifecycle event webhook dispatcher with HMAC-SHA256 signing and safe HTTP settings."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.tenant import LifecycleWebhook
from app.services.external_connections import validate_http_url
from app.services.vault_client import decrypt_dict


def _send_webhook(hook: LifecycleWebhook, event_type: str, payload: dict) -> tuple[bool, str]:
    try:
        target = validate_http_url(hook.url, "Webhook")
    except ValueError as exc:
        return False, str(exc)

    envelope = {
        "event": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "data": payload,
    }
    body = json.dumps(envelope, separators=(",", ":"), default=str).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Nexyom-Event": event_type,
        "User-Agent": "Nexyom-Access-Webhooks/1.0",
    }
    secret = str(decrypt_dict(hook.encrypted_secret).get("signingSecret") or "")
    if secret:
        sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-Nexyom-Signature-256"] = f"sha256={sig}"

    try:
        with httpx.Client(timeout=4.0, verify=True, follow_redirects=False, trust_env=False) as client:
            resp = client.post(target, content=body, headers=headers)
        ok = 200 <= resp.status_code < 300
        return ok, f"HTTP {resp.status_code}"
    except httpx.RequestError:
        return False, "Destination unreachable"
    except Exception:
        return False, "Webhook delivery error"


def dispatch_lifecycle_event(db: Session, event_type: str, payload: dict) -> int:
    """Best-effort dispatch of lifecycle events to enabled matching webhooks without aborting caller transactions."""
    try:
        hooks = db.scalars(select(LifecycleWebhook).where(LifecycleWebhook.enabled.is_(True))).all()
    except Exception:
        return 0
    sent = 0
    now = datetime.now(timezone.utc)
    for hook in hooks:
        subscribed = hook.events or []
        if subscribed and "*" not in subscribed and event_type not in subscribed:
            continue
        ok, msg = _send_webhook(hook, event_type, payload)
        hook.last_sent_at = now
        hook.last_status = "Success" if ok else "Failed"
        hook.last_message = msg
        sent += 1
    return sent
