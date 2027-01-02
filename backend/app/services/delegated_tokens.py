"""Short-lived signed delegated/exchanged tokens derived from FERNET_KEY (no hardcoded secrets)."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.tenant import RevokedToken


def _signing_key() -> bytes:
    settings = get_settings()
    if not settings.fernet_key:
        raise RuntimeError("A unique FERNET_KEY is required for delegated token signing")
    return hashlib.sha256(f"nexyom-delegated-jwt-v1:{settings.fernet_key}".encode("utf-8")).digest()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def mint_delegated_token(
    *,
    subject: str,
    audience: str,
    scopes: list[str],
    actor_subject: str | None = None,
    tenant_key: str | None = None,
    application_id: str | None = None,
    ttl_seconds: int = 300,
    max_exp: int | None = None,
    token_type: str = "exchanged-access-token",
    origin_issuer: str | None = None,
    origin_provider_alias: str | None = None,
    origin_external_id: str | None = None,
    origin_tenant_id: str | None = None,
    extra_claims: dict | None = None,
) -> tuple[str, dict]:
    """Mint a short-lived HS256-signed Nexyom delegated/exchanged token."""
    ttl = max(1, min(int(ttl_seconds), 3600))
    now = datetime.now(timezone.utc)
    now_ts = int(now.timestamp())
    exp_ts = now_ts + ttl
    if max_exp is not None:
        exp_ts = min(exp_ts, int(max_exp))
        if exp_ts <= now_ts:
            raise ValueError("Source token has expired")
    jti = secrets.token_urlsafe(18)
    header = {"alg": "HS256", "typ": "JWT"}
    reserved = {
        "iss", "sub", "aud", "jti", "iat", "exp", "application_id", "token_use",
        "origin_iss", "origin_provider_alias", "origin_external_id", "origin_tenant_id",
    }
    payload: dict = {
        "iss": "nexyom-access",
        "sub": subject,
        "aud": audience,
        "scope": " ".join(dict.fromkeys(s for s in scopes if s)),
        "jti": jti,
        "iat": now_ts,
        "exp": exp_ts,
        "token_use": token_type,
    }
    if application_id:
        payload["application_id"] = str(application_id)
    if actor_subject and actor_subject != subject:
        payload["act"] = {"sub": actor_subject}
    if tenant_key:
        payload["tenant_id"] = tenant_key
    if origin_issuer:
        payload["origin_iss"] = str(origin_issuer).strip().rstrip("/")
    if origin_provider_alias:
        payload["origin_provider_alias"] = str(origin_provider_alias).strip()
    if origin_external_id:
        payload["origin_external_id"] = str(origin_external_id).strip()
    if origin_tenant_id:
        payload["origin_tenant_id"] = str(origin_tenant_id).strip()
    if extra_claims:
        for k, v in extra_claims.items():
            if k not in reserved:
                payload[k] = v

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(_signing_key(), signing_input, hashlib.sha256).digest()
    token = f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"
    return token, payload


def verify_delegated_token(
    token: str,
    db: Session | None = None,
    expected_audience: str | None = None,
    expected_application_id: str | None = None,
) -> dict:
    """Verify signature, expiration, audience, application binding, and revocation status of a Nexyom delegated token."""
    parts = token.split(".")
    if len(parts) != 3:
        return {"active": False, "reason": "Malformed token"}
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = _b64url_encode(hmac.new(_signing_key(), signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        return {"active": False, "reason": "Invalid signature"}
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        return {"active": False, "reason": "Invalid token payload"}
    if payload.get("iss") != "nexyom-access":
        return {"active": False, "reason": "Untrusted issuer"}
    now_ts = int(datetime.now(timezone.utc).timestamp())
    if int(payload.get("exp") or 0) <= now_ts:
        return {"active": False, "reason": "Token expired"}
    if expected_audience and payload.get("aud") != expected_audience:
        return {"active": False, "reason": "Audience mismatch"}
    if expected_application_id:
        tok_app = str(payload.get("application_id") or "").strip()
        if not tok_app or tok_app != str(expected_application_id).strip():
            return {"active": False, "reason": "Application mismatch"}
    jti = str(payload.get("jti") or "")
    if db is not None and jti:
        revoked = db.scalar(select(RevokedToken.id).where(RevokedToken.jti == jti))
        if revoked:
            return {"active": False, "reason": "Token has been revoked"}
    return {"active": True, **payload}
