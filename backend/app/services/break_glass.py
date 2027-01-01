"""Single break-glass platform administrator account outside any external IdP.

Security invariants:
- Strictly ONE break-glass account may ever be created, unlocked ONLY with a valid, unexpired,
  single-use server-issued bootstrap credential (`nx_boot_...`) when zero platform admins exist.
- Passwords are stored exclusively as salted scrypt hashes (never plaintext, never logged/audited).
- Tokens are real RS256 JWTs signed with a 2048-bit RSA keypair persisted encrypted (AES-256-GCM)
  in central `platform_settings['break_glass_signing_keys']`.
- Brute-force lockout after 5 consecutive failed login attempts (15-minute cooldown).
- Revoking/deactivating the corresponding PlatformUser immediately blocks login and existing JWTs.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
import jwt
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.central import (
    PlatformAuditLog,
    PlatformRole,
    PlatformRoleAssignment,
    PlatformSetting,
    PlatformUser,
)


BREAK_GLASS_ISSUER = "nexyom-break-glass"
BREAK_GLASS_AUDIENCE = "nexyom-access-api"
BREAK_GLASS_ADMIN_KEY = "break_glass_admin"
BREAK_GLASS_KEYS_KEY = "break_glass_signing_keys"
BOOTSTRAP_STATE_KEY = "bootstrap_admin_state"
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
TOKEN_TTL_SECONDS = 3600


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=64)
    return f"scrypt$16384$8$1${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_b64, dk_b64 = stored.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _ensure_signing_keypair(central: Session) -> tuple[str, str]:
    """Return (private_pem, public_pem), generating and persisting encrypted once if absent."""
    from app.core.security import decrypt, encrypt

    row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == BREAK_GLASS_KEYS_KEY))
    if row is not None:
        val = row.value or {}
        enc_priv = str(val.get("encryptedPrivatePem") or "")
        pub_pem = str(val.get("publicPem") or "")
        if enc_priv and pub_pem:
            return decrypt(enc_priv), pub_pem

    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    value = {"encryptedPrivatePem": encrypt(priv_pem), "publicPem": pub_pem}
    if row is None:
        central.add(PlatformSetting(key=BREAK_GLASS_KEYS_KEY, value=value))
    else:
        row.value = value
    central.flush()
    return priv_pem, pub_pem


def is_break_glass_configured(central: Session) -> bool:
    row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == BREAK_GLASS_ADMIN_KEY))
    return bool(row and (row.value or {}).get("email") and (row.value or {}).get("passwordHash"))


def _mint_break_glass_jwt(central: Session, user_subject: str, email: str, display_name: str) -> tuple[str, int]:
    priv_pem, _ = _ensure_signing_keypair(central)
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=TOKEN_TTL_SECONDS)
    settings = get_settings()
    payload = {
        "iss": BREAK_GLASS_ISSUER,
        "sub": user_subject,
        "aud": BREAK_GLASS_AUDIENCE,
        "email": email,
        "email_verified": True,
        "name": display_name,
        "preferred_username": email,
        "client_id": "nexyom-break-glass-ui",
        "jti": secrets.token_urlsafe(16),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "realm_access": {"roles": [settings.bootstrap_admin_role]},
        "break_glass": True,
    }
    token = jwt.encode(payload, priv_pem, algorithm="RS256")
    return token, TOKEN_TTL_SECONDS


def verify_break_glass_token(token: str, central: Session | None = None) -> dict[str, Any]:
    """Verify an RS256 break-glass JWT and confirm the account is still active and privileged."""
    def _verify(db: Session) -> dict[str, Any]:
        key_row = db.scalar(select(PlatformSetting).where(PlatformSetting.key == BREAK_GLASS_KEYS_KEY))
        pub_pem = str(((key_row.value if key_row else None) or {}).get("publicPem") or "")
        if not pub_pem:
            raise HTTPException(status_code=401, detail="Break-glass signing key unavailable")
        try:
            claims = jwt.decode(
                token,
                pub_pem,
                algorithms=["RS256"],
                audience=BREAK_GLASS_AUDIENCE,
                issuer=BREAK_GLASS_ISSUER,
                options={"require": ["exp", "iat", "iss", "sub", "aud"]},
                leeway=30,
            )
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired break-glass token") from exc

        bg_row = db.scalar(select(PlatformSetting).where(PlatformSetting.key == BREAK_GLASS_ADMIN_KEY))
        bg = (bg_row.value if bg_row else None) or {}
        if not bg.get("active", False) or str(bg.get("subject") or "") != str(claims.get("sub") or ""):
            raise HTTPException(status_code=401, detail="Break-glass administrator account is disabled")

        puser = db.scalar(
            select(PlatformUser).where(
                PlatformUser.issuer == BREAK_GLASS_ISSUER,
                PlatformUser.subject == str(claims["sub"]),
            )
        )
        if not puser or not puser.active:
            raise HTTPException(status_code=401, detail="Break-glass administrator account is revoked or inactive")
        has_role = db.scalar(select(PlatformRoleAssignment.id).where(PlatformRoleAssignment.user_id == puser.id))
        if not has_role:
            raise HTTPException(status_code=403, detail="Break-glass administrator role assignment missing")
        return claims

    if central is not None:
        return _verify(central)
    from app.core.db import CentralSession

    with CentralSession() as db:
        return _verify(db)


def setup_break_glass_admin(
    central: Session,
    *,
    first_name: str,
    last_name: str,
    email: str,
    password: str,
    bootstrap_token: str,
) -> dict[str, Any]:
    """Atomically initialize the single break-glass platform administrator (one-time only)."""
    now = datetime.now(timezone.utc)
    if central.bind and central.bind.dialect.name == "postgresql":
        central.execute(text("SELECT pg_advisory_xact_lock(74192836502)"))

    existing_admins = central.scalar(select(func.count()).select_from(PlatformRoleAssignment)) or 0
    state_row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == BOOTSTRAP_STATE_KEY))
    state = dict(state_row.value or {}) if state_row else {}
    if existing_admins > 0 or state.get("initialized") is True or is_break_glass_configured(central):
        central.add(PlatformAuditLog(
            actor_subject=email.strip().lower() or "unknown",
            action="platform:break-glass-setup",
            target="break_glass_admin",
            result="Denied",
            metadata_json={"reason": "already_initialized"},
        ))
        central.commit()
        raise HTTPException(status_code=403, detail="Initial platform administrator is already configured")

    provided = (bootstrap_token or "").strip()
    if not provided:
        central.add(PlatformAuditLog(
            actor_subject=email.strip().lower() or "unknown",
            action="platform:break-glass-setup",
            target="break_glass_admin",
            result="Denied",
            metadata_json={"reason": "missing_credential"},
        ))
        central.commit()
        raise HTTPException(status_code=403, detail="One-time bootstrap credential is required")

    settings = get_settings()
    consumed_hashes: set[str] = {str(h) for h in (state.get("consumedTokenHashes") or []) if h}
    provided_digest = _hash_token(provided)
    expected_hash = ""
    expires_at: datetime | None = None
    already_used = provided_digest in consumed_hashes
    if state.get("tokenHash"):
        expected_hash = str(state.get("tokenHash") or "").strip().lower()
        expires_at = _parse_iso_utc(str(state.get("expiresAt") or ""))
        already_used = already_used or bool(state.get("used"))
    elif settings.bootstrap_admin_token_hash.strip():
        expected_hash = settings.bootstrap_admin_token_hash.strip().lower()
        expires_at = _parse_iso_utc(settings.bootstrap_admin_token_expires_at)

    if not expected_hash or already_used or not expires_at or expires_at <= now or not hmac.compare_digest(provided_digest, expected_hash):
        central.add(PlatformAuditLog(
            actor_subject=email.strip().lower() or "unknown",
            action="platform:break-glass-setup",
            target="break_glass_admin",
            result="Denied",
            metadata_json={"reason": "invalid_or_expired_credential"},
        ))
        central.commit()
        raise HTTPException(status_code=403, detail="Invalid, used, or expired bootstrap credential")

    clean_email = email.strip().lower()
    clean_first = first_name.strip()
    clean_last = last_name.strip()
    display_name = " ".join(p for p in (clean_first, clean_last) if p) or clean_email
    if len(password or "") < 12:
        raise HTTPException(status_code=422, detail="Password must be at least 12 characters long")

    subject = f"break-glass-{secrets.token_hex(8)}"
    pw_hash = hash_password(password)

    bg_value = {
        "subject": subject,
        "firstName": clean_first,
        "lastName": clean_last,
        "displayName": display_name,
        "email": clean_email,
        "passwordHash": pw_hash,
        "active": True,
        "failedAttempts": 0,
        "lockedUntil": None,
        "createdAt": now.isoformat(),
    }
    central.add(PlatformSetting(key=BREAK_GLASS_ADMIN_KEY, value=bg_value))

    role_name = settings.bootstrap_admin_role
    role = central.scalar(select(PlatformRole).where(PlatformRole.name == role_name))
    if not role:
        role = PlatformRole(name=role_name, description="Platform super administrator", status="Active", type="System")
        central.add(role)
        central.flush()

    puser = PlatformUser(
        issuer=BREAK_GLASS_ISSUER,
        subject=subject,
        email=clean_email,
        display_name=display_name,
        active=True,
    )
    central.add(puser)
    central.flush()
    central.add(PlatformRoleAssignment(user_id=puser.id, role_id=role.id))

    consumed_hashes.add(provided_digest)
    state.update({
        "initialized": True,
        "used": True,
        "initializedAt": now.isoformat(),
        "initializedBySubject": subject,
        "initializedByIssuer": BREAK_GLASS_ISSUER,
        "method": "break_glass_local",
        "consumedTokenHashes": sorted(consumed_hashes),
    })
    if state_row is None:
        central.add(PlatformSetting(key=BOOTSTRAP_STATE_KEY, value=state))
    else:
        state_row.value = state

    access_token, expires_in = _mint_break_glass_jwt(central, subject, clean_email, display_name)
    central.add(PlatformAuditLog(
        actor_subject=subject,
        action="platform:break-glass-setup",
        target=puser.id,
        result="Allowed",
        metadata_json={"email": clean_email, "issuer": BREAK_GLASS_ISSUER, "method": "break_glass_local"},
    ))
    central.commit()
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "issuer": BREAK_GLASS_ISSUER,
        "user": {
            "subject": subject,
            "email": clean_email,
            "displayName": display_name,
            "firstName": clean_first,
            "lastName": clean_last,
            "platformAdmin": True,
        },
    }


def login_break_glass_admin(central: Session, *, email: str, password: str) -> dict[str, Any]:
    """Authenticate the single local break-glass platform administrator with lockout protection."""
    now = datetime.now(timezone.utc)
    clean_email = (email or "").strip().lower()
    row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == BREAK_GLASS_ADMIN_KEY))
    bg = dict(row.value or {}) if row is not None else {}
    if not row or not bg.get("email") or not bg.get("passwordHash"):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    locked_until = _parse_iso_utc(bg.get("lockedUntil"))
    if locked_until and locked_until > now:
        central.add(PlatformAuditLog(
            actor_subject=clean_email or "unknown",
            action="platform:break-glass-login",
            target="break_glass_admin",
            result="Denied",
            metadata_json={"reason": "account_locked"},
        ))
        central.commit()
        raise HTTPException(status_code=429, detail="Account temporarily locked due to failed login attempts. Try again later.")

    email_ok = hmac.compare_digest(clean_email, str(bg.get("email") or "").lower())
    pw_ok = verify_password(password or "", str(bg.get("passwordHash") or ""))
    if not (email_ok and pw_ok):
        attempts = int(bg.get("failedAttempts") or 0) + 1
        bg["failedAttempts"] = attempts
        if attempts >= MAX_FAILED_ATTEMPTS:
            bg["lockedUntil"] = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
            bg["failedAttempts"] = 0
        row.value = bg
        central.add(PlatformAuditLog(
            actor_subject=clean_email or "unknown",
            action="platform:break-glass-login",
            target="break_glass_admin",
            result="Denied",
            metadata_json={"reason": "invalid_credentials", "attempt": attempts},
        ))
        central.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if not bg.get("active", False):
        raise HTTPException(status_code=403, detail="Break-glass administrator account is disabled")

    subject = str(bg["subject"])
    puser = central.scalar(
        select(PlatformUser).where(PlatformUser.issuer == BREAK_GLASS_ISSUER, PlatformUser.subject == subject)
    )
    if not puser or not puser.active:
        raise HTTPException(status_code=403, detail="Break-glass administrator account is revoked or inactive")

    bg["failedAttempts"] = 0
    bg["lockedUntil"] = None
    bg["lastLoginAt"] = now.isoformat()
    row.value = bg

    display_name = str(bg.get("displayName") or clean_email)
    access_token, expires_in = _mint_break_glass_jwt(central, subject, clean_email, display_name)
    central.add(PlatformAuditLog(
        actor_subject=subject,
        action="platform:break-glass-login",
        target=puser.id,
        result="Allowed",
        metadata_json={"email": clean_email, "issuer": BREAK_GLASS_ISSUER},
    ))
    central.commit()
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "issuer": BREAK_GLASS_ISSUER,
        "user": {
            "subject": subject,
            "email": clean_email,
            "displayName": display_name,
            "firstName": str(bg.get("firstName") or ""),
            "lastName": str(bg.get("lastName") or ""),
            "platformAdmin": True,
        },
    }
