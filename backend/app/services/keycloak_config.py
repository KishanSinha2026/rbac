"""Database-backed Keycloak configuration stored encrypted in central platform_settings.

Precedence:
1. Central DB row `platform_settings[key = 'keycloak_config']` (encrypted secret via AES-256-GCM / Fernet).
2. Fallback to environment settings (`KEYCLOAK_*`) only when no DB row exists.

This allows local and production deployments to manage Keycloak entirely in PostgreSQL without keeping
Keycloak URLs, realms, client IDs, or admin secrets in `.env`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.central import PlatformAuditLog, PlatformSetting


KEYCLOAK_CONFIG_KEY = "keycloak_config"


@dataclass(frozen=True)
class KeycloakConfig:
    url: str
    issuer_url: str
    realm: str
    audience: str
    ui_client_id: str
    admin_client_id: str
    admin_client_secret: str
    enabled: bool = True
    source: str = "env"

    @property
    def issuer(self) -> str:
        base = (self.issuer_url or self.url).rstrip("/")
        return f"{base}/realms/{self.realm}" if base and self.realm else ""

    @property
    def jwks_url(self) -> str:
        base = self.url.rstrip("/")
        return f"{base}/realms/{self.realm}/protocol/openid-connect/certs" if base and self.realm else ""

    @property
    def is_configured(self) -> bool:
        return bool(self.enabled and self.url and self.realm)


def _from_env() -> KeycloakConfig:
    s = get_settings()
    return KeycloakConfig(
        url=(s.keycloak_url or "").rstrip("/"),
        issuer_url=(s.keycloak_issuer_url or s.keycloak_url or "").rstrip("/"),
        realm=(s.keycloak_realm or "").strip(),
        audience=(s.keycloak_audience or "").strip(),
        ui_client_id=(s.keycloak_ui_client_id or "").strip(),
        admin_client_id=(s.keycloak_admin_client_id or "").strip(),
        admin_client_secret=s.keycloak_admin_client_secret or "",
        enabled=bool(s.keycloak_url and s.keycloak_realm),
        source="env",
    )


def _from_row(row: PlatformSetting) -> KeycloakConfig:
    from app.core.security import decrypt

    val = row.value or {}
    enc_secret = str(val.get("encryptedAdminClientSecret") or "")
    secret = ""
    if enc_secret:
        try:
            secret = decrypt(enc_secret)
        except Exception:
            secret = ""
    url = str(val.get("url") or "").rstrip("/")
    issuer_url = str(val.get("issuerUrl") or url).rstrip("/")
    return KeycloakConfig(
        url=url,
        issuer_url=issuer_url,
        realm=str(val.get("realm") or "").strip(),
        audience=str(val.get("audience") or "").strip(),
        ui_client_id=str(val.get("uiClientId") or "").strip(),
        admin_client_id=str(val.get("adminClientId") or "").strip(),
        admin_client_secret=secret,
        enabled=bool(val.get("enabled", True)),
        source="database",
    )


def resolve_keycloak_config(central: Session | None = None) -> KeycloakConfig:
    """Resolve Keycloak configuration from central PostgreSQL first, falling back to env only if unset.

    Keycloak is strictly restricted to local development (`RBAC=local`) and is always disabled in
    on-premises mode (`RBAC=on-premises`).
    """
    if get_settings().is_on_premises:
        return KeycloakConfig(
            url="",
            issuer_url="",
            realm="",
            audience="",
            ui_client_id="",
            admin_client_id="",
            admin_client_secret="",
            enabled=False,
            source="disabled-on-premises",
        )
    if central is not None:
        row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == KEYCLOAK_CONFIG_KEY))
        if row is not None:
            return _from_row(row)
        return _from_env()

    try:
        from app.core.db import CentralSession

        with CentralSession() as db:
            row = db.scalar(select(PlatformSetting).where(PlatformSetting.key == KEYCLOAK_CONFIG_KEY))
            if row is not None:
                return _from_row(row)
    except Exception:
        pass
    return _from_env()


def public_keycloak_config(central: Session | None = None) -> dict[str, Any]:
    """Return redacted Keycloak configuration (never exposes client secret)."""
    cfg = resolve_keycloak_config(central)
    return {
        "enabled": cfg.enabled,
        "source": cfg.source,
        "url": cfg.url,
        "issuerUrl": cfg.issuer_url,
        "realm": cfg.realm,
        "audience": cfg.audience,
        "uiClientId": cfg.ui_client_id,
        "adminClientId": cfg.admin_client_id,
        "hasAdminClientSecret": bool(cfg.admin_client_secret),
        "issuer": cfg.issuer,
        "jwksUrl": cfg.jwks_url,
        "configured": cfg.is_configured,
    }


def save_keycloak_config(central: Session, payload: dict[str, Any], actor_subject: str) -> dict[str, Any]:
    """Persist Keycloak settings in central PostgreSQL with AES-256-GCM encrypted admin client secret."""
    from app.core.security import encrypt

    row = central.scalar(select(PlatformSetting).where(PlatformSetting.key == KEYCLOAK_CONFIG_KEY))
    existing = dict(row.value or {}) if row is not None else {}

    new_secret = payload.get("adminClientSecret")
    if new_secret:
        encrypted_secret = encrypt(str(new_secret))
    else:
        encrypted_secret = str(existing.get("encryptedAdminClientSecret") or "")

    url = str(payload.get("url") if "url" in payload else existing.get("url") or "").strip().rstrip("/")
    issuer_url = str(payload.get("issuerUrl") if "issuerUrl" in payload else existing.get("issuerUrl") or url).strip().rstrip("/")
    value = {
        "enabled": bool(payload.get("enabled", existing.get("enabled", True))),
        "url": url,
        "issuerUrl": issuer_url,
        "realm": str(payload.get("realm") if "realm" in payload else existing.get("realm") or "").strip(),
        "audience": str(payload.get("audience") if "audience" in payload else existing.get("audience") or "").strip(),
        "uiClientId": str(payload.get("uiClientId") if "uiClientId" in payload else existing.get("uiClientId") or "").strip(),
        "adminClientId": str(payload.get("adminClientId") if "adminClientId" in payload else existing.get("adminClientId") or "").strip(),
        "encryptedAdminClientSecret": encrypted_secret,
    }

    if row is None:
        row = PlatformSetting(key=KEYCLOAK_CONFIG_KEY, value=value)
        central.add(row)
    else:
        row.value = value

    central.add(PlatformAuditLog(
        actor_subject=actor_subject,
        action="identity:keycloak-config-update",
        target=KEYCLOAK_CONFIG_KEY,
        result="Changed",
        metadata_json={
            "enabled": value["enabled"],
            "url": value["url"],
            "issuerUrl": value["issuerUrl"],
            "realm": value["realm"],
            "audience": value["audience"],
            "uiClientId": value["uiClientId"],
            "adminClientId": value["adminClientId"],
            "secretUpdated": bool(new_secret),
        },
    ))
    central.commit()
    return public_keycloak_config(central)
