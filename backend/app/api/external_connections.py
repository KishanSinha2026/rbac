"""Admin API routes for GitHub, Jira, Confluence, and AWS external connections."""
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.central import ExternalConnectionConfig, PlatformAuditLog
from app.services.external_connections import (
    DEFAULT_BASE_URLS,
    SUPPORTED_PROVIDERS,
    serialize_connection,
    test_provider_connection,
    validate_http_url,
)
from app.services.vault_client import decrypt_dict, encrypt_dict


router = APIRouter(tags=["External Connections"])
ProviderName = Literal["github", "jira", "confluence", "aws"]


class ConnectionUpdate(BaseModel):
    enabled: bool = False
    baseUrl: str = Field(default="", max_length=500)
    verifyTls: bool = True
    config: dict = Field(default_factory=dict)
    secrets: dict = Field(default_factory=dict)


def _get_record(central: Session, provider: str) -> ExternalConnectionConfig | None:
    return central.scalar(select(ExternalConnectionConfig).where(ExternalConnectionConfig.provider == provider))


def _clean_config_and_secrets(provider: str, body: ConnectionUpdate, existing_secrets: dict) -> tuple[str, dict, dict]:
    if provider == "github":
        base_url = validate_http_url(body.baseUrl or DEFAULT_BASE_URLS["github"], "GitHub API")
        config = {
            "organization": str(body.config.get("organization") or "").strip()[:120],
            "repository": str(body.config.get("repository") or "").strip()[:240],
        }
        secrets = {
            "accessToken": str(body.secrets.get("accessToken") or "").strip() or existing_secrets.get("accessToken", ""),
            "webhookSecret": str(body.secrets.get("webhookSecret") or "").strip() or existing_secrets.get("webhookSecret", ""),
        }
        return base_url, config, secrets

    if provider == "jira":
        base_url = validate_http_url(body.baseUrl, "Jira", allow_empty=not body.enabled)
        deployment = str(body.config.get("deploymentType") or "cloud").strip().lower()
        if deployment not in {"cloud", "server"}:
            raise ValueError("Jira deploymentType must be 'cloud' or 'server'")
        config = {
            "deploymentType": deployment,
            "email": str(body.config.get("email") or "").strip()[:240],
            "projectKey": str(body.config.get("projectKey") or "").strip().upper()[:64],
        }
        secrets = {
            "apiToken": str(body.secrets.get("apiToken") or "").strip() or existing_secrets.get("apiToken", ""),
        }
        return base_url, config, secrets

    if provider == "confluence":
        base_url = validate_http_url(body.baseUrl, "Confluence", allow_empty=not body.enabled)
        deployment = str(body.config.get("deploymentType") or "cloud").strip().lower()
        if deployment not in {"cloud", "server"}:
            raise ValueError("Confluence deploymentType must be 'cloud' or 'server'")
        config = {
            "deploymentType": deployment,
            "email": str(body.config.get("email") or "").strip()[:240],
            "spaceKey": str(body.config.get("spaceKey") or "").strip()[:64],
        }
        secrets = {
            "apiToken": str(body.secrets.get("apiToken") or "").strip() or existing_secrets.get("apiToken", ""),
        }
        return base_url, config, secrets

    if provider == "aws":
        base_url = validate_http_url(body.baseUrl, "AWS STS endpoint", allow_empty=True)
        auth_method = str(body.config.get("authMethod") or "access_key").strip().lower()
        if auth_method not in {"access_key", "assume_role"}:
            raise ValueError("AWS authMethod must be 'access_key' or 'assume_role'")
        config = {
            "authMethod": auth_method,
            "region": str(body.config.get("region") or "us-east-1").strip().lower()[:64],
            "roleArn": str(body.config.get("roleArn") or "").strip()[:240],
            "accountId": str(body.config.get("accountId") or "").strip()[:32],
        }
        secrets = {
            "accessKeyId": str(body.secrets.get("accessKeyId") or "").strip() or existing_secrets.get("accessKeyId", ""),
            "secretAccessKey": str(body.secrets.get("secretAccessKey") or "").strip() or existing_secrets.get("secretAccessKey", ""),
            "sessionToken": str(body.secrets.get("sessionToken") or "").strip() or existing_secrets.get("sessionToken", ""),
            "externalId": str(body.secrets.get("externalId") or "").strip() or existing_secrets.get("externalId", ""),
        }
        return base_url, config, secrets

    raise ValueError(f"Unsupported provider: {provider}")


@router.get("/settings/connections")
def list_connections(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    rows = {
        row.provider: row
        for row in central.scalars(select(ExternalConnectionConfig)).all()
        if row.provider in SUPPORTED_PROVIDERS
    }
    return [
        serialize_connection(provider, rows.get(provider), decrypt_dict(rows[provider].encrypted_secrets) if provider in rows else {})
        for provider in SUPPORTED_PROVIDERS
    ]


@router.get("/settings/connections/{provider}")
def get_connection(provider: ProviderName, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = _get_record(central, provider)
    return serialize_connection(provider, row, decrypt_dict(row.encrypted_secrets) if row else {})


@router.put("/settings/connections/{provider}")
def save_connection(
    provider: ProviderName,
    body: ConnectionUpdate,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    row = _get_record(central, provider)
    existing_secrets = decrypt_dict(row.encrypted_secrets) if row else {}
    try:
        base_url, config, secrets = _clean_config_and_secrets(provider, body, existing_secrets)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if row is None:
        row = ExternalConnectionConfig(provider=provider)
        central.add(row)

    row.enabled = body.enabled
    row.base_url = base_url
    row.verify_tls = body.verifyTls
    row.config_json = config
    row.encrypted_secrets = encrypt_dict(secrets) if any(secrets.values()) else None

    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="connection:configure",
        target=provider,
        result="Changed",
        metadata_json={"provider": provider, "enabled": row.enabled, "baseUrl": row.base_url, "verifyTls": row.verify_tls},
    ))
    central.commit()
    return serialize_connection(provider, row, secrets)


@router.post("/settings/connections/{provider}/test")
def test_connection(provider: ProviderName, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = _get_record(central, provider)
    if row is None:
        raise HTTPException(status_code=404, detail=f"{provider.title()} connection is not configured yet. Save settings first.")
    secrets = decrypt_dict(row.encrypted_secrets)
    result = test_provider_connection(provider, row.base_url, row.config_json or {}, secrets, row.verify_tls)
    now = datetime.now(timezone.utc)
    row.last_tested_at = now
    row.last_test_status = "Success" if result["success"] else "Failed"
    row.last_test_message = result["message"]
    row.last_test_details = result.get("details") or {}
    if provider == "aws" and result["success"] and (result.get("details") or {}).get("accountId"):
        updated_cfg = dict(row.config_json or {})
        updated_cfg["accountId"] = str(result["details"]["accountId"])
        row.config_json = updated_cfg

    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="connection:test",
        target=provider,
        result="Allowed" if result["success"] else "Denied",
        metadata_json={"provider": provider, "status": row.last_test_status, "message": row.last_test_message},
    ))
    central.commit()
    return {
        "success": result["success"],
        "message": result["message"],
        "testedAt": now,
        "status": row.last_test_status,
        "details": row.last_test_details,
        "connection": serialize_connection(provider, row, secrets),
    }


@router.delete("/settings/connections/{provider}")
def disconnect_connection(provider: ProviderName, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = _get_record(central, provider)
    if row is not None:
        central.delete(row)
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="connection:disconnect",
        target=provider,
        result="Changed",
        metadata_json={"provider": provider},
    ))
    central.commit()
    return {"disconnected": True, "provider": provider, "connection": serialize_connection(provider)}
