from datetime import datetime, timezone
import re
from typing import Any, Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.audit import redact_sensitive
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, decrypt, encrypt, require_admin
from app.models.central import AuthSecurityPolicy, IdentityProvider, PlatformAuditLog
from app.services.identity_brokering import LDAP_TYPES, OIDC_TYPES, SAML_TYPES, test_oidc_provider, test_saml_provider
from app.services.keycloak import KeycloakAdminClient
from app.services.ldap_connector import LDAPConnector


router = APIRouter(prefix="/identity", tags=["Identity & Authentication"])


PROVIDER_TEMPLATES = {
    "Keycloak": {"protocol": "OIDC", "modes": ["local", "on-premises"], "fields": ["url", "realm", "clientId", "clientSecret", "adminClientId", "adminClientSecret"]},
    "AD / LDAP / LDAPS": {"protocol": "LDAP", "modes": ["on-premises", "local"], "fields": ["url", "useSsl", "startTls", "tlsVerify", "caCertPath", "bindDn", "bindPassword", "baseDn", "userBaseDn", "groupBaseDn", "userFilter", "groupFilter", "userIdAttr", "emailAttr", "nameAttr", "groupNameAttr", "groupMemberAttr", "pageSize"]},
    "Microsoft Entra ID": {"protocol": "OIDC", "modes": ["on-premises", "local"], "fields": ["tenantId", "url", "clientId", "clientSecret", "scopes", "pkceEnabled"]},
    "Okta": {"protocol": "OIDC", "modes": ["on-premises", "local"], "fields": ["domain", "authServerId", "url", "clientId", "clientSecret", "apiToken", "scopes", "pkceEnabled"]},
    "Google Workspace": {"protocol": "OIDC", "modes": ["on-premises", "local"], "fields": ["domain", "url", "clientId", "clientSecret", "adminEmail", "scopes", "pkceEnabled"]},
    "Other OIDC": {"protocol": "OIDC", "modes": ["on-premises", "local"], "fields": ["url", "clientId", "clientSecret", "scopes", "authorizationEndpoint", "tokenEndpoint", "userinfoEndpoint", "jwksUri", "pkceEnabled"]},
    "SAML 2.0": {"protocol": "SAML", "modes": ["on-premises", "local"], "fields": ["entityId", "metadataUrl", "ssoUrl", "sloUrl", "acsUrl", "idpCert", "nameIdFormat", "signRequests", "wantAssertionsSigned"]},
}


class IdentityProviderWrite(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    type: str = Field(min_length=2, max_length=80)
    protocol: Literal["OIDC", "SAML", "LDAP"] = "OIDC"
    status: Literal["Active", "Draft", "Paused"] = "Active"
    isPrimary: bool = False
    description: str = ""
    config: dict[str, Any] = Field(default_factory=dict)


class SecurityPolicyPayload(BaseModel):
    pkceEnabled: bool = True
    pkceMethod: Literal["S256"] = "S256"
    clientCredentialsEnabled: bool = True
    mfaRequired: bool = False
    mfaMethods: list[str] = Field(default_factory=lambda: ["totp", "webauthn"])
    passwordPolicy: dict[str, Any] = Field(default_factory=lambda: {
        "minLength": 12,
        "requireUppercase": True,
        "requireLowercase": True,
        "requireDigits": True,
        "requireSpecialChars": True,
        "historyCount": 5,
        "maxAgeDays": 90,
        "lockoutThreshold": 5,
    })
    tokenPolicy: dict[str, Any] = Field(default_factory=lambda: {
        "accessTokenLifespanSeconds": 300,
        "refreshTokenLifespanSeconds": 1800,
        "idTokenLifespanSeconds": 300,
        "revokeRefreshToken": True,
        "refreshTokenMaxReuse": 0,
    })
    sessionPolicy: dict[str, Any] = Field(default_factory=lambda: {
        "idleTimeoutMinutes": 30,
        "maxLifespanMinutes": 480,
        "maxConcurrentSessions": 5,
        "rememberMe": False,
    })
    applyToKeycloak: bool = False


def _serialize_idp(row: IdentityProvider) -> dict:
    cfg = redact_sensitive(row.config or {})
    return {
        "id": row.id,
        "name": row.name,
        "alias": row.alias,
        "type": row.type,
        "protocol": row.protocol,
        "deploymentMode": row.deployment_mode,
        "status": row.status,
        "isPrimary": row.is_primary,
        "description": row.description,
        "hasSecret": bool(row.encrypted_secret),
        "hasBindPassword": bool(row.encrypted_bind_password),
        "hasApiToken": bool(row.encrypted_api_token),
        "lastTestedAt": row.last_tested_at,
        "lastTestStatus": row.last_test_status,
        "lastTestMessage": row.last_test_message,
        "config": cfg,
        "updatedAt": row.updated_at,
    }


def _env_seed_hints() -> dict:
    s = get_settings()
    return {
        "keycloak": {"url": s.keycloak_issuer_url, "realm": s.keycloak_realm, "clientId": s.keycloak_ui_client_id, "configured": bool(s.keycloak_admin_client_secret)},
        "ldap": {"url": s.ldap_url, "baseDn": s.ldap_base_dn, "bindDn": s.ldap_bind_dn, "useSsl": s.ldap_use_ssl, "configured": bool(s.ldap_url and s.ldap_base_dn)},
        "entra": {"tenantId": s.entra_tenant_id, "url": s.entra_issuer, "clientId": s.entra_client_id, "configured": bool(s.entra_client_id)},
        "okta": {"domain": s.okta_domain, "url": s.okta_issuer, "clientId": s.okta_client_id, "configured": bool(s.okta_domain and s.okta_client_id)},
        "google": {"domain": s.google_domain, "url": s.google_issuer_url, "clientId": s.google_client_id, "configured": bool(s.google_client_id)},
        "oidc": {"url": s.oidc_issuer_url, "clientId": s.oidc_client_id, "configured": bool(s.oidc_issuer_url and s.oidc_client_id)},
        "saml": {"entityId": s.saml_entity_id, "metadataUrl": s.saml_idp_metadata_url, "ssoUrl": s.saml_sso_url, "configured": bool(s.saml_entity_id or s.saml_idp_metadata_url)},
    }


@router.get("/mode")
def deployment_mode(actor: Principal = Depends(require_admin)):
    settings = get_settings()
    return {
        "rbac": settings.rbac,
        "isOnPremises": settings.is_on_premises,
        "adManagedPolicies": bool(settings.is_on_premises and settings.ldap_ad_managed_policies),
        "description": (
            "On-premises mode: configure enterprise AD/LDAP/LDAPS, Entra ID, Okta, Google Workspace, OIDC, or SAML 2.0."
            if settings.is_on_premises
            else "Local / SaaS mode: uses local Keycloak with optional external OIDC/SAML brokering."
        ),
        "providerTemplates": PROVIDER_TEMPLATES,
        "envDefaults": _env_seed_hints(),
    }


@router.get("/providers")
def list_providers(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    rows = central.scalars(select(IdentityProvider).order_by(IdentityProvider.is_primary.desc(), IdentityProvider.updated_at.desc())).all()
    return [_serialize_idp(row) for row in rows]


def _extract_secrets(config: dict) -> tuple[dict, dict[str, str]]:
    clean: dict[str, Any] = {}
    secrets: dict[str, str] = {}
    for key, value in (config or {}).items():
        lk = key.lower()
        if lk in {"clientsecret", "client_secret", "secret", "adminclientsecret"}:
            if value:
                secrets["client_secret"] = str(value)
        elif lk in {"bindpassword", "bind_password"}:
            if value:
                secrets["bind_password"] = str(value)
        elif lk in {"apitoken", "api_token"}:
            if value:
                secrets["api_token"] = str(value)
        else:
            clean[key] = value
    return clean, secrets


@router.post("/providers", status_code=201)
def create_provider(body: IdentityProviderWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    alias = re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")[:110] or "idp"
    if central.scalar(select(IdentityProvider.id).where(IdentityProvider.alias == alias)):
        raise HTTPException(status_code=409, detail="An identity provider with this name already exists")
    clean_cfg, secrets = _extract_secrets(body.config)
    settings = get_settings()
    if body.isPrimary:
        for existing in central.scalars(select(IdentityProvider).where(IdentityProvider.is_primary.is_(True))).all():
            existing.is_primary = False
    row = IdentityProvider(
        name=body.name,
        alias=alias,
        type=body.type,
        protocol=body.protocol,
        deployment_mode=settings.rbac,
        status=body.status,
        is_primary=body.isPrimary,
        description=body.description,
        config=clean_cfg,
        encrypted_secret=encrypt(secrets["client_secret"]) if "client_secret" in secrets else None,
        encrypted_bind_password=encrypt(secrets["bind_password"]) if "bind_password" in secrets else None,
        encrypted_api_token=encrypt(secrets["api_token"]) if "api_token" in secrets else None,
    )
    central.add(row)
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="idp:create",
        target=row.alias,
        result="Changed",
        metadata_json={"type": row.type, "protocol": row.protocol, "deploymentMode": row.deployment_mode},
    ))
    central.commit()
    return _serialize_idp(row)


@router.patch("/providers/{provider_id}")
def update_provider(provider_id: str, body: IdentityProviderWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.get(IdentityProvider, provider_id)
    if not row:
        raise HTTPException(status_code=404, detail="Identity provider not found")
    clean_cfg, secrets = _extract_secrets(body.config)
    if body.isPrimary:
        for existing in central.scalars(select(IdentityProvider).where(IdentityProvider.id != provider_id, IdentityProvider.is_primary.is_(True))).all():
            existing.is_primary = False
    row.name = body.name
    row.type = body.type
    row.protocol = body.protocol
    row.status = body.status
    row.is_primary = body.isPrimary
    row.description = body.description
    row.config = {**(row.config or {}), **clean_cfg}
    if "client_secret" in secrets:
        row.encrypted_secret = encrypt(secrets["client_secret"])
    if "bind_password" in secrets:
        row.encrypted_bind_password = encrypt(secrets["bind_password"])
    if "api_token" in secrets:
        row.encrypted_api_token = encrypt(secrets["api_token"])
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="idp:update", target=row.alias, result="Changed", metadata_json={"type": row.type, "protocol": row.protocol}))
    central.commit()
    return _serialize_idp(row)


@router.delete("/providers/{provider_id}")
def delete_provider(provider_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.get(IdentityProvider, provider_id)
    if not row:
        raise HTTPException(status_code=404, detail="Identity provider not found")
    alias = row.alias
    central.delete(row)
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="idp:delete", target=alias, result="Changed"))
    central.commit()
    return {"success": True}


@router.post("/providers/{provider_id}/test")
def test_provider(provider_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.get(IdentityProvider, provider_id)
    if not row:
        raise HTTPException(status_code=404, detail="Identity provider not found")
    cfg = row.config or {}
    if row.protocol == "LDAP" or row.type in LDAP_TYPES:
        bind_pwd = decrypt(row.encrypted_bind_password) if row.encrypted_bind_password else None
        result = LDAPConnector(config=cfg, bind_password=bind_pwd).test_connection()
    elif row.protocol == "SAML" or row.type in SAML_TYPES:
        result = test_saml_provider(cfg)
    elif row.type == "Keycloak":
        secret = decrypt(row.encrypted_secret) if row.encrypted_secret else None
        if secret and cfg.get("adminClientId"):
            result = KeycloakAdminClient(
                url=cfg.get("url") or get_settings().keycloak_url,
                realm=cfg.get("realm") or get_settings().keycloak_realm,
                client_id=cfg.get("adminClientId"),
                client_secret=secret,
            ).test_connection()
        else:
            result = test_oidc_provider("Keycloak", cfg)
    else:
        result = test_oidc_provider(row.type, cfg)

    row.last_tested_at = datetime.now(timezone.utc)
    row.last_test_status = "Success" if result.get("success") else "Failed"
    row.last_test_message = str(result.get("message") or "")
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="idp:test",
        target=row.alias,
        result="Allowed" if result.get("success") else "Denied",
        metadata_json={"protocol": row.protocol, "message": row.last_test_message},
    ))
    central.commit()
    return {**result, "testedAt": row.last_tested_at}


@router.get("/security-policies")
def get_security_policies(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    settings = get_settings()
    row = central.scalar(select(AuthSecurityPolicy).where(AuthSecurityPolicy.key == "default"))
    ad_managed = bool(settings.is_on_premises and settings.ldap_ad_managed_policies)
    defaults = SecurityPolicyPayload().model_dump(exclude={"applyToKeycloak"})
    keycloak_live = None
    if not settings.is_on_premises and settings.keycloak_admin_client_secret:
        try:
            keycloak_live = KeycloakAdminClient().get_realm_security_policies()
        except HTTPException:
            keycloak_live = None
    return {
        "deploymentMode": settings.rbac,
        "adManaged": ad_managed,
        "adManagedNotice": (
            "Password complexity, lockout, and MFA policies are enforced by Active Directory Domain Services and are read-only in Nexyom."
            if ad_managed else None
        ),
        "policy": row.policy_json if row else defaults,
        "keycloakLive": keycloak_live,
        "lastSyncedAt": row.last_synced_at if row else None,
        "lastSyncStatus": row.last_sync_status if row else None,
        "lastSyncMessage": row.last_sync_message if row else None,
    }


@router.put("/security-policies")
def update_security_policies(body: SecurityPolicyPayload, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    settings = get_settings()
    ad_managed = bool(settings.is_on_premises and settings.ldap_ad_managed_policies)
    row = central.scalar(select(AuthSecurityPolicy).where(AuthSecurityPolicy.key == "default"))
    if not row:
        row = AuthSecurityPolicy(key="default", deployment_mode=settings.rbac, ad_managed=ad_managed)
        central.add(row)

    new_policy = body.model_dump(exclude={"applyToKeycloak"})
    if ad_managed and row.policy_json:
        # Respect enterprise AD-managed security policies: never overwrite password/MFA rules.
        new_policy["passwordPolicy"] = row.policy_json.get("passwordPolicy", new_policy["passwordPolicy"])
        new_policy["mfaRequired"] = row.policy_json.get("mfaRequired", new_policy["mfaRequired"])

    row.deployment_mode = settings.rbac
    row.ad_managed = ad_managed
    row.policy_json = new_policy

    if body.applyToKeycloak and not settings.is_on_premises:
        pw = new_policy["passwordPolicy"]
        parts = []
        if pw.get("minLength"):
            parts.append(f"length({int(pw['minLength'])})")
        if pw.get("requireUppercase"):
            parts.append("upperCase(1)")
        if pw.get("requireLowercase"):
            parts.append("lowerCase(1)")
        if pw.get("requireDigits"):
            parts.append("digits(1)")
        if pw.get("requireSpecialChars"):
            parts.append("specialChars(1)")
        if pw.get("historyCount"):
            parts.append(f"passwordHistory({int(pw['historyCount'])})")
        kc_payload = {
            "passwordPolicy": " and ".join(parts),
            "bruteForceProtected": True,
            "accessTokenLifespan": int(new_policy["tokenPolicy"].get("accessTokenLifespanSeconds", 300)),
            "ssoSessionIdleTimeout": int(new_policy["sessionPolicy"].get("idleTimeoutMinutes", 30)) * 60,
            "ssoSessionMaxLifespan": int(new_policy["sessionPolicy"].get("maxLifespanMinutes", 480)) * 60,
            "revokeRefreshToken": bool(new_policy["tokenPolicy"].get("revokeRefreshToken", True)),
            "refreshTokenMaxReuse": int(new_policy["tokenPolicy"].get("refreshTokenMaxReuse", 0)),
            "rememberMe": bool(new_policy["sessionPolicy"].get("rememberMe", False)),
        }
        try:
            KeycloakAdminClient().update_realm_security_policies(kc_payload)
            row.last_synced_at = datetime.now(timezone.utc)
            row.last_sync_status = "Success"
            row.last_sync_message = "Applied supported policies to Keycloak realm"
        except HTTPException as exc:
            row.last_sync_status = "Failed"
            row.last_sync_message = str(exc.detail)

    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="security-policy:update",
        target="default",
        result="Changed",
        metadata_json={"adManaged": ad_managed, "applyToKeycloak": body.applyToKeycloak},
    ))
    central.commit()
    return {
        "policy": row.policy_json,
        "adManaged": row.ad_managed,
        "lastSyncedAt": row.last_synced_at,
        "lastSyncStatus": row.last_sync_status,
        "lastSyncMessage": row.last_sync_message,
    }
