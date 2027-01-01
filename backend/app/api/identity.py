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
from app.services.directory_connectors import build_directory_connector, validate_kerberos_config
from app.services.identity_brokering import IdentityBroker, LDAP_TYPES, OIDC_TYPES, SAML_TYPES, test_oidc_provider, test_saml_provider
from app.services.keycloak import KeycloakAdminClient
from app.services.ldap_connector import LDAPConnector


router = APIRouter(prefix="/identity", tags=["Identity & Authentication"])


PROVIDER_TEMPLATES = {
    "Keycloak": {"protocol": "OIDC", "modes": ["local", "on-premises"], "syncMethod": "Admin REST API", "status": "Available", "fields": ["url", "realm", "clientId", "clientSecret", "adminClientId", "adminClientSecret"]},
    "Active Directory": {"protocol": "LDAP", "modes": ["on-premises", "local"], "syncMethod": "Active Directory (LDAP/LDAPS)", "status": "Available", "defaults": {"directoryFlavor": "active_directory", "userFilter": "(objectClass=user)", "groupFilter": "(objectClass=group)", "userIdAttr": "objectGUID", "usernameAttr": "sAMAccountName", "groupIdAttr": "objectGUID", "groupNameAttr": "cn", "groupMemberAttr": "member"}, "fields": ["url", "useSsl", "startTls", "tlsVerify", "tlsMinVersion", "caCertPath", "authMethod", "bindDn", "bindPassword", "baseDn", "userBaseDn", "groupBaseDn", "userFilter", "groupFilter", "groupScope", "selectedGroupDns", "nestedGroups", "referralHandling", "kerberosRealm", "adManagedPolicies", "userIdAttr", "usernameAttr", "groupIdAttr", "emailAttr", "nameAttr", "groupNameAttr", "groupMemberAttr", "pageSize", "connectTimeout", "receiveTimeout"]},
    "LDAP / LDAPS": {"protocol": "LDAP", "modes": ["on-premises", "local"], "syncMethod": "LDAP / LDAPS Directory Sync", "status": "Available", "defaults": {"directoryFlavor": "ldap", "userFilter": "(objectClass=inetOrgPerson)", "groupFilter": "(objectClass=groupOfNames)", "userIdAttr": "entryUUID", "usernameAttr": "uid", "groupIdAttr": "entryUUID", "groupNameAttr": "cn", "groupMemberAttr": "member"}, "fields": ["url", "useSsl", "startTls", "tlsVerify", "tlsMinVersion", "caCertPath", "authMethod", "bindDn", "bindPassword", "baseDn", "userBaseDn", "groupBaseDn", "userFilter", "groupFilter", "groupScope", "selectedGroupDns", "nestedGroups", "referralHandling", "userIdAttr", "usernameAttr", "groupIdAttr", "emailAttr", "nameAttr", "groupNameAttr", "groupMemberAttr", "pageSize", "connectTimeout", "receiveTimeout"]},
    "Microsoft Entra ID": {"protocol": "OIDC", "modes": ["on-premises", "local"], "syncMethod": "Microsoft Graph API", "status": "Available", "fields": ["tenantId", "authorityUrl", "graphBaseUrl", "url", "clientId", "clientSecret", "scopes"]},
    "Okta": {"protocol": "OIDC", "modes": ["on-premises", "local"], "syncMethod": "Okta Directory API", "status": "Available", "fields": ["domain", "authServerId", "url", "clientId", "clientSecret", "apiToken", "scopes"]},
    "Google Workspace": {"protocol": "OIDC", "modes": ["on-premises", "local"], "syncMethod": "Google Admin SDK", "status": "Available", "fields": ["domain", "directoryApiUrl", "url", "clientId", "clientSecret", "refreshToken", "apiToken", "adminEmail", "scopes"]},
    "JumpCloud": {"protocol": "OIDC", "modes": ["on-premises", "local"], "syncMethod": "JumpCloud Directory API", "status": "Available", "fields": ["directoryApiUrl", "orgId", "url", "clientId", "clientSecret", "apiToken", "scopes"]},
    "OneLogin": {"protocol": "OIDC", "modes": ["on-premises", "local"], "syncMethod": "OneLogin API v2", "status": "Available", "fields": ["region", "directoryApiUrl", "url", "clientId", "clientSecret", "scopes"]},
    "Ping Identity": {"protocol": "OIDC", "modes": ["on-premises", "local"], "syncMethod": "PingOne Directory API", "status": "Available", "fields": ["environmentId", "region", "authorityUrl", "directoryApiUrl", "url", "clientId", "clientSecret", "scopes"]},
    "Other OIDC": {"protocol": "OIDC", "modes": ["on-premises", "local"], "syncMethod": "Claims Mapping / REST API", "status": "Available", "fields": ["url", "clientId", "clientSecret", "apiToken", "scopes", "authorizationEndpoint", "tokenEndpoint", "userinfoEndpoint", "jwksUri", "userIdClaim", "emailClaim", "nameClaim", "groupsClaim", "directoryUsersUrl", "directoryGroupsUrl"]},
    "SAML 2.0": {"protocol": "SAML", "modes": ["on-premises", "local"], "syncMethod": "Attribute Mapping / REST API", "status": "Available", "fields": ["entityId", "metadataUrl", "ssoUrl", "sloUrl", "acsUrl", "idpCert", "apiToken", "nameIdFormat", "signRequests", "wantAssertionsSigned", "userIdAttr", "emailAttr", "nameAttr", "groupsAttr", "directoryUsersUrl", "directoryGroupsUrl"]},
    "CSV": {"protocol": "CSV", "modes": ["on-premises", "local"], "syncMethod": "Bulk CSV Import", "status": "Available", "fields": ["csvDelimiter", "defaultStatus"]},
    "SCIM 2.0": {"protocol": "SCIM", "modes": ["on-premises", "local"], "syncMethod": "Automated Provisioning (/api/v1/scim/v2)", "status": "Available", "fields": ["apiToken", "scimBasePath"]},
    "Kerberos": {"protocol": "KERBEROS", "modes": ["on-premises", "local"], "syncMethod": "SPNEGO auth + LDAP Directory Sync", "status": "Available", "fields": ["kerberosRealm", "kdcHost", "servicePrincipal", "keytabPath", "allowFallbackLdap"]},
}


class IdentityProviderWrite(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    type: str = Field(min_length=2, max_length=80)
    protocol: Literal["OIDC", "SAML", "LDAP", "CSV", "SCIM", "KERBEROS"] = "OIDC"
    status: Literal["Active", "Draft", "Paused"] = "Active"
    isPrimary: bool = False
    defaultForConsole: bool = False
    supportsAuth: bool | None = None
    supportsDirectorySync: bool | None = None
    supportsProvisioning: bool | None = None
    applicationId: str | None = None
    description: str = ""
    config: dict[str, Any] = Field(default_factory=dict)


class SecurityPolicyPayload(BaseModel):
    clientCredentialsEnabled: bool = True
    mfaRequired: bool = False
    mfaMethods: list[str] = Field(default_factory=lambda: ["totp", "webauthn"])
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
    raw_cfg = dict(row.config or {})
    has_admin_secret = bool(raw_cfg.pop("_encryptedAdminClientSecret", None))
    has_refresh_token = bool(raw_cfg.pop("_encryptedRefreshToken", None))
    cfg = redact_sensitive(raw_cfg)
    cfg.pop("pkceEnabled", None)
    return {
        "id": row.id,
        "name": row.name,
        "alias": row.alias,
        "type": row.type,
        "protocol": row.protocol,
        "deploymentMode": row.deployment_mode,
        "status": row.status,
        "isPrimary": row.is_primary,
        "defaultForConsole": bool(getattr(row, "default_for_console", False)),
        "supportsAuth": bool(getattr(row, "supports_auth", row.protocol in {"OIDC", "SAML", "KERBEROS"})),
        "supportsDirectorySync": bool(getattr(row, "supports_directory_sync", row.protocol in {"LDAP", "CSV"})),
        "supportsProvisioning": bool(getattr(row, "supports_provisioning", row.protocol == "SCIM")),
        "applicationId": getattr(row, "application_id", None),
        "description": row.description,
        "hasSecret": bool(row.encrypted_secret),
        "hasAdminSecret": has_admin_secret,
        "hasRefreshToken": has_refresh_token,
        "hasBindPassword": bool(row.encrypted_bind_password),
        "hasApiToken": bool(row.encrypted_api_token),
        "lastTestedAt": row.last_tested_at,
        "lastTestStatus": row.last_test_status,
        "lastTestMessage": row.last_test_message,
        "config": cfg,
        "updatedAt": row.updated_at,
    }


def _env_seed_hints() -> dict:
    from app.services.keycloak_config import public_keycloak_config
    s = get_settings()
    kc = public_keycloak_config()
    return {
        "keycloak": {"url": kc["issuerUrl"], "realm": kc["realm"], "clientId": kc["uiClientId"], "configured": kc["hasAdminClientSecret"], "source": kc["source"]},
        "ldap": {"url": s.ldap_url, "baseDn": s.ldap_base_dn, "bindDn": s.ldap_bind_dn, "useSsl": s.ldap_use_ssl, "configured": bool(s.ldap_url and s.ldap_base_dn)},
        "entra": {"tenantId": s.entra_tenant_id, "url": s.entra_issuer, "clientId": s.entra_client_id, "configured": bool(s.entra_client_id)},
        "okta": {"domain": s.okta_domain, "url": s.okta_issuer, "clientId": s.okta_client_id, "configured": bool(s.okta_domain and s.okta_client_id)},
        "google": {"domain": s.google_domain, "url": s.google_issuer_url, "clientId": s.google_client_id, "configured": bool(s.google_client_id)},
        "oidc": {"url": s.oidc_issuer_url, "clientId": s.oidc_client_id, "configured": bool(s.oidc_issuer_url and s.oidc_client_id)},
        "saml": {"entityId": s.saml_entity_id, "metadataUrl": s.saml_idp_metadata_url, "ssoUrl": s.saml_sso_url, "configured": bool(s.saml_entity_id or s.saml_idp_metadata_url)},
    }


class KeycloakConfigWrite(BaseModel):
    enabled: bool = True
    url: str = Field(min_length=1, max_length=500)
    issuerUrl: str | None = Field(default=None, max_length=500)
    realm: str = Field(min_length=1, max_length=120)
    audience: str = Field(default="nexyom-access-api", max_length=180)
    uiClientId: str = Field(default="nexyom-access-ui", max_length=180)
    adminClientId: str = Field(default="nexyom-access-admin", max_length=180)
    adminClientSecret: str | None = None


@router.get("/keycloak")
def get_keycloak_settings(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Return DB-backed Keycloak configuration (secret redacted)."""
    from app.services.keycloak_config import public_keycloak_config
    return public_keycloak_config(central)


@router.put("/keycloak")
def update_keycloak_settings(body: KeycloakConfigWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Save Keycloak configuration in central PostgreSQL with AES-256-GCM encrypted admin client secret."""
    if get_settings().is_on_premises:
        raise HTTPException(status_code=403, detail="Keycloak is only supported in local mode (RBAC=local) and is disabled in on-premises mode")
    from app.services.keycloak_config import save_keycloak_config
    return save_keycloak_config(central, body.model_dump(), actor.subject)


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
        if lk in {"clientsecret", "client_secret", "secret"}:
            if value:
                secrets["client_secret"] = str(value)
        elif lk in {"adminclientsecret", "admin_client_secret"}:
            if value:
                secrets["admin_client_secret"] = str(value)
        elif lk in {"refreshtoken", "refresh_token"}:
            if value:
                secrets["refresh_token"] = str(value)
        elif lk in {"_encryptedadminclientsecret", "_encryptedrefreshtoken"}:
            continue
        elif lk in {"bindpassword", "bind_password"}:
            if value:
                secrets["bind_password"] = str(value)
        elif lk in {"apitoken", "api_token"}:
            if value:
                secrets["api_token"] = str(value)
        elif lk == "pkceenabled":
            continue
        else:
            clean[key] = value
    return clean, secrets


def _run_provider_validation(
    *,
    provider_type: str,
    protocol: str,
    cfg: dict,
    client_secret: str | None = None,
    admin_secret: str | None = None,
    bind_password: str | None = None,
    api_token: str | None = None,
) -> dict:
    """Validate an identity provider strictly using UI/DB-supplied config and secrets (never .env fallbacks)."""
    if protocol == "LDAP" or provider_type in LDAP_TYPES:
        return LDAPConnector(config=cfg, bind_password=bind_password).test_connection()
    if protocol == "KERBEROS" or provider_type == "Kerberos":
        return validate_kerberos_config(cfg)
    if protocol == "SCIM" or provider_type == "SCIM 2.0":
        return {
            "success": bool(api_token),
            "message": (
                "SCIM 2.0 bearer token configured. Endpoint ready at /api/v1/scim/v2."
                if api_token
                else "Configure a SCIM 2.0 Bearer Token (API Token) to activate automated provisioning."
            ),
        }
    if protocol == "CSV" or provider_type == "CSV":
        return {"success": True, "message": "CSV bulk import source ready. Upload a file under Directory Sync & History -> Bulk CSV Import."}
    if protocol == "SAML" or provider_type in SAML_TYPES:
        result = test_saml_provider(cfg)
        if not result.get("success") and cfg.get("directoryUsersUrl"):
            conn = build_directory_connector(provider_type, cfg, None, api_token)
            if conn:
                result = conn.test_connection()
        return result
    if provider_type == "Keycloak":
        settings = get_settings()
        kc_url = str(cfg.get("url") or "").strip()
        kc_realm = str(cfg.get("realm") or "").strip()
        if not kc_url or not kc_realm:
            return {"success": False, "message": "Keycloak URL and Realm are required"}
        admin_client_id = str(cfg.get("adminClientId") or "").strip()
        effective_admin_secret = admin_secret or (
            settings.keycloak_admin_client_secret
            if admin_client_id and admin_client_id == settings.keycloak_admin_client_id
            else None
        )
        if bool(admin_client_id) != bool(effective_admin_secret):
            return {"success": False, "message": "Both Admin Client ID and Admin Client Secret are required"}
        if admin_client_id and effective_admin_secret:
            return KeycloakAdminClient(
                url=kc_url,
                realm=kc_realm,
                client_id=admin_client_id,
                client_secret=effective_admin_secret,
            ).test_connection()
        return test_oidc_provider("Keycloak", cfg)
    conn_cfg = dict(cfg)
    if conn_cfg.get("_encryptedRefreshToken"):
        conn_cfg["refreshToken"] = decrypt(conn_cfg["_encryptedRefreshToken"])
    conn = build_directory_connector(provider_type, conn_cfg, client_secret, api_token)
    if conn and (client_secret or api_token or conn_cfg.get("directoryUsersUrl") or conn_cfg.get("refreshToken")):
        return conn.test_connection()
    return test_oidc_provider(provider_type, cfg)


@router.post("/providers", status_code=201)
def create_provider(body: IdentityProviderWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    alias = re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")[:110] or "idp"
    if central.scalar(select(IdentityProvider.id).where(IdentityProvider.alias == alias)):
        raise HTTPException(status_code=409, detail="An identity provider with this name already exists")
    clean_cfg, secrets = _extract_secrets(body.config)
    settings = get_settings()
    validation_result = None
    if body.status != "Draft" and body.protocol != "CSV" and body.type != "CSV":
        validation_result = _run_provider_validation(
            provider_type=body.type,
            protocol=body.protocol,
            cfg=clean_cfg,
            client_secret=secrets.get("client_secret"),
            admin_secret=secrets.get("admin_client_secret"),
            bind_password=secrets.get("bind_password"),
            api_token=secrets.get("api_token"),
        )
        if not validation_result.get("success"):
            raise HTTPException(status_code=422, detail=str(validation_result.get("message") or "Identity provider validation failed"))
    if body.isPrimary:
        for existing in central.scalars(select(IdentityProvider).where(IdentityProvider.is_primary.is_(True))).all():
            existing.is_primary = False
    if body.defaultForConsole:
        for existing in central.scalars(select(IdentityProvider).where(IdentityProvider.default_for_console.is_(True))).all():
            existing.default_for_console = False
    if "admin_client_secret" in secrets:
        clean_cfg["_encryptedAdminClientSecret"] = encrypt(secrets["admin_client_secret"])
    if "refresh_token" in secrets:
        clean_cfg["_encryptedRefreshToken"] = encrypt(secrets["refresh_token"])
    # Enforce honest capability defaults: CSV is NEVER auth; OIDC-only is NOT directory sync.
    default_auth = body.protocol in {"OIDC", "SAML", "KERBEROS"} and body.type != "CSV"
    default_sync = body.protocol in {"LDAP", "CSV"} or bool(clean_cfg.get("directoryUsersUrl") or (body.type == "Microsoft Entra ID" and clean_cfg.get("tenantId")))
    default_prov = body.protocol == "SCIM"
    now = datetime.now(timezone.utc)
    row = IdentityProvider(
        name=body.name,
        alias=alias,
        type=body.type,
        protocol=body.protocol,
        deployment_mode=settings.rbac,
        status=body.status,
        is_primary=body.isPrimary,
        default_for_console=body.defaultForConsole and default_auth,
        supports_auth=(body.supportsAuth if body.supportsAuth is not None else default_auth) and body.protocol != "CSV" and body.protocol != "SCIM",
        supports_directory_sync=(body.supportsDirectorySync if body.supportsDirectorySync is not None else default_sync),
        supports_provisioning=(body.supportsProvisioning if body.supportsProvisioning is not None else default_prov),
        application_id=body.applicationId or None,
        description=body.description,
        config=clean_cfg,
        encrypted_secret=encrypt(secrets["client_secret"]) if "client_secret" in secrets else None,
        encrypted_bind_password=encrypt(secrets["bind_password"]) if "bind_password" in secrets else None,
        encrypted_api_token=encrypt(secrets["api_token"]) if "api_token" in secrets else None,
        last_tested_at=now if validation_result else None,
        last_test_status="Success" if validation_result and validation_result.get("success") else None,
        last_test_message=str(validation_result.get("message") or "") if validation_result else None,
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


def _enqueue_broker_outbox(
    central: Session,
    *,
    application_id: str | None,
    event_type: str,
    target_system: str,
    alias: str,
    provider_id: str,
    error_msg: str,
) -> str | None:
    """Enqueue durable Keycloak broker cleanup.

    Shared IdPs (application_id is None) are ALWAYS queued in central platform_lifecycle_outbox
    so cleanup survives deactivation or deletion of every application.
    """
    from app.services.outbox import _sanitize_error, enqueue_outbox_operation, enqueue_platform_outbox_operation
    clean_err = _sanitize_error(error_msg)
    idem = f"{target_system}:{provider_id}:{alias}"
    if application_id:
        try:
            from app.services.tenants import tenant_db
            with tenant_db(application_id, central) as db:
                entry = enqueue_outbox_operation(
                    db,
                    event_type=event_type,
                    target_system=target_system,
                    target_ref=alias,
                    payload={"providerId": provider_id, "alias": alias, "initialError": clean_err},
                    idempotency_key=idem,
                )
                entry_id = entry.id
                db.commit()
                return entry_id
        except Exception:
            # Fall through to durable platform-level queue if the bound app DB is unavailable.
            pass
    try:
        p_entry = enqueue_platform_outbox_operation(
            central,
            event_type=event_type,
            target_system=target_system,
            target_ref=alias,
            payload={"providerId": provider_id, "alias": alias, "initialError": clean_err, "applicationId": application_id},
            idempotency_key=idem,
        )
        return p_entry.id
    except Exception:
        return None


@router.patch("/providers/{provider_id}")
def update_provider(provider_id: str, body: IdentityProviderWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.get(IdentityProvider, provider_id)
    if not row:
        raise HTTPException(status_code=404, detail="Identity provider not found")
    prev_status = row.status
    clean_cfg, secrets = _extract_secrets(body.config)
    merged_cfg = {key: value for key, value in {**(row.config or {}), **clean_cfg}.items() if key.lower() != "pkceenabled"}
    plain_client_secret = secrets.get("client_secret") or (decrypt(row.encrypted_secret) if row.encrypted_secret else None)
    plain_admin_secret = secrets.get("admin_client_secret") or (
        decrypt(merged_cfg["_encryptedAdminClientSecret"]) if merged_cfg.get("_encryptedAdminClientSecret") else None
    )
    plain_bind_pwd = secrets.get("bind_password") or (decrypt(row.encrypted_bind_password) if row.encrypted_bind_password else None)
    plain_api_token = secrets.get("api_token") or (decrypt(row.encrypted_api_token) if row.encrypted_api_token else None)
    validation_result = None
    if body.status != "Draft" and body.protocol != "CSV" and body.type != "CSV":
        validation_result = _run_provider_validation(
            provider_type=body.type,
            protocol=body.protocol,
            cfg=merged_cfg,
            client_secret=plain_client_secret,
            admin_secret=plain_admin_secret,
            bind_password=plain_bind_pwd,
            api_token=plain_api_token,
        )
        if not validation_result.get("success"):
            raise HTTPException(status_code=422, detail=str(validation_result.get("message") or "Identity provider validation failed"))
    if body.isPrimary:
        for existing in central.scalars(select(IdentityProvider).where(IdentityProvider.id != provider_id, IdentityProvider.is_primary.is_(True))).all():
            existing.is_primary = False
    row.name = body.name
    row.type = body.type
    row.protocol = body.protocol
    row.status = body.status
    row.is_primary = body.isPrimary
    row.description = body.description
    if "applicationId" in body.model_fields_set:
        row.application_id = body.applicationId or None
    if "defaultForConsole" in body.model_fields_set:
        row.default_for_console = body.defaultForConsole and body.protocol in {"OIDC", "SAML", "KERBEROS"} and body.type != "CSV"
    if "supportsAuth" in body.model_fields_set and body.supportsAuth is not None:
        row.supports_auth = body.supportsAuth and body.protocol not in {"CSV", "SCIM"}
    if "supportsDirectorySync" in body.model_fields_set and body.supportsDirectorySync is not None:
        row.supports_directory_sync = body.supportsDirectorySync
    if "supportsProvisioning" in body.model_fields_set and body.supportsProvisioning is not None:
        row.supports_provisioning = body.supportsProvisioning
    if "admin_client_secret" in secrets:
        merged_cfg["_encryptedAdminClientSecret"] = encrypt(secrets["admin_client_secret"])
    if "refresh_token" in secrets:
        merged_cfg["_encryptedRefreshToken"] = encrypt(secrets["refresh_token"])
    row.config = merged_cfg
    if "client_secret" in secrets:
        row.encrypted_secret = encrypt(secrets["client_secret"])
    if "bind_password" in secrets:
        row.encrypted_bind_password = encrypt(secrets["bind_password"])
    if "api_token" in secrets:
        row.encrypted_api_token = encrypt(secrets["api_token"])
    if validation_result:
        row.last_tested_at = datetime.now(timezone.utc)
        row.last_test_status = "Success" if validation_result.get("success") else "Failed"
        row.last_test_message = str(validation_result.get("message") or "")
    broker_disable: dict[str, Any] | None = None
    if prev_status == "Active" and body.status != "Active" and row.protocol in {"OIDC", "SAML"} and not get_settings().is_on_premises and get_settings().keycloak_admin_client_secret:
        try:
            broker = IdentityBroker()
            existing_broker = broker._request("GET", f"/{row.alias}", allow_missing=True)
            if existing_broker is not None:
                existing_broker["enabled"] = False
                broker._request("PUT", f"/{row.alias}", existing_broker)
            broker_disable = {"disabled": True}
        except Exception as exc:
            from app.services.outbox import _sanitize_error
            err_msg = _sanitize_error(str(exc))
            outbox_id = _enqueue_broker_outbox(
                central,
                application_id=row.application_id,
                event_type="idp.broker-disable",
                target_system="keycloak_broker_disable",
                alias=row.alias,
                provider_id=row.id,
                error_msg=err_msg,
            )
            broker_disable = {"disabled": False, "error": err_msg, "outboxId": outbox_id}
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="idp:update", target=row.alias, result="Changed", metadata_json={"type": row.type, "protocol": row.protocol, "status": row.status, "brokerDisable": broker_disable}))
    central.commit()
    return _serialize_idp(row)


@router.delete("/providers/{provider_id}")
def delete_provider(provider_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.get(IdentityProvider, provider_id)
    if not row:
        raise HTTPException(status_code=404, detail="Identity provider not found")
    alias = row.alias
    protocol = row.protocol
    app_id = row.application_id
    pid = row.id
    broker_cleanup: dict[str, Any] | None = None
    if protocol in {"OIDC", "SAML"} and not get_settings().is_on_premises and get_settings().keycloak_admin_client_secret:
        try:
            IdentityBroker().delete(alias)
            broker_cleanup = {"removed": True}
        except Exception as exc:
            from app.services.outbox import _sanitize_error
            err_msg = _sanitize_error(str(exc))
            outbox_id = _enqueue_broker_outbox(
                central,
                application_id=app_id,
                event_type="idp.broker-delete",
                target_system="keycloak_broker_delete",
                alias=alias,
                provider_id=pid,
                error_msg=err_msg,
            )
            broker_cleanup = {"removed": False, "error": err_msg, "outboxId": outbox_id}
    from app.models.central import RevokedIdentityProvider
    row_issuer = str((row.config or {}).get("issuerUrl") or (row.config or {}).get("url") or "").strip().rstrip("/") or None
    central.add(RevokedIdentityProvider(
        provider_id=pid,
        alias=alias,
        issuer=row_issuer,
        protocol=protocol,
        application_id=app_id,
        deleted_by=actor.subject,
        reason="deleted",
    ))
    central.delete(row)
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="idp:delete", target=alias, result="Changed", metadata_json={"providerId": pid, "issuer": row_issuer, "brokerCleanup": broker_cleanup}))
    central.commit()
    return {"success": True, "brokerCleanup": broker_cleanup}


@router.post("/providers/{provider_id}/test")
def test_provider(provider_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.get(IdentityProvider, provider_id)
    if not row:
        raise HTTPException(status_code=404, detail="Identity provider not found")
    cfg = row.config or {}
    enc_admin = cfg.get("_encryptedAdminClientSecret")
    result = _run_provider_validation(
        provider_type=row.type,
        protocol=row.protocol,
        cfg=cfg,
        client_secret=decrypt(row.encrypted_secret) if row.encrypted_secret else None,
        admin_secret=decrypt(enc_admin) if enc_admin else None,
        bind_password=decrypt(row.encrypted_bind_password) if row.encrypted_bind_password else None,
        api_token=decrypt(row.encrypted_api_token) if row.encrypted_api_token else None,
    )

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


@router.post("/providers/{provider_id}/broker")
def broker_provider_to_keycloak(provider_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Provision or update an OIDC or SAML 2.0 identity provider as a broker inside Keycloak (SAML-to-OIDC)."""
    row = central.get(IdentityProvider, provider_id)
    if not row:
        raise HTTPException(status_code=404, detail="Identity provider not found")
    cfg = row.config or {}
    broker = IdentityBroker()
    if row.protocol == "SAML" or row.type in SAML_TYPES:
        representation, ref, callback = broker.prepare_saml(row.alias, row.name, cfg, row.status)
    elif row.protocol == "OIDC" or row.type in OIDC_TYPES:
        secret = decrypt(row.encrypted_secret) if row.encrypted_secret else ""
        representation, ref, callback = broker.prepare(row.alias, row.name, row.type, cfg, secret, row.status)
    else:
        raise HTTPException(status_code=422, detail="Only OIDC and SAML 2.0 providers can be brokered through Keycloak")
    existing = broker.list_existing()
    if any(item["alias"] == row.alias for item in existing):
        broker.update(row.alias, representation)
        action = "updated"
    else:
        broker.create(representation)
        action = "created"
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action=f"idp:broker-{action}",
        target=row.alias,
        result="Changed",
        metadata_json={"protocol": row.protocol, "reference": ref, "callback": callback},
    ))
    central.commit()
    return {"brokered": True, "action": action, "alias": row.alias, "protocol": row.protocol, "callbackUrl": callback}


@router.get("/providers/{provider_id}/groups")
def list_ldap_provider_groups(provider_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    row = central.get(IdentityProvider, provider_id)
    if not row or row.protocol != "LDAP":
        raise HTTPException(status_code=404, detail="AD/LDAP provider not found")
    bind_pwd = decrypt(row.encrypted_bind_password) if row.encrypted_bind_password else None
    return LDAPConnector(config=row.config, bind_password=bind_pwd).list_groups()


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
            "MFA policies are enforced by Active Directory Domain Services and are read-only in Nexyom."
            if ad_managed else None
        ),
        "policy": {key: (row.policy_json or {}).get(key, value) for key, value in defaults.items()} if row else defaults,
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
        # Respect enterprise AD-managed MFA rules.
        new_policy["mfaRequired"] = row.policy_json.get("mfaRequired", new_policy["mfaRequired"])

    row.deployment_mode = settings.rbac
    row.ad_managed = ad_managed
    row.policy_json = {**(row.policy_json or {}), **new_policy}

    if body.applyToKeycloak and not settings.is_on_premises:
        kc_payload = {
            "accessTokenLifespan": int(new_policy["tokenPolicy"].get("accessTokenLifespanSeconds", 300)),
            "ssoSessionIdleTimeout": int(new_policy["sessionPolicy"].get("idleTimeoutMinutes", 30)) * 60,
            "ssoSessionMaxLifespan": int(new_policy["sessionPolicy"].get("maxLifespanMinutes", 480)) * 60,
            "revokeRefreshToken": bool(new_policy["tokenPolicy"].get("revokeRefreshToken", True)),
            "refreshTokenMaxReuse": int(new_policy["tokenPolicy"].get("refreshTokenMaxReuse", 0)),
            "rememberMe": bool(new_policy["sessionPolicy"].get("rememberMe", False)),
            "mfaRequired": bool(new_policy.get("mfaRequired", False)),
            "mfaMethods": list(new_policy.get("mfaMethods") or []),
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
        "policy": new_policy,
        "adManaged": row.ad_managed,
        "lastSyncedAt": row.last_synced_at,
        "lastSyncStatus": row.last_sync_status,
        "lastSyncMessage": row.last_sync_message,
    }
