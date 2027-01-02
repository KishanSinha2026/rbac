from datetime import datetime, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.api.schemas import ApplicationIntegrationConfig
from app.core.audit import redact_sensitive
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.central import Application, AuthSecurityPolicy, GatewayConnectorConfig, IdentityProvider, PlatformAuditLog
from app.models.tenant import (
    Action,
    AuditEvent,
    AuthorizationDecision,
    AuthzDiscoveryRun,
    DiscoverySyncRun,
    Group,
    GroupRoleMapping,
    GroupRoleScopeAssignment,
    Permission,
    Policy,
    Resource,
    ResourceEndpoint,
    Role,
    RolePermission,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    ScopeType,
    SyncRun,
    User,
    UserRole,
)
from app.services.catalog import check_application_connection
from app.services.tenants import resolve_target_application, tenant_db
from app.services.vault_client import VaultClient, decrypt_dict, encrypt_dict, generate_access_key


router = APIRouter(tags=["Single-Application & Setup"])


class PrimaryAppUpdate(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = Field(default="", max_length=4000)
    type: str = Field(default="Internal", max_length=80)
    status: Literal["Active", "Draft", "Paused"] = "Active"
    config: ApplicationIntegrationConfig


class EnforcementUpdate(BaseModel):
    mode: Literal["Disabled", "Shadow", "Enforced"]
    confirm: bool = False


class ApplicationCredentialsUpdate(BaseModel):
    authMethod: Literal["None", "API Key", "Bearer Token", "Basic Auth", "Client Credentials", "Vault"] = "None"
    headerName: str = Field(default="X-API-Key", max_length=120)
    secretKey: str = ""
    bearerToken: str = ""
    username: str = ""
    password: str = ""
    tokenUrl: str = ""
    clientId: str = ""
    clientSecret: str = ""
    scopes: str = ""
    vaultEnabled: bool = False
    vaultUrl: str = ""
    vaultMount: str = Field(default="secret", max_length=120)
    vaultSecretPath: str = Field(default="", max_length=240)
    vaultNamespace: str = Field(default="", max_length=120)
    vaultAuthMethod: Literal["Token", "AppRole"] = "Token"
    vaultVerifyTls: bool = True
    vaultToken: str = ""
    vaultRoleId: str = ""
    vaultSecretId: str = ""
    vaultSecretKeyField: str = Field(default="api_key", max_length=120)
    vaultHeaderName: str = Field(default="X-API-Key", max_length=120)


def _serialize_credentials_summary(app: Application) -> dict:
    creds = decrypt_dict(app.encrypted_credentials)
    vault_secrets = decrypt_dict(app.encrypted_vault_secret)
    vcfg = app.vault_config or {}
    return {
        "authMethod": app.auth_method or "None",
        "headerName": str(creds.get("headerName") or "X-API-Key"),
        "hasSecretKey": bool(creds.get("secretKey")),
        "hasBearerToken": bool(creds.get("bearerToken")),
        "username": str(creds.get("username") or ""),
        "hasPassword": bool(creds.get("password")),
        "tokenUrl": str(creds.get("tokenUrl") or ""),
        "clientId": str(creds.get("clientId") or ""),
        "hasClientSecret": bool(creds.get("clientSecret")),
        "scopes": str(creds.get("scopes") or ""),
        "vaultEnabled": bool(app.vault_enabled),
        "vaultUrl": str(vcfg.get("url") or ""),
        "vaultMount": str(vcfg.get("mount") or "secret"),
        "vaultSecretPath": str(vcfg.get("secretPath") or ""),
        "vaultNamespace": str(vcfg.get("namespace") or ""),
        "vaultAuthMethod": str(vcfg.get("authMethod") or "Token"),
        "vaultVerifyTls": bool(vcfg.get("verifyTls", True)),
        "vaultRoleId": str(vcfg.get("roleId") or ""),
        "hasVaultToken": bool(vault_secrets.get("token")),
        "hasVaultSecretId": bool(vault_secrets.get("secretId")),
        "vaultSecretKeyField": str(vcfg.get("secretKeyField") or "api_key"),
        "vaultHeaderName": str(vcfg.get("headerName") or "X-API-Key"),
        "hasAccessKey": bool(app.access_key_hash),
        "accessKeyPrefix": app.access_key_prefix,
        "accessKeyCreatedAt": app.access_key_created_at,
    }


def _serialize_app(app: Application) -> dict:
    settings = get_settings()
    return {
        "id": app.id,
        "name": app.name,
        "slug": app.slug,
        "description": app.description,
        "type": app.type,
        "status": app.status,
        "enforcementMode": app.enforcement_mode or settings.enforcement_mode,
        "deploymentMode": settings.rbac,
        "singleApplicationMode": settings.single_application_mode,
        "dynamicProvisioningEnabled": settings.allow_dynamic_tenant_provisioning,
        "lastValidatedAt": app.last_validated_at,
        "lastValidationStatus": app.last_validation_status,
        "lastValidationMessage": app.last_validation_message,
        "config": redact_sensitive(app.config or {}),
        "credentials": _serialize_credentials_summary(app),
        "updatedAt": app.updated_at,
    }


@router.get("/application")
def get_primary_app(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    return _serialize_app(app)


@router.put("/application")
def update_primary_app(body: PrimaryAppUpdate, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    app.name = body.name
    app.description = body.description
    app.type = body.type
    app.status = body.status
    app.config = body.config.model_dump()
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:configure",
        target=app.id,
        result="Changed",
        metadata_json=redact_sensitive({"name": body.name, "environment": body.config.environment, "integrationMethod": body.config.integrationMethod}),
    ))
    central.commit()
    return _serialize_app(app)


@router.post("/application/validate")
def validate_primary_app(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    result = check_application_connection(app.id, central)
    app.last_validated_at = datetime.now(timezone.utc)
    app.last_validation_status = "Valid" if result["success"] else "Failed"
    app.last_validation_message = result["message"]
    from app.api.application_integration import _fingerprint
    app.validation_results = {**(app.validation_results or {}), "backend": {
        "status": "Passed" if result["success"] else "Failed",
        "checkedAt": app.last_validated_at.isoformat(), "reason": result["message"], "fingerprint": _fingerprint(app),
    }}
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:validate",
        target=app.id,
        result="Allowed" if result["success"] else "Denied",
        metadata_json={"statusCode": result.get("statusCode"), "message": result["message"]},
    ))
    central.commit()
    return {**result, "validatedAt": app.last_validated_at, "status": app.last_validation_status}


@router.get("/application/credentials")
def get_application_credentials(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    return _serialize_credentials_summary(app)


@router.put("/application/credentials")
def update_application_credentials(body: ApplicationCredentialsUpdate, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    existing_creds = decrypt_dict(app.encrypted_credentials)
    existing_vault = decrypt_dict(app.encrypted_vault_secret)

    new_creds = {
        "headerName": body.headerName.strip() or "X-API-Key",
        "secretKey": body.secretKey if body.secretKey else existing_creds.get("secretKey", ""),
        "bearerToken": body.bearerToken if body.bearerToken else existing_creds.get("bearerToken", ""),
        "username": body.username.strip() if body.username else existing_creds.get("username", ""),
        "password": body.password if body.password else existing_creds.get("password", ""),
        "tokenUrl": body.tokenUrl.strip(),
        "clientId": body.clientId.strip(),
        "clientSecret": body.clientSecret if body.clientSecret else existing_creds.get("clientSecret", ""),
        "scopes": body.scopes.strip(),
    }
    new_vault_secrets = {
        "token": body.vaultToken if body.vaultToken else existing_vault.get("token", ""),
        "secretId": body.vaultSecretId if body.vaultSecretId else existing_vault.get("secretId", ""),
    }

    if str(get_settings().environment).strip().lower() == "production" and not body.vaultVerifyTls:
        raise HTTPException(status_code=422, detail="Vault TLS certificate verification cannot be disabled in production")
    app.auth_method = body.authMethod
    app.encrypted_credentials = encrypt_dict(new_creds)
    app.vault_enabled = body.vaultEnabled or (body.authMethod == "Vault")
    app.vault_config = {
        "url": body.vaultUrl.strip().rstrip("/"),
        "mount": body.vaultMount.strip().strip("/") or "secret",
        "secretPath": body.vaultSecretPath.strip().strip("/"),
        "namespace": body.vaultNamespace.strip(),
        "authMethod": body.vaultAuthMethod,
        "verifyTls": body.vaultVerifyTls,
        "roleId": body.vaultRoleId.strip(),
        "secretKeyField": body.vaultSecretKeyField.strip() or "api_key",
        "headerName": body.vaultHeaderName.strip() or "X-API-Key",
    }
    app.encrypted_vault_secret = encrypt_dict(new_vault_secrets)

    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:credentials-update",
        target=app.id,
        result="Changed",
        metadata_json={"authMethod": app.auth_method, "vaultEnabled": app.vault_enabled, "vaultUrl": app.vault_config["url"]},
    ))
    central.commit()
    return _serialize_credentials_summary(app)


@router.post("/application/vault/test")
def test_application_vault(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    vault_secrets = decrypt_dict(app.encrypted_vault_secret)
    result = VaultClient(app.vault_config or {}, vault_secrets).test_connection()
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:vault-test",
        target=app.id,
        result="Allowed" if result["success"] else "Denied",
        metadata_json={"message": result["message"], "keyCount": len(result.get("availableKeys", []))},
    ))
    central.commit()
    return result


@router.post("/application/access-key/rotate")
def rotate_application_access_key(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Generate or rotate the application's RBAC access secret key. Plaintext is returned ONCE."""
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    raw_key, prefix, digest = generate_access_key()
    app.access_key_prefix = prefix
    app.access_key_hash = digest
    app.access_key_created_at = datetime.now(timezone.utc)
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:access-key-rotate",
        target=app.id,
        result="Changed",
        metadata_json={"prefix": prefix},
    ))
    central.commit()
    return {"accessKey": raw_key, "prefix": prefix, "createdAt": app.access_key_created_at}


@router.delete("/application/access-key")
def revoke_application_access_key(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    app.access_key_prefix = None
    app.access_key_hash = None
    app.access_key_created_at = None
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:access-key-revoke",
        target=app.id,
        result="Changed",
    ))
    central.commit()
    return {"revoked": True}


def _readiness(app: Application, central: Session, db: Session) -> dict:
    from app.api.application_integration import validation_summary
    idp_count = central.scalar(select(func.count()).select_from(IdentityProvider)) or 0
    idp_tested = central.scalar(select(func.count()).select_from(IdentityProvider).where(IdentityProvider.last_test_status == "Success")) or 0
    settings = get_settings()
    keycloak_ready = (not settings.is_on_premises) and bool(settings.keycloak_admin_client_secret)
    users_count = db.scalar(select(func.count()).select_from(User).where(User.status == "Active")) or 0
    roles_count = db.scalar(select(func.count()).select_from(Role).where(Role.status == "Active")) or 0
    resources_count = db.scalar(select(func.count()).select_from(Resource).where(Resource.status == "Active")) or 0
    endpoints_total = db.scalar(select(func.count()).select_from(ResourceEndpoint)) or 0
    endpoints_mapped = db.scalar(select(func.count()).select_from(ResourceEndpoint).where(ResourceEndpoint.resource_action_id.is_not(None))) or 0
    role_perms_count = db.scalar(select(func.count()).select_from(RolePermission)) or 0
    checks = [
        {"id": "app_configured", "label": "Application configured with backend URL", "passed": bool((app.config or {}).get("backendBaseUrl"))},
        {"id": "idp_ready", "label": "Identity provider configured & reachable", "passed": idp_tested > 0 or keycloak_ready or idp_count > 0},
        {"id": "users_present", "label": "Active users synchronized or registered", "passed": users_count > 0},
        {"id": "resources_defined", "label": "Resources & actions defined", "passed": resources_count > 0},
        {"id": "roles_granted", "label": "Active roles with permission grants", "passed": roles_count > 0 and role_perms_count > 0},
        {"id": "endpoints_mapped", "label": "At least one API endpoint mapped", "passed": endpoints_mapped > 0},
        {"id": "integration_validated", "label": "Independent SSO and authorization checks passed", "passed": validation_summary(app)["ready"]},
    ]
    return {
        "ready": all(c["passed"] for c in checks),
        "checks": checks,
        "summary": {
            "users": users_count,
            "roles": roles_count,
            "resources": resources_count,
            "endpointsTotal": endpoints_total,
            "endpointsMapped": endpoints_mapped,
            "rolePermissions": role_perms_count,
        },
    }


@router.get("/enforcement")
def get_enforcement(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    apisix = central.scalar(select(GatewayConnectorConfig).where(GatewayConnectorConfig.connector_type == "apisix"))
    with tenant_db(app.id, central) as db:
        readiness = _readiness(app, central, db)
    return {
        "mode": app.enforcement_mode or "Disabled",
        "appId": app.id,
        "appName": app.name,
        "apisixEnabled": bool(apisix and apisix.enabled) or get_settings().apisix_enabled,
        "apisixUrl": apisix.base_url if apisix else get_settings().apisix_admin_url,
        "readiness": readiness,
    }


@router.put("/enforcement")
def set_enforcement(body: EnforcementUpdate, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    if body.mode == "Enforced" and app.enforcement_mode != "Enforced":
        with tenant_db(app.id, central) as db:
            readiness = _readiness(app, central, db)
        if not readiness["ready"]:
            missing = ", ".join(c["label"] for c in readiness["checks"] if not c["passed"])
            raise HTTPException(status_code=422, detail=f"Readiness checks incomplete: {missing}. Activation is blocked.")
    previous = app.enforcement_mode
    app.enforcement_mode = body.mode
    if body.mode == "Enforced":
        app.status = "Active"
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="enforcement:mode-change",
        target=app.id,
        result="Changed",
        metadata_json={"previousMode": previous, "newMode": body.mode},
    ))
    with tenant_db(app.id, central) as db:
        db.add(AuditEvent(
            actor=actor.subject,
            action="enforcement:mode-change",
            target=app.id,
            result="Changed",
            source="Admin API",
            category="Enforcement",
            metadata_json={"previousMode": previous, "newMode": body.mode},
        ))
        db.commit()
    central.commit()
    return {"mode": app.enforcement_mode, "previousMode": previous}


@router.get("/setup/status")
def setup_status(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Compute live status for the 13-step Enterprise RBAC Configuration Workflow directly from persisted data."""
    settings = get_settings()
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    idps = central.scalars(select(IdentityProvider)).all()
    sec_policy = central.scalar(select(AuthSecurityPolicy).where(AuthSecurityPolicy.key == "default"))
    apisix = central.scalar(select(GatewayConnectorConfig).where(GatewayConnectorConfig.connector_type == "apisix"))

    with tenant_db(app.id, central) as db:
        users = db.scalar(select(func.count()).select_from(User)) or 0
        groups = db.scalar(select(func.count()).select_from(Group)) or 0
        sync_runs = db.scalar(select(func.count()).select_from(SyncRun).where(SyncRun.status == "Success")) or 0
        endpoints = db.scalar(select(func.count()).select_from(ResourceEndpoint)) or 0
        mapped_endpoints = db.scalar(select(func.count()).select_from(ResourceEndpoint).where(ResourceEndpoint.resource_action_id.is_not(None))) or 0
        discovery_runs = db.scalar(select(func.count()).select_from(DiscoverySyncRun)) or 0
        authz_runs = db.scalar(select(func.count()).select_from(AuthzDiscoveryRun)) or 0
        resources = db.scalar(select(func.count()).select_from(Resource)) or 0
        actions = db.scalar(select(func.count()).select_from(Action)) or 0
        scope_types = db.scalar(select(func.count()).select_from(ScopeType)) or 0
        scopes = db.scalar(select(func.count()).select_from(Scope)) or 0
        scope_instances = db.scalar(select(func.count()).select_from(ScopeInstance)) or 0
        roles = db.scalar(select(func.count()).select_from(Role)) or 0
        role_perms = db.scalar(select(func.count()).select_from(RolePermission)) or 0
        perms = db.scalar(select(func.count()).select_from(Permission)) or 0
        user_roles = db.scalar(select(func.count()).select_from(UserRole)) or 0
        group_roles = db.scalar(select(func.count()).select_from(GroupRoleMapping)) or 0
        scoped_user_roles = db.scalar(select(func.count()).select_from(RoleScopeAssignment)) or 0
        scoped_group_roles = db.scalar(select(func.count()).select_from(GroupRoleScopeAssignment)) or 0
        policies = db.scalar(select(func.count()).select_from(Policy)) or 0
        simulations = db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.action == "simulator:run")) or 0
        decisions = db.scalar(select(func.count()).select_from(AuthorizationDecision)) or 0
        audit_events = db.scalar(select(func.count()).select_from(AuditEvent)) or 0

    app_configured = bool((app.config or {}).get("backendBaseUrl"))
    idp_configured = len(idps) > 0 or (not settings.is_on_premises and bool(settings.keycloak_url))
    idp_validated = any(p.last_test_status == "Success" for p in idps) or sync_runs > 0
    total_assignments = user_roles + group_roles + scoped_user_roles + scoped_group_roles

    steps = [
        {
            "step": 1,
            "key": "app_config",
            "title": "Admin Login & Application Configuration",
            "description": "Configure the single protected application URLs, environment, framework, and integration method.",
            "status": "Complete" if app_configured else "In Progress",
            "detail": f"{app.name} ({(app.config or {}).get('environment', 'Development')})" if app_configured else "Backend Base URL not set yet",
            "route": "/application",
        },
        {
            "step": 2,
            "key": "app_validate",
            "title": "Validate Application Integration",
            "description": "Verify backend connectivity and health endpoint reachability from Nexyom Access.",
            "status": "Complete" if app.last_validation_status == "Valid" else ("Attention" if app.last_validation_status == "Failed" else "Pending"),
            "detail": app.last_validation_message or "Run connection validation",
            "route": "/application",
        },
        {
            "step": 3,
            "key": "idp_config",
            "title": "Identity Provider Configuration",
            "description": f"Active mode: RBAC={settings.rbac}. Configure Keycloak (local) or AD/LDAP/LDAPS, Entra, Okta, Google, OIDC, or SAML.",
            "status": "Complete" if idp_configured else "Pending",
            "detail": f"{len(idps)} configured provider(s) · Mode: {settings.rbac}",
            "route": "/identity",
        },
        {
            "step": 4,
            "key": "idp_sync",
            "title": "Validate Identity Connection & Sync Users/Groups",
            "description": "Test identity provider connectivity and synchronize users, groups, and memberships.",
            "status": "Complete" if (idp_validated and users > 0) else ("In Progress" if (idp_validated or users > 0) else "Pending"),
            "detail": f"{users} users · {groups} groups · {sync_runs} sync run(s)",
            "route": "/identity",
        },
        {
            "step": 5,
            "key": "auth_policies",
            "title": "Authentication & Security Policies",
            "description": "Review Client Credentials, MFA, tokens, and session controls (respects AD-managed policies).",
            "status": "Complete" if sec_policy else "Pending",
            "detail": ("AD-managed (read-only)" if settings.is_on_premises and settings.ldap_ad_managed_policies else "Configured") if sec_policy else "Using platform defaults",
            "route": "/identity",
        },
        {
            "step": 6,
            "key": "discovery",
            "title": "Resource & Authorization Discovery",
            "description": "Discover APIs via APISIX (optional), OpenAPI/Swagger, or manual import, and fetch Keycloak authorization configs.",
            "status": "Complete" if (endpoints > 0 or authz_runs > 0) else "Pending",
            "detail": f"{endpoints} endpoints · {discovery_runs} discovery run(s) · {authz_runs} authz scan(s)" + (" · APISIX enabled" if (apisix and apisix.enabled) else ""),
            "route": "/api-discovery",
        },
        {
            "step": 7,
            "key": "api_mapping",
            "title": "Resource, Action & API Mapping",
            "description": "Map discovered HTTP endpoints individually or in bulk to registered resource-action pairs.",
            "status": "Complete" if mapped_endpoints > 0 else ("In Progress" if endpoints > 0 else "Pending"),
            "detail": f"{mapped_endpoints} of {endpoints} endpoints mapped · {resources} resources · {actions} actions",
            "route": "/api-discovery",
        },
        {
            "step": 8,
            "key": "scopes",
            "title": "Define Scope Types & Hierarchy",
            "description": "Configure dynamic scope types, parent-child hierarchies, and inheritance rules.",
            "status": "Complete" if (scopes > 0 and scope_instances > 0) else ("In Progress" if (scopes > 0 or scope_types > 0) else "Pending"),
            "detail": f"{scope_types} scope type(s) · {scopes} scope(s) · {scope_instances} instance(s)",
            "route": "/scopes",
        },
        {
            "step": 9,
            "key": "roles_perms",
            "title": "Create Roles & Assign Permissions",
            "description": "Define default or custom roles and bind atomic resource-action permissions.",
            "status": "Complete" if (roles > 0 and role_perms > 0) else ("In Progress" if roles > 0 else "Pending"),
            "detail": f"{roles} roles · {perms} permissions · {role_perms} grants",
            "route": "/roles",
        },
        {
            "step": 10,
            "key": "scoped_assignments",
            "title": "Map Users & Groups to Scoped Roles",
            "description": "Assign users and directory groups to roles globally or at specific scope instances.",
            "status": "Complete" if total_assignments > 0 else "Pending",
            "detail": f"{user_roles} user global · {scoped_user_roles} user scoped · {group_roles} group global · {scoped_group_roles} group scoped",
            "route": "/scopes",
        },
        {
            "step": 11,
            "key": "policies",
            "title": "Authorization Policy Configuration",
            "description": "Configure conditional Allow/Deny rules, priorities, and unconditional Deny policies.",
            "status": "Complete" if policies > 0 else "Pending",
            "detail": f"{policies} policy rule(s) (default-deny & deny-overrides active)",
            "route": "/policies",
        },
        {
            "step": 12,
            "key": "simulation",
            "title": "Access Simulation & Validation",
            "description": "Run policy simulations to verify allow/deny outcomes, scope boundaries, and conflict resolution.",
            "status": "Complete" if (simulations > 0 or decisions > 0) else "Pending",
            "detail": f"{simulations} simulation(s) · {decisions} recorded decision(s)",
            "route": "/simulator",
        },
        {
            "step": 13,
            "key": "enforcement",
            "title": "Activate Authorization Enforcement",
            "description": "Transition from Disabled or Shadow mode to active Enforcement via middleware or optional APISIX gateway.",
            "status": "Complete" if app.enforcement_mode == "Enforced" else ("In Progress" if app.enforcement_mode == "Shadow" else "Pending"),
            "detail": f"Mode: {app.enforcement_mode} · {audit_events} audit events logged",
            "route": "/enforcement",
        },
    ]

    completed = sum(1 for s in steps if s["status"] == "Complete")
    return {
        "deploymentMode": settings.rbac,
        "enforcementMode": app.enforcement_mode,
        "completedSteps": completed,
        "totalSteps": len(steps),
        "progressPercent": round((completed / len(steps)) * 100),
        "continuousAuditActive": True,
        "auditEventCount": audit_events,
        "steps": steps,
    }
