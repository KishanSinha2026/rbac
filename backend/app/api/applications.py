"""Multi-application control-plane API.

Supports registering, configuring, activating, deactivating, migrating, and onboarding
multiple isolated applications (each with its own PostgreSQL database and cache namespace).
"""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.schemas import ApplicationIntegrationConfig
from app.core.audit import redact_sensitive
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, current_principal, encrypt, require_admin, require_tenant_access
from app.models.central import (
    Application,
    ApplicationDatabase,
    ApplicationIdentityProvider,
    IdentityProvider,
    PlatformAuditLog,
)
from app.models.tenant import (
    Action,
    Group,
    Permission,
    Policy,
    Resource,
    ResourceEndpoint,
    Role,
    RolePermission,
    Scope,
    ScopeInstance,
    User,
    UserRole,
)
from app.services.cache import cache
from app.services.catalog import check_application_connection
from app.services.tenants import (
    provision_database,
    resolve_app_id,
    tenant_db,
    upgrade_all_application_databases,
    upgrade_application_database,
)


router = APIRouter(prefix="/applications", tags=["Multi-Application Control Plane"])


class ApplicationDraftConfig(BaseModel):
    url: str = ""
    clientId: str = Field(default="", max_length=180)
    environment: Literal["Production", "Staging", "Development"] = "Development"
    backendBaseUrl: str = ""
    backendFramework: str = Field(default="FastAPI", min_length=2, max_length=80)
    integrationMethod: Literal["Middleware", "Gateway"] = "Middleware"
    healthCheckEndpoint: str = "/health/live"


class ApplicationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    slug: str | None = Field(default=None, max_length=100)
    description: str = Field(default="", max_length=4000)
    type: str = Field(default="Internal", max_length=80)
    isolatedDatabase: bool = True
    config: ApplicationDraftConfig | None = None


class ApplicationUpdate(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = Field(default="", max_length=4000)
    type: str = Field(default="Internal", max_length=80)
    status: Literal["Active", "Draft", "Paused"] = "Active"
    config: ApplicationIntegrationConfig


class AppIdpLinkWrite(BaseModel):
    identityProviderId: str = Field(min_length=1)
    usage: Literal["auth", "directory_sync", "provisioning", "all"] = "auth"
    isDefault: bool = False
    configOverride: dict[str, Any] = Field(default_factory=dict)


class OnboardingUpdate(BaseModel):
    currentStep: int = Field(ge=1, le=5)
    completedSteps: list[int] = Field(default_factory=list)
    skippedSteps: list[int] = Field(default_factory=list)
    notes: str = Field(default="", max_length=2000)


class AppEnforcementUpdate(BaseModel):
    mode: Literal["Disabled", "Shadow", "Enforced"]
    confirm: bool = False


def _slugify(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (raw or "").strip().lower()).strip("-")[:90]
    if not slug or len(slug) < 2:
        raise HTTPException(status_code=422, detail="Application slug must contain at least 2 alphanumeric characters")
    return slug


def _serialize_app_summary(app: Application, central: Session) -> dict[str, Any]:
    db_rec = central.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app.id))
    idp_links = central.scalars(select(ApplicationIdentityProvider).where(ApplicationIdentityProvider.application_id == app.id)).all()
    settings = get_settings()
    counts: dict[str, int] = {}
    if db_rec and db_rec.status == "Ready" and app.status in {"Active", "Draft"}:
        try:
            with tenant_db(app.id, central) as db:
                counts = {
                    "users": db.scalar(select(func.count()).select_from(User)) or 0,
                    "groups": db.scalar(select(func.count()).select_from(Group)) or 0,
                    "roles": db.scalar(select(func.count()).select_from(Role)) or 0,
                    "resources": db.scalar(select(func.count()).select_from(Resource)) or 0,
                    "endpoints": db.scalar(select(func.count()).select_from(ResourceEndpoint)) or 0,
                    "endpointsMapped": db.scalar(select(func.count()).select_from(ResourceEndpoint).where(ResourceEndpoint.resource_action_id.is_not(None))) or 0,
                    "policies": db.scalar(select(func.count()).select_from(Policy)) or 0,
                }
        except Exception:
            counts = {}
    return {
        "id": app.id,
        "name": app.name,
        "slug": app.slug,
        "description": app.description,
        "type": app.type,
        "status": app.status,
        "isPrimary": bool(app.is_primary),
        "enforcementMode": app.enforcement_mode or settings.enforcement_mode,
        "config": redact_sensitive(app.config or {}),
        "authConfigured": bool((app.auth_config or {}).get("clientId")),
        "authorizationConfigured": bool((app.authorization_config or {}).get("rbacApiUrl")),
        "linkedIdentityProviderCount": len(idp_links),
        "database": {
            "name": db_rec.database_name if db_rec else None,
            "status": db_rec.status if db_rec else "Pending",
            "migrationRevision": db_rec.migration_revision if db_rec else None,
            "isolated": bool(db_rec and db_rec.database_name.startswith("nexyom_app_")),
        },
        "counts": counts,
        "onboardingState": app.onboarding_state or {"currentStep": 1, "completedSteps": [], "skippedSteps": []},
        "lastValidatedAt": app.last_validated_at,
        "lastValidationStatus": app.last_validation_status,
        "lastValidationMessage": app.last_validation_message,
        "createdAt": app.created_at,
        "updatedAt": app.updated_at,
    }


def _compute_onboarding(app: Application, central: Session) -> dict[str, Any]:
    db_rec = central.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app.id))
    idp_links = central.scalars(select(ApplicationIdentityProvider).where(ApplicationIdentityProvider.application_id == app.id)).all()
    cfg = app.config or {}
    auth_cfg = app.auth_config or {}
    authz_cfg = app.authorization_config or {}
    saved_state = app.onboarding_state or {}

    users_count = roles_count = role_perms_count = resources_count = endpoints_total = endpoints_mapped = scopes_count = policies_count = 0
    if db_rec and db_rec.status == "Ready" and app.status in {"Active", "Draft"}:
        try:
            with tenant_db(app.id, central) as db:
                users_count = db.scalar(select(func.count()).select_from(User).where(User.status == "Active")) or 0
                roles_count = db.scalar(select(func.count()).select_from(Role).where(Role.status == "Active")) or 0
                role_perms_count = db.scalar(select(func.count()).select_from(RolePermission)) or 0
                resources_count = db.scalar(select(func.count()).select_from(Resource).where(Resource.status == "Active")) or 0
                endpoints_total = db.scalar(select(func.count()).select_from(ResourceEndpoint)) or 0
                endpoints_mapped = db.scalar(select(func.count()).select_from(ResourceEndpoint).where(ResourceEndpoint.resource_action_id.is_not(None))) or 0
                scopes_count = db.scalar(select(func.count()).select_from(Scope)) or 0
                policies_count = db.scalar(select(func.count()).select_from(Policy)) or 0
        except Exception:
            pass

    step1_done = bool(cfg.get("backendBaseUrl")) and app.last_validation_status == "Valid"
    step2_done = bool(auth_cfg.get("clientId") or idp_links)
    step3_done = bool(authz_cfg.get("rbacApiUrl")) and bool((app.validation_results or {}).get("kit", {}).get("status") == "Passed")
    step4_done = resources_count > 0 and roles_count > 0 and role_perms_count > 0 and endpoints_mapped > 0
    step5_done = app.enforcement_mode == "Enforced"

    # Build real validation readiness checks
    from app.api.application_integration import validation_summary
    val = validation_summary(app)
    checks = [
        {"id": "app_connected", "label": "Backend URL configured & validated", "passed": step1_done},
        {"id": "db_ready", "label": "Isolated application database migrated & ready", "passed": bool(db_rec and db_rec.status == "Ready")},
        {"id": "idp_configured", "label": "Identity provider linked or auth configured", "passed": step2_done},
        {"id": "integration_kit", "label": "Integration method & kit configured", "passed": bool(authz_cfg.get("rbacApiUrl"))},
        {"id": "resources_defined", "label": "Resources & actions defined", "passed": resources_count > 0},
        {"id": "roles_granted", "label": "Active roles with permission grants", "passed": roles_count > 0 and role_perms_count > 0},
        {"id": "endpoints_mapped", "label": "At least one API endpoint mapped", "passed": endpoints_mapped > 0},
        {"id": "users_present", "label": "Active users synced or invited", "passed": users_count > 0},
        {"id": "runtime_checks", "label": "Mandatory runtime security checks passed", "passed": bool(val["ready"])},
    ]

    steps = [
        {
            "step": 1,
            "key": "connection",
            "title": "Application Connection",
            "description": "Name, environment, backend/frontend URLs, framework, and live connectivity check.",
            "complete": step1_done,
            "skipped": 1 in (saved_state.get("skippedSteps") or []),
            "detail": f"{cfg.get('backendBaseUrl') or 'Backend URL missing'} · {app.last_validation_status or 'Not tested'}",
        },
        {
            "step": 2,
            "key": "identity",
            "title": "Identity & Authentication",
            "description": "Reuse an existing IdP or configure authentication protocol, client details, and sync/provisioning.",
            "complete": step2_done,
            "skipped": 2 in (saved_state.get("skippedSteps") or []),
            "detail": f"{len(idp_links)} linked IdP(s) · Client: {auth_cfg.get('clientId') or 'Not set'}",
        },
        {
            "step": 3,
            "key": "integration",
            "title": "Integration & Enforcement",
            "description": "Choose SDK, middleware, or APISIX gateway, generate the integration kit, and configure credentials.",
            "complete": step3_done,
            "skipped": 3 in (saved_state.get("skippedSteps") or []),
            "detail": f"Method: {cfg.get('integrationMethod') or 'Middleware'} · RBAC API: {authz_cfg.get('rbacApiUrl') or 'Not set'}",
        },
        {
            "step": 4,
            "key": "discovery",
            "title": "Discovery & Authorization",
            "description": "Discover APIs and roles, map resource-action permissions, configure scopes, policies, and assignments.",
            "complete": step4_done,
            "skipped": 4 in (saved_state.get("skippedSteps") or []),
            "detail": f"{endpoints_mapped}/{endpoints_total} mapped · {roles_count} roles · {scopes_count} scopes · {policies_count} policies",
        },
        {
            "step": 5,
            "key": "validation",
            "title": "Validation & Activation",
            "description": "Verify real authentication, allow/deny, isolation, scope resolution, and revocation before enforcing.",
            "complete": step5_done,
            "skipped": False,
            "detail": f"Mode: {app.enforcement_mode} · {sum(1 for c in checks if c['passed'])}/{len(checks)} checks passed",
        },
    ]

    return {
        "applicationId": app.id,
        "applicationName": app.name,
        "currentStep": int(saved_state.get("currentStep") or next((s["step"] for s in steps if not s["complete"]), 5)),
        "completedSteps": [s["step"] for s in steps if s["complete"]],
        "skippedSteps": list(saved_state.get("skippedSteps") or []),
        "notes": str(saved_state.get("notes") or ""),
        "enforcementMode": app.enforcement_mode,
        "readyToEnforce": all(c["passed"] for c in checks),
        "checks": checks,
        "steps": steps,
    }


@router.get("")
def list_applications(central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    """List registered applications. Non-admin users see only their authorized application (via claim or OIDC binding)."""
    from app.core.security import _is_platform_admin_in_db, _resolve_token_bound_app_id

    if actor.platform_admin or _is_platform_admin_in_db(actor.subject, actor.claims.get("iss")):
        rows = central.scalars(select(Application).order_by(Application.is_primary.desc(), Application.name.asc())).all()
    else:
        bound_app_id = _resolve_token_bound_app_id(actor, central=central)
        if not bound_app_id:
            return []
        app = central.get(Application, bound_app_id)
        rows = [app] if app else []
    return [_serialize_app_summary(row, central) for row in rows]


@router.post("", status_code=201)
def create_application(body: ApplicationCreate, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Register a new application and provision its isolated PostgreSQL database."""
    slug = _slugify(body.slug or body.name)
    if central.scalar(select(Application.id).where(Application.slug == slug)):
        raise HTTPException(status_code=409, detail=f"Application slug '{slug}' already exists")
    cfg = body.config.model_dump() if body.config else {
        "url": "",
        "clientId": "",
        "environment": "Development",
        "backendBaseUrl": "",
        "backendFramework": "FastAPI",
        "integrationMethod": "Middleware",
        "healthCheckEndpoint": "/health/live",
    }
    if cfg.get("backendBaseUrl"):
        ApplicationIntegrationConfig.model_validate({**cfg, "backendBaseUrl": cfg["backendBaseUrl"]})
    cfg["backendBaseUrl"] = str(cfg.get("backendBaseUrl") or "").strip().rstrip("/")
    cfg["url"] = str(cfg.get("url") or "").strip().rstrip("/")
    app = Application(
        name=body.name.strip(),
        slug=slug,
        description=body.description.strip(),
        type=body.type.strip(),
        status="Draft",
        owner_subject=actor.subject,
        is_primary=False,
        enforcement_mode="Disabled",
        config=cfg,
        onboarding_state={"currentStep": 1, "completedSteps": [], "skippedSteps": []},
    )
    central.add(app)
    try:
        central.flush()
        provisioned = provision_database(app, central, force_isolated=body.isolatedDatabase)
        central.add(PlatformAuditLog(
            actor_subject=actor.subject,
            action="application:register",
            target=app.id,
            result="Changed",
            metadata_json={"name": app.name, "slug": app.slug, "isolatedDatabase": body.isolatedDatabase},
        ))
        central.commit()
        if provisioned.status == "Pending":
            import time
            for _ in range(120):
                central.expire(provisioned)
                current = central.get(ApplicationDatabase, provisioned.id)
                if current and current.status == "Failed":
                    raise HTTPException(status_code=503, detail="Isolated database provisioning failed; retry queued safely without deleting existing data")
                if current and current.status == "Ready":
                    break
                time.sleep(0.25)
    except HTTPException:
        central.rollback()
        raise
    except Exception as exc:
        import logging
        logging.getLogger(__name__).exception("Failed to provision application database for app=%s: %s", app.id, exc)
        central.rollback()
        raise HTTPException(status_code=503, detail="Failed to provision application database. Check server logs for details.") from exc
    return _serialize_app_summary(app, central)


@router.post("/migrate-all")
def migrate_all_applications(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Queue or apply pending tenant Alembic migrations across all registered application databases."""
    try:
        results = upgrade_all_application_databases(central)
    except HTTPException:
        raise
    except Exception as exc:
        import logging
        logging.getLogger(__name__).exception("Migrate-all failed: %s", exc)
        raise HTTPException(status_code=503, detail="Database migration failed. Check server logs for details.") from exc
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:migrate-all",
        target="all",
        result="Changed",
        metadata_json={"count": len(results), "statuses": [r.get("status") for r in results]},
    ))
    central.commit()
    return {"results": results}


@router.get("/{app_id}")
def get_application(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    resolved = resolve_app_id(app_id, central)
    require_tenant_access(resolved, actor, central=central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    return _serialize_app_summary(app, central)


@router.put("/{app_id}")
def update_application(app_id: str, body: ApplicationUpdate, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    require_tenant_access(resolved, actor, central=central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    app.name = body.name.strip()
    app.description = body.description.strip()
    app.type = body.type.strip()
    app.status = body.status
    app.config = body.config.model_dump()
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:update",
        target=app.id,
        result="Changed",
        metadata_json=redact_sensitive({"name": app.name, "status": app.status, "environment": body.config.environment}),
    ))
    central.commit()
    return _serialize_app_summary(app, central)


@router.post("/{app_id}/validate")
def validate_application(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    require_tenant_access(resolved, actor, central=central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    result = check_application_connection(app.id, central)
    app.last_validated_at = datetime.now(timezone.utc)
    app.last_validation_status = "Valid" if result["success"] else "Failed"
    app.last_validation_message = result["message"]
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:validate",
        target=app.id,
        result="Allowed" if result["success"] else "Denied",
        metadata_json={"statusCode": result.get("statusCode"), "message": result["message"]},
    ))
    central.commit()
    return {**result, "validatedAt": app.last_validated_at, "status": app.last_validation_status}


@router.post("/{app_id}/deactivate")
def deactivate_application(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Deactivate an application safely (invalidates authz cache, disables enforcement, preserves audit history)."""
    resolved = resolve_app_id(app_id, central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    app.status = "Paused"
    app.enforcement_mode = "Disabled"
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:deactivate",
        target=app.id,
        result="Changed",
        metadata_json={"name": app.name, "slug": app.slug},
    ))
    central.commit()
    try:
        cache.invalidate_app(app.id)
    except RuntimeError:
        pass
    return _serialize_app_summary(app, central)


@router.post("/{app_id}/activate")
def activate_application(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    app.status = "Active"
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:activate",
        target=app.id,
        result="Changed",
        metadata_json={"name": app.name, "slug": app.slug},
    ))
    central.commit()
    return _serialize_app_summary(app, central)


@router.post("/{app_id}/migrate")
def migrate_application(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    require_tenant_access(resolved, actor, central=central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    try:
        result = upgrade_application_database(app, central)
    except HTTPException:
        raise
    except Exception as exc:
        import logging
        logging.getLogger(__name__).exception("Migration failed for app=%s: %s", app.id, exc)
        raise HTTPException(status_code=503, detail="Database migration failed. Check server logs for details.") from exc
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:migrate",
        target=app.id,
        result="Changed",
        metadata_json=result,
    ))
    central.commit()
    return result


@router.get("/{app_id}/onboarding")
def get_onboarding(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    return _compute_onboarding(app, central)


@router.put("/{app_id}/onboarding")
def save_onboarding(app_id: str, body: OnboardingUpdate, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    app.onboarding_state = {
        "currentStep": body.currentStep,
        "completedSteps": sorted({s for s in body.completedSteps if 1 <= s <= 5}),
        "skippedSteps": sorted({s for s in body.skippedSteps if 1 <= s <= 4}),
        "notes": body.notes,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    }
    central.commit()
    return _compute_onboarding(app, central)


@router.get("/{app_id}/identity-providers")
def list_app_identity_providers(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    links = central.scalars(select(ApplicationIdentityProvider).where(ApplicationIdentityProvider.application_id == app.id)).all()
    out = []
    for link in links:
        idp = central.get(IdentityProvider, link.identity_provider_id)
        if not idp:
            continue
        out.append({
            "linkId": link.id,
            "identityProviderId": idp.id,
            "name": idp.name,
            "alias": idp.alias,
            "type": idp.type,
            "protocol": idp.protocol,
            "usage": link.usage,
            "isDefault": link.is_default,
            "status": idp.status,
            "supportsAuth": idp.supports_auth,
            "supportsDirectorySync": idp.supports_directory_sync,
            "supportsProvisioning": idp.supports_provisioning,
            "configOverride": redact_sensitive(link.config_override or {}),
        })
    return out


@router.post("/{app_id}/identity-providers", status_code=201)
def link_app_identity_provider(app_id: str, body: AppIdpLinkWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    idp = central.get(IdentityProvider, body.identityProviderId)
    if not idp:
        raise HTTPException(status_code=404, detail="Identity provider not found")
    if body.isDefault:
        for existing in central.scalars(select(ApplicationIdentityProvider).where(ApplicationIdentityProvider.application_id == app.id, ApplicationIdentityProvider.is_default.is_(True))).all():
            existing.is_default = False
    link = central.scalar(
        select(ApplicationIdentityProvider).where(
            ApplicationIdentityProvider.application_id == app.id,
            ApplicationIdentityProvider.identity_provider_id == idp.id,
        )
    )
    if link:
        link.usage = body.usage
        link.is_default = body.isDefault
        link.config_override = body.configOverride
    else:
        link = ApplicationIdentityProvider(
            application_id=app.id,
            identity_provider_id=idp.id,
            usage=body.usage,
            is_default=body.isDefault,
            config_override=body.configOverride,
        )
        central.add(link)
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:idp-link",
        target=f"{app.id}:{idp.alias}",
        result="Changed",
        metadata_json={"usage": body.usage, "isDefault": body.isDefault},
    ))
    central.commit()
    return {"linkId": link.id, "applicationId": app.id, "identityProviderId": idp.id, "usage": link.usage, "isDefault": link.is_default}


@router.delete("/{app_id}/identity-providers/{idp_id}")
def unlink_app_identity_provider(app_id: str, idp_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    link = central.scalar(
        select(ApplicationIdentityProvider).where(
            ApplicationIdentityProvider.application_id == resolved,
            ApplicationIdentityProvider.identity_provider_id == idp_id,
        )
    )
    if not link:
        raise HTTPException(status_code=404, detail="Identity provider link not found")
    central.delete(link)
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="application:idp-unlink", target=f"{resolved}:{idp_id}", result="Changed"))
    central.commit()
    return {"unlinked": True}


@router.put("/{app_id}/enforcement")
def set_app_enforcement(app_id: str, body: AppEnforcementUpdate, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    resolved = resolve_app_id(app_id, central)
    app = central.get(Application, resolved)
    if not app:
        raise HTTPException(status_code=404, detail="Application not found")
    if body.mode == "Enforced" and app.enforcement_mode != "Enforced":
        onboarding = _compute_onboarding(app, central)
        if not onboarding["readyToEnforce"]:
            missing = ", ".join(c["label"] for c in onboarding["checks"] if not c["passed"])
            raise HTTPException(status_code=422, detail=f"Readiness checks incomplete: {missing}. Activation is blocked.")
    previous = app.enforcement_mode
    app.enforcement_mode = body.mode
    if body.mode == "Enforced":
        app.status = "Active"
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="application:enforcement-change",
        target=app.id,
        result="Changed",
        metadata_json={"previousMode": previous, "newMode": body.mode},
    ))
    central.commit()
    try:
        cache.invalidate_app(app.id)
    except RuntimeError:
        pass
    return {"appId": app.id, "mode": app.enforcement_mode, "previousMode": previous}
