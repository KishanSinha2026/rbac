from datetime import datetime, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.db import get_central_db
from app.core.security import Principal, assert_actor_can_manage_user, current_principal, require_admin, require_capability, require_tenant_access
from app.models.tenant import AuditEvent, ProvisioningRule, Role, ScopeInstance, User
from app.core.config import get_settings
from app.services.cache import cache
from app.services.keycloak import KeycloakAdminClient
from app.services.lifecycle_webhooks import dispatch_lifecycle_event
from app.services.provisioning import provision_user_on_login
from app.services.identity_correlation import normalize_ad_guid
from app.services.tenants import resolve_target_application, tenant_db


router = APIRouter(tags=["User Provisioning"])


class ProvisioningRuleWrite(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""
    priority: int = Field(default=100, ge=1, le=10000)
    isDefault: bool = False
    status: Literal["Active", "Paused", "Draft"] = "Active"
    identityProviderAlias: str | None = None
    directoryGroup: str | None = None
    attributeKey: str | None = None
    attributeOperator: Literal["eq", "ne", "contains", "starts_with", "in"] = "eq"
    attributeValue: str | None = None
    roleId: str | None = None
    scopeInstanceId: str | None = None


class LoginProvisionRequest(BaseModel):
    subject: str | None = None
    email: str | None = None
    displayName: str | None = None
    identityProviderAlias: str | None = None
    groups: list[str] = Field(default_factory=list)
    attributes: dict = Field(default_factory=dict)


class RevokeAccessRequest(BaseModel):
    reason: str = Field(default="Revoked by administrator", max_length=500)


def _serialize_rule(rule: ProvisioningRule, db: Session) -> dict:
    role = db.get(Role, rule.role_id) if rule.role_id else None
    inst = db.get(ScopeInstance, rule.scope_instance_id) if rule.scope_instance_id else None
    return {
        "id": rule.id,
        "name": rule.name,
        "description": rule.description,
        "priority": rule.priority,
        "isDefault": rule.is_default,
        "status": rule.status,
        "identityProviderAlias": rule.identity_provider_alias,
        "directoryGroup": rule.directory_group,
        "attributeKey": rule.attribute_key,
        "attributeOperator": rule.attribute_operator,
        "attributeValue": rule.attribute_value,
        "roleId": rule.role_id,
        "roleName": role.name if role else (rule.role_id or "Allowlist only (no role)"),
        "scopeInstanceId": rule.scope_instance_id,
        "scopeValue": (inst.display_name or inst.value) if inst else "Global",
        "updatedAt": rule.updated_at,
    }


@router.get("/identity/provisioning-rules")
def list_provisioning_rules(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        rows = db.scalars(
            select(ProvisioningRule).order_by(ProvisioningRule.is_default.asc(), ProvisioningRule.priority.asc(), ProvisioningRule.name.asc())
        ).all()
        return [_serialize_rule(r, db) for r in rows]


@router.post("/identity/provisioning-rules", status_code=201)
def create_provisioning_rule(body: ProvisioningRuleWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        clean_role_id = (body.roleId or "").strip() or None
        if clean_role_id:
            role = db.get(Role, clean_role_id)
            if not role or role.status != "Active":
                raise HTTPException(status_code=422, detail="Choose an active role for provisioning")
        if body.scopeInstanceId and not db.get(ScopeInstance, body.scopeInstanceId):
            raise HTTPException(status_code=422, detail="Selected scope instance does not exist")
        if not body.isDefault and not (body.identityProviderAlias or body.directoryGroup or body.attributeKey):
            raise HTTPException(status_code=422, detail="Specify at least one match condition or mark this as a Default rule")
        rule = ProvisioningRule(
            name=body.name,
            description=body.description,
            priority=body.priority,
            is_default=body.isDefault,
            status=body.status,
            type="Default" if body.isDefault else "Conditional",
            identity_provider_alias=(body.identityProviderAlias or "").strip() or None,
            directory_group=(body.directoryGroup or "").strip() or None,
            attribute_key=(body.attributeKey or "").strip() or None,
            attribute_operator=body.attributeOperator,
            attribute_value=(body.attributeValue or "").strip() or None,
            role_id=clean_role_id,
            scope_instance_id=body.scopeInstanceId or None,
        )
        db.add(rule)
        db.flush()
        db.add(AuditEvent(
            actor=actor.subject,
            action="provisioning-rule:create",
            target=rule.id,
            result="Changed",
            source="Admin API",
            category="Provisioning",
            metadata_json={"name": rule.name, "roleId": rule.role_id, "scopeInstanceId": rule.scope_instance_id, "isDefault": rule.is_default},
        ))
        db.commit()
        return _serialize_rule(rule, db)


@router.patch("/identity/provisioning-rules/{rule_id}")
def update_provisioning_rule(rule_id: str, body: ProvisioningRuleWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        rule = db.get(ProvisioningRule, rule_id)
        if not rule:
            raise HTTPException(status_code=404, detail="Provisioning rule not found")
        clean_role_id = (body.roleId or "").strip() or None
        if clean_role_id:
            role = db.get(Role, clean_role_id)
            if not role or role.status != "Active":
                raise HTTPException(status_code=422, detail="Choose an active role for provisioning")
        if body.scopeInstanceId and not db.get(ScopeInstance, body.scopeInstanceId):
            raise HTTPException(status_code=422, detail="Selected scope instance does not exist")
        rule.name = body.name
        rule.description = body.description
        rule.priority = body.priority
        rule.is_default = body.isDefault
        rule.status = body.status
        rule.type = "Default" if body.isDefault else "Conditional"
        rule.identity_provider_alias = (body.identityProviderAlias or "").strip() or None
        rule.directory_group = (body.directoryGroup or "").strip() or None
        rule.attribute_key = (body.attributeKey or "").strip() or None
        rule.attribute_operator = body.attributeOperator
        rule.attribute_value = (body.attributeValue or "").strip() or None
        rule.role_id = clean_role_id
        rule.scope_instance_id = body.scopeInstanceId or None
        db.add(AuditEvent(
            actor=actor.subject,
            action="provisioning-rule:update",
            target=rule.id,
            result="Changed",
            source="Admin API",
            category="Provisioning",
            metadata_json={"name": rule.name, "status": rule.status},
        ))
        db.commit()
        return _serialize_rule(rule, db)


@router.delete("/identity/provisioning-rules/{rule_id}")
def delete_provisioning_rule(rule_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        rule = db.get(ProvisioningRule, rule_id)
        if not rule:
            raise HTTPException(status_code=404, detail="Provisioning rule not found")
        db.delete(rule)
        db.add(AuditEvent(actor=actor.subject, action="provisioning-rule:delete", target=rule_id, result="Changed", source="Admin API", category="Provisioning"))
        db.commit()
    return {"success": True}


@router.post("/identity/provision")
def provision_on_login(body: LoginProvisionRequest | None = None, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    """Execute idempotent first-time provisioning on successful login.

    Regular users can only provision themselves using their verified JWT claims.
    Platform admins / service accounts may pass an explicit subject for directory/onboarding hooks.
    """
    opts = body or LoginProvisionRequest()
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    is_entra = False
    entra_oid: str | None = None
    entra_tid: str | None = None
    corr_alias: str | None = None
    if opts.subject and opts.subject != actor.subject:
        if not actor.platform_admin and actor.claims.get("service_account") is not True:
            raise HTTPException(status_code=403, detail="Cannot provision another user")
        subject = opts.subject
        email = opts.email
        display_name = opts.displayName
        idp_alias = opts.identityProviderAlias
        groups = opts.groups
        attributes = opts.attributes
        issuer = None
        ad_guid = None
    else:
        subject = actor.subject
        email = actor.email
        display_name = str(actor.claims.get("name") or actor.claims.get("preferred_username") or email or subject)
        idp_alias = str(actor.claims.get("identity_provider") or "")
        claim_groups = actor.claims.get("groups") or []
        groups = list(claim_groups) if isinstance(claim_groups, list) else []
        attributes = {**{k: v for k, v in actor.claims.items() if k not in {"exp", "iat", "jti", "sub", "iss", "aud"}}}
        issuer = str(actor.claims.get("iss") or "").strip().rstrip("/") or None
        ad_guid = normalize_ad_guid(actor.claims.get("ad_object_guid"))
        raw_oid = str(actor.claims.get("oid") or "").strip() or None
        is_entra = bool(issuer and "login.microsoftonline.com" in issuer.lower())
        entra_oid = raw_oid if is_entra else None
        from app.services.identity_correlation import extract_entra_tenant_id, resolve_entra_provider_alias, resolve_ldap_provider_alias
        entra_tid = (str(actor.claims.get("tid") or "").strip() or extract_entra_tenant_id(issuer)) if is_entra else None
        # Resolve exact server-side Entra connection ID (`entra_id:<idp_id>`) from verified tenant/issuer.
        corr_alias = resolve_entra_provider_alias(central, entra_tid, issuer=issuer, app_id=app.id) if (entra_oid and entra_tid) else None
        if not corr_alias and ad_guid:
            # Resolve exact server-side LDAP connection ID (`ldap:<idp_id>`) for brokered AD objectGUID correlation.
            corr_alias = resolve_ldap_provider_alias(central, app_id=app.id, idp_alias=idp_alias or None)

    with tenant_db(app.id, central) as db:
        return provision_user_on_login(
            db=db,
            app_id=app.id,
            subject=subject,
            email=email,
            display_name=display_name,
            idp_alias=idp_alias or None,
            groups=groups,
            attributes=attributes,
            actor_subject=actor.subject,
            issuer=issuer,
            ad_object_guid=ad_guid,
            external_id=entra_oid if (entra_oid and entra_tid) else None,
            provider_alias=corr_alias,
            tenant_id=entra_tid if is_entra else None,
        )


@router.post("/users/{user_id}/revoke-access")
def revoke_user_access(
    user_id: str,
    body: RevokeAccessRequest,
    request: Request = None,
    appId: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_capability("users:revoke")),
):
    """Emergency access revocation overrides immutable system-managed assignments without deleting audit history.

    Commits local revocation, audit record, and durable outbox operations atomically in ONE transaction
    so Keycloak, Redis, or webhook failures can never prevent or lose local access revocation.
    """
    from app.services.outbox import enqueue_outbox_operation, enqueue_webhook_outbox_events, process_pending_outbox

    app_id = resolve_target_application(request, central, actor, explicit_app_id=appId).id

    settings = get_settings()
    do_kc = bool(not settings.is_on_premises and settings.keycloak_admin_client_secret)
    with tenant_db(app_id, central) as db:
        user = db.get(User, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        assert_actor_can_manage_user(db, actor, user.id, required_capability="users:revoke", operation="revoke")
        now = datetime.now(timezone.utc)
        user.access_revoked = True
        user.status = "Paused"
        user.revoked_reason = body.reason
        user.revoked_at = now
        user_subject = user.subject
        rev_ts = int(now.timestamp())
        db.add(AuditEvent(
            actor=actor.subject,
            subject=user_subject,
            action="user:access-revoked",
            target=user_subject,
            result="Denied",
            source="Admin API",
            category="Security",
            metadata_json={"reason": body.reason, "userId": user.id},
        ))
        rev_epoch = int(now.timestamp() * 1_000_000)
        kc_entry = None
        if do_kc:
            kc_entry = enqueue_outbox_operation(
                db,
                event_type="user.logout",
                target_system="keycloak_logout",
                target_ref=user_subject,
                payload={"userId": user.id, "subject": user_subject, "reason": body.reason, "revokedAt": now.isoformat(), "revocationEpoch": rev_epoch},
                idempotency_key=f"kc-logout:{user.id}:{rev_epoch}",
            )
        wh_entries = enqueue_webhook_outbox_events(
            db,
            "user.revoked",
            {"userId": user.id, "subject": user_subject, "reason": body.reason, "revokedBy": actor.subject},
            idempotency_scope=f"{user.id}:{rev_ts}",
        )
        # ONE atomic commit: revocation + audit + durable outbox rows survive any crash or downstream failure.
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass

        kc_logout = None
        if kc_entry is not None:
            kc_entry_id = kc_entry.id
            from app.services.outbox import _claim_entries, _finalize_entry, _sanitize_error
            last_err = ""
            ok = False
            for attempt in range(1, 4):
                try:
                    res = KeycloakAdminClient().logout_user_sessions(user_subject)
                    kc_logout = res
                    ok = bool(res.get("revoked", res.get("ok", True))) if isinstance(res, dict) else True
                    last_err = "" if ok else _sanitize_error(str(res.get("message") or "Keycloak logout failed"))
                    break
                except Exception as exc:
                    last_err = _sanitize_error(str(exc))
                    if attempt < 3:
                        import time
                        time.sleep(0.05 * attempt)
            try:
                claimed = _claim_entries(db, limit=1, include_failed=False, entry_id=kc_entry_id)
                if claimed:
                    row = db.get(type(kc_entry), kc_entry_id)
                    if row is not None:
                        _finalize_entry(db, row, ok, last_err, actor.subject, datetime.now(timezone.utc))
                        db.commit()
            except Exception:
                db.rollback()
            if not ok:
                kc_logout = {"ok": False, "attempts": 3, "error": last_err, "outboxId": kc_entry_id}
                db.add(AuditEvent(
                    actor=actor.subject,
                    subject=user_subject,
                    action="user:upstream-logout-failed",
                    target=user_subject,
                    result="Denied",
                    source="Admin API",
                    category="Security",
                    metadata_json={"userId": user.id, "attempts": 3, "error": last_err, "outboxId": kc_entry_id},
                ))
                db.commit()

        if wh_entries:
            try:
                process_pending_outbox(db, limit=len(wh_entries), actor_subject=actor.subject)
            except Exception:
                db.rollback()
        return {"revoked": True, "userId": user.id, "status": user.status, "upstreamLogout": kc_logout, "outboxEnqueued": (1 if kc_entry else 0) + len(wh_entries)}


@router.post("/users/{user_id}/restore-access")
def restore_user_access(
    user_id: str,
    request: Request = None,
    appId: str | None = None,
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_capability("users:revoke")),
):
    from app.services.outbox import enqueue_webhook_outbox_events, process_pending_outbox

    app_id = resolve_target_application(request, central, actor, explicit_app_id=appId).id

    with tenant_db(app_id, central) as db:
        user = db.get(User, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        assert_actor_can_manage_user(db, actor, user.id, required_capability="users:revoke", operation="restore")
        now = datetime.now(timezone.utc)
        user.access_revoked = False
        user.status = "Active"
        user.revoked_reason = None
        user.revoked_at = None
        db.add(AuditEvent(
            actor=actor.subject,
            action="user:access-restored",
            target=user.subject,
            result="Changed",
            source="Admin API",
            category="Security",
            metadata_json={"userId": user.id},
        ))
        # Atomically supersede any queued keycloak_logout operations from prior revocations.
        from app.models.tenant import LifecycleOutbox
        pending_logouts = list(db.scalars(
            select(LifecycleOutbox).where(
                LifecycleOutbox.target_system == "keycloak_logout",
                LifecycleOutbox.status == "Pending",
                LifecycleOutbox.target_ref == user.subject,
            )
        ).all())
        for pl in pending_logouts:
            pl.status = "Completed"
            pl.completed_at = now
            pl.last_error = "Superseded by user access restoration"
            pl.updated_at = now
            db.add(AuditEvent(
                actor=actor.subject,
                subject=user.subject,
                action="outbox:superseded:user.logout",
                target=f"keycloak_logout:{user.subject}",
                result="Changed",
                source="Lifecycle Outbox",
                category="Lifecycle",
                metadata_json={"outboxId": pl.id, "userId": user.id},
            ))
        wh_entries = enqueue_webhook_outbox_events(
            db,
            "user.restored",
            {"userId": user.id, "subject": user.subject, "restoredBy": actor.subject},
            idempotency_scope=f"{user.id}:{int(now.timestamp())}",
        )
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass
        if wh_entries:
            try:
                process_pending_outbox(db, limit=len(wh_entries), actor_subject=actor.subject)
            except Exception:
                db.rollback()
        return {"restored": True, "userId": user.id, "status": user.status}
