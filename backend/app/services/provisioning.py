"""First-Time User Provisioning service with transactional, idempotent, immutable role-scope assignment."""
from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.audit import redact_sensitive
from app.models.tenant import (
    AuditEvent,
    ProvisioningRule,
    Role,
    RoleScopeAssignment,
    ScopeInstance,
    User,
    UserRole,
)
from app.services.cache import cache
from app.services.identity_correlation import find_correlated_user, link_verified_identity


def _extract_attr(attributes: dict, key: str) -> object:
    current: object = attributes
    for segment in key.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(segment)
    return current


def _attribute_matches(rule: ProvisioningRule, attributes: dict) -> bool:
    if not rule.attribute_key:
        return True
    actual = _extract_attr(attributes, rule.attribute_key)
    expected = rule.attribute_value or ""
    op = (rule.attribute_operator or "eq").lower()
    if op == "eq":
        return str(actual if actual is not None else "").lower() == expected.lower()
    if op == "ne":
        return str(actual if actual is not None else "").lower() != expected.lower()
    if op == "contains":
        if isinstance(actual, (list, tuple, set)):
            return any(expected.lower() == str(item).lower() for item in actual)
        return expected.lower() in str(actual or "").lower()
    if op == "starts_with":
        return str(actual or "").lower().startswith(expected.lower())
    if op == "in":
        options = [item.strip().lower() for item in expected.split(",") if item.strip()]
        return str(actual if actual is not None else "").lower() in options
    return False


def match_provisioning_rule(
    db: Session,
    idp_alias: str | None,
    groups: list[str],
    attributes: dict,
) -> ProvisioningRule | None:
    """Select the highest-priority active provisioning rule matching the user's IdP, groups, and attributes.
    Specific rules are evaluated before default fallback rules."""
    rules = db.scalars(
        select(ProvisioningRule)
        .where(ProvisioningRule.status == "Active")
        .order_by(ProvisioningRule.is_default.asc(), ProvisioningRule.priority.asc(), ProvisioningRule.id.asc())
    ).all()
    normalized_groups = {g.strip().lower() for g in (groups or []) if isinstance(g, str) and g.strip()}
    normalized_idp = (idp_alias or "").strip().lower()

    for rule in rules:
        if rule.is_default:
            continue
        if rule.identity_provider_alias and rule.identity_provider_alias.strip().lower() != normalized_idp:
            continue
        if rule.directory_group and rule.directory_group.strip().lower() not in normalized_groups:
            continue
        if not _attribute_matches(rule, attributes):
            continue
        return rule

    # Fallback only to an explicitly configured active default rule (never hardcoded).
    return next((r for r in rules if r.is_default), None)


def has_immutable_assignment(db: Session, user_id: str) -> bool:
    ur = db.scalar(select(UserRole.id).where(UserRole.user_id == user_id, UserRole.is_immutable.is_(True)))
    rsa = db.scalar(select(RoleScopeAssignment.id).where(RoleScopeAssignment.user_id == user_id, RoleScopeAssignment.is_immutable.is_(True)))
    return bool(ur or rsa)


def role_has_immutable_references(db: Session, role_id: str) -> bool:
    return bool(
        db.scalar(select(UserRole.id).where(UserRole.role_id == role_id, UserRole.is_immutable.is_(True)))
        or db.scalar(select(RoleScopeAssignment.id).where(RoleScopeAssignment.role_id == role_id, RoleScopeAssignment.is_immutable.is_(True)))
        or db.scalar(select(ProvisioningRule.id).where(ProvisioningRule.role_id == role_id))
    )


def scope_instance_has_immutable_references(db: Session, scope_instance_id: str) -> bool:
    return bool(
        db.scalar(select(RoleScopeAssignment.id).where(RoleScopeAssignment.scope_instance_id == scope_instance_id, RoleScopeAssignment.is_immutable.is_(True)))
        or db.scalar(select(ProvisioningRule.id).where(ProvisioningRule.scope_instance_id == scope_instance_id))
    )


def scope_has_immutable_references(db: Session, scope_id: str) -> bool:
    instance_ids = list(db.scalars(select(ScopeInstance.id).where(ScopeInstance.scope_id == scope_id)).all())
    if not instance_ids:
        return False
    return bool(
        db.scalar(select(RoleScopeAssignment.id).where(RoleScopeAssignment.scope_instance_id.in_(instance_ids), RoleScopeAssignment.is_immutable.is_(True)))
        or db.scalar(select(ProvisioningRule.id).where(ProvisioningRule.scope_instance_id.in_(instance_ids)))
    )


def provision_user_on_login(
    db: Session,
    app_id: str,
    subject: str,
    email: str | None = None,
    display_name: str | None = None,
    idp_alias: str | None = None,
    groups: list[str] | None = None,
    attributes: dict | None = None,
    actor_subject: str | None = None,
    issuer: str | None = None,
    ad_object_guid: str | None = None,
    external_id: str | None = None,
    provider_alias: str | None = None,
    tenant_id: str | None = None,
) -> dict:
    """Transactional, idempotent first-time user provisioning.

    - If the user is already provisioned (or holds immutable assignments), returns immediately
      WITHOUT modifying or overwriting the initial assignment.
    - If access was revoked or user is deactivated, denies immediately.
    - If no valid active provisioning rule matches, logs a Denied audit event and raises 403.
    - Otherwise assigns the rule's role (+ optional scope instance) as immutable & System-managed.
    """
    actor = actor_subject or subject
    safe_groups = list(groups or [])
    safe_attrs = dict(attributes or {})
    if email and "email" not in safe_attrs:
        safe_attrs["email"] = email

    existing_user = find_correlated_user(
        db,
        subject,
        issuer,
        ad_object_guid,
        external_id=external_id,
        provider_alias=provider_alias,
        tenant_id=tenant_id,
    )

    if existing_user:
        if existing_user.access_revoked or existing_user.deleted_in_source or existing_user.status != "Active":
            db.add(AuditEvent(
                actor=actor,
                action="provisioning:denied-revoked",
                target=existing_user.id,
                result="Denied",
                source="Provisioning Engine",
                category="Provisioning",
                metadata_json={"subject": subject, "accessRevoked": existing_user.access_revoked, "status": existing_user.status},
            ))
            db.commit()
            raise HTTPException(status_code=403, detail="User access has been revoked or deactivated")

        if existing_user.provisioned_at or has_immutable_assignment(db, existing_user.id):
            link_verified_identity(db, existing_user, issuer=issuer, subject=subject, provider_alias=provider_alias, external_id=external_id, ad_guid=ad_object_guid, tenant_id=tenant_id, actor_subject=actor)
            db.add(AuditEvent(
                actor=actor,
                action="provisioning:already-provisioned",
                target=existing_user.id,
                result="Allowed",
                source="Provisioning Engine",
                category="Provisioning",
                metadata_json={"subject": subject, "ruleId": existing_user.provisioned_by_rule_id},
            ))
            db.commit()
            return {
                "provisioned": False,
                "alreadyProvisioned": True,
                "userId": existing_user.id,
                "subject": existing_user.subject,
                "ruleId": existing_user.provisioned_by_rule_id,
                "immutable": True,
            }

    rule = match_provisioning_rule(db, idp_alias=idp_alias, groups=safe_groups, attributes=safe_attrs)
    if not rule:
        db.add(AuditEvent(
            actor=actor,
            action="provisioning:denied-no-rule",
            target=subject,
            result="Denied",
            source="Provisioning Engine",
            category="Provisioning",
            metadata_json=redact_sensitive({"subject": subject, "idpAlias": idp_alias, "groups": safe_groups}),
        ))
        db.commit()
        raise HTTPException(status_code=403, detail="No valid user provisioning rule matches this identity; access denied")

    role = db.get(Role, rule.role_id) if rule.role_id else None
    if rule.role_id and (not role or role.status != "Active"):
        db.add(AuditEvent(
            actor=actor,
            action="provisioning:denied-invalid-role",
            target=rule.id,
            result="Denied",
            source="Provisioning Engine",
            category="Provisioning",
            metadata_json={"subject": subject, "roleId": rule.role_id},
        ))
        db.commit()
        raise HTTPException(status_code=403, detail="Matched provisioning rule references an inactive or missing role")

    scope_instance = db.get(ScopeInstance, rule.scope_instance_id) if rule.scope_instance_id else None
    if rule.scope_instance_id and not scope_instance:
        db.add(AuditEvent(
            actor=actor,
            action="provisioning:denied-invalid-scope",
            target=rule.id,
            result="Denied",
            source="Provisioning Engine",
            category="Provisioning",
            metadata_json={"subject": subject, "scopeInstanceId": rule.scope_instance_id},
        ))
        db.commit()
        raise HTTPException(status_code=403, detail="Matched provisioning rule references a missing scope instance")

    now = datetime.now(timezone.utc)
    try:
        user = existing_user
        if not user:
            user = User(
                subject=subject,
                email=email,
                name=(display_name or email or subject)[:180],
                description=email or f"Provisioned via {rule.name}",
                status="Active",
                type="Human",
                external_source=idp_alias or "oidc",
                config=redact_sensitive({"idpAlias": idp_alias or "", "groups": safe_groups}),
                provisioned_at=now,
                provisioned_by_rule_id=rule.id,
                access_revoked=False,
            )
            db.add(user)
            db.flush()
        else:
            user.provisioned_at = now
            user.provisioned_by_rule_id = rule.id

        link_verified_identity(db, user, issuer=issuer, subject=subject, provider_alias=provider_alias, external_id=external_id, ad_guid=ad_object_guid, tenant_id=tenant_id, actor_subject=actor)

        if role and scope_instance:
            existing_rsa = db.scalar(
                select(RoleScopeAssignment).where(
                    RoleScopeAssignment.user_id == user.id,
                    RoleScopeAssignment.role_id == role.id,
                    RoleScopeAssignment.scope_instance_id == scope_instance.id,
                )
            )
            if not existing_rsa:
                db.add(RoleScopeAssignment(
                    user_id=user.id,
                    role_id=role.id,
                    scope_instance_id=scope_instance.id,
                    is_immutable=True,
                    managed_by="System",
                    provisioning_rule_id=rule.id,
                ))
        elif role:
            existing_ur = db.scalar(
                select(UserRole).where(UserRole.user_id == user.id, UserRole.role_id == role.id)
            )
            if not existing_ur:
                db.add(UserRole(
                    user_id=user.id,
                    role_id=role.id,
                    assigned_by="system:provisioning",
                    is_immutable=True,
                    managed_by="System",
                    provisioning_rule_id=rule.id,
                ))

        db.add(AuditEvent(
            actor=actor,
            action="provisioning:assigned",
            target=f"{user.subject}:{role.name if role else 'allowlist'}",
            result="Allowed",
            source="Provisioning Engine",
            category="Provisioning",
            metadata_json={
                "ruleId": rule.id,
                "ruleName": rule.name,
                "roleId": role.id if role else None,
                "roleName": role.name if role else None,
                "scopeInstanceId": scope_instance.id if scope_instance else None,
                "scopeValue": scope_instance.value if scope_instance else "Global",
                "immutable": True,
                "managedBy": "System",
                "allowlistOnly": role is None,
            },
        ))
        db.commit()
        cache.invalidate_app(app_id)
    except IntegrityError:
        db.rollback()
        # Concurrent first-login race resolved idempotently: re-read user state.
        reread = db.scalar(select(User).where(User.subject == subject))
        if reread:
            return {
                "provisioned": False,
                "alreadyProvisioned": True,
                "userId": reread.id,
                "subject": reread.subject,
                "ruleId": reread.provisioned_by_rule_id,
                "immutable": True,
            }
        raise

    return {
        "provisioned": True,
        "alreadyProvisioned": False,
        "userId": user.id,
        "subject": user.subject,
        "roleId": role.id if role else None,
        "roleName": role.name if role else None,
        "scopeInstanceId": scope_instance.id if scope_instance else None,
        "scopeValue": scope_instance.value if scope_instance else "Global",
        "ruleId": rule.id,
        "ruleName": rule.name,
        "immutable": True,
        "managedBy": "System",
        "allowlistOnly": role is None,
    }
