from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.naming import normalize_permission_name, to_snake_case
from app.core.security import Principal, assert_actor_authority, get_actor_authority, require_admin, require_capability
from app.models.tenant import (
    Action,
    AuditEvent,
    Group,
    GroupRoleMapping,
    GroupRoleScopeAssignment,
    Permission,
    Policy,
    Resource,
    ResourceAction,
    ResourceEndpoint,
    ResourceScopeAction,
    Role,
    RolePermission,
    RolePolicy,
    RoleScope,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    ScopeType,
    User,
    UserGroup,
    UserIdentity,
    UserRole,
)
from app.services.cache import cache
from app.services.decisions import _assignment_active, evaluate
from app.api.schemas import DecisionRequest
from app.services.lifecycle_webhooks import dispatch_lifecycle_event
from app.services.provisioning import scope_instance_has_immutable_references
from app.services.tenants import resolve_target_application, tenant_db


router = APIRouter(tags=["Dynamic RBAC & Hierarchy"])


class ScopeTypeWrite(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""
    resolverKey: str = Field(min_length=1, max_length=180)
    parentId: str | None = None
    inheritPermissions: bool = True
    hierarchyOrder: int = 1
    type: str = Field(default="Dynamic", pattern="^(Dynamic|Custom|System)$")


class ScopeTypePatch(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=180)
    description: str | None = None
    resolverKey: str | None = Field(default=None, min_length=1, max_length=180)
    parentId: str | None = None
    inheritPermissions: bool | None = None


def _is_system_locked(row) -> bool:
    return str(getattr(row, "type", "") or "").strip().lower() in {"system", "built-in"}


def _compute_depth_map(rows: list) -> dict[str, int]:
    """Compute 1-indexed hierarchy depth (top/root = 1, child = 2, grandchild = 3, ...) with cycle protection."""
    by_id = {r.id: r for r in rows}
    cache_depth: dict[str, int] = {}

    def depth(node_id: str, seen: set[str]) -> int:
        if node_id in cache_depth:
            return cache_depth[node_id]
        if node_id in seen:
            return 1
        node = by_id.get(node_id)
        if not node or not node.parent_id or node.parent_id not in by_id:
            cache_depth[node_id] = 1
            return 1
        d = 1 + depth(node.parent_id, seen | {node_id})
        cache_depth[node_id] = d
        return d

    for r in rows:
        depth(r.id, set())
    return cache_depth


class ScopeInstanceWrite(BaseModel):
    value: str = Field(min_length=1, max_length=180)
    displayName: str | None = None
    parentId: str | None = None
    inheritFromParent: bool = True
    metadata: dict = Field(default_factory=dict)


class ScopedUserAssignmentWrite(BaseModel):
    userId: str
    roleId: str
    scopeInstanceId: str | None = None
    validFrom: datetime | None = None
    validUntil: datetime | None = None
    expiresAt: datetime | None = None


class ScopedGroupAssignmentWrite(BaseModel):
    groupId: str
    roleId: str
    scopeInstanceId: str | None = None
    validFrom: datetime | None = None
    validUntil: datetime | None = None
    expiresAt: datetime | None = None


class RoleSettingsUpdate(BaseModel):
    description: str | None = None
    status: str | None = Field(default=None, pattern="^(Active|Draft|Paused)$")
    scopeAccessMode: str | None = Field(default=None, pattern="^(global|scoped|none|legacy)$")
    scopeIds: list[str] | None = None
    permissions: list[str] | None = None
    assignmentSettings: dict | None = None


DEFAULT_ASSIGNMENT_SETTINGS: dict = {
    "allowDirectAssignment": True,
    "allowGroupAssignment": True,
    "allowRoleInheritance": True,
    "allowDelegatedAdmin": False,
    "restrictions": "",
    "requireExpiration": False,
    "defaultExpirationDays": None,
    "protectLastHolder": False,
}


def _merged_assignment_settings(role: Role) -> dict:
    raw = getattr(role, "assignment_settings", None) or {}
    return {**DEFAULT_ASSIGNMENT_SETTINGS, **raw}


def _resolve_time_bounds(body) -> tuple[datetime | None, datetime | None]:
    valid_from = getattr(body, "validFrom", None)
    valid_until = getattr(body, "validUntil", None) or getattr(body, "expiresAt", None)
    if valid_from is not None and valid_until is not None:
        vf_utc = valid_from if valid_from.tzinfo else valid_from.replace(tzinfo=timezone.utc)
        vu_utc = valid_until if valid_until.tzinfo else valid_until.replace(tzinfo=timezone.utc)
        if vu_utc <= vf_utc:
            raise HTTPException(status_code=422, detail="validUntil must be later than validFrom")
    return valid_from, valid_until


def _assignment_effective_status(row, now: datetime) -> str:
    if getattr(row, "revoked_at", None) is not None or str(getattr(row, "status", "Active")) == "Revoked":
        return "Revoked"
    vf = getattr(row, "valid_from", None)
    if vf is not None:
        vf_utc = vf if vf.tzinfo else vf.replace(tzinfo=timezone.utc)
        if vf_utc > now:
            return "Scheduled"
    exp = getattr(row, "valid_until", None)
    if exp is None:
        exp = getattr(row, "expires_at", None)
    if exp is not None:
        exp_utc = exp if exp.tzinfo else exp.replace(tzinfo=timezone.utc)
        if exp_utc <= now:
            return "Expired"
    return str(getattr(row, "status", "Active") or "Active")


def _ensure_not_last_protected_holder(db: Session, role: Role, row, kind: str) -> None:
    """Prevent revoking/deleting the last active holder when role assignment_settings.protectLastHolder is True."""
    if not _merged_assignment_settings(role).get("protectLastHolder"):
        return
    now = datetime.now(timezone.utc)
    if _assignment_effective_status(row, now) != "Active":
        return
    scope_id = getattr(row, "scope_instance_id", None)
    if kind == "user-scoped" and scope_id:
        active_holders = [
            r for r in db.scalars(
                select(RoleScopeAssignment).where(
                    RoleScopeAssignment.role_id == role.id,
                    RoleScopeAssignment.scope_instance_id == scope_id,
                    RoleScopeAssignment.id != row.id,
                )
            ).all()
            if _assignment_effective_status(r, now) == "Active"
        ]
        if not active_holders:
            raise HTTPException(
                status_code=409,
                detail=f"Cannot remove the last active '{role.name}' holder in this scope",
            )
    elif kind == "user-global":
        active_holders = [
            r for r in db.scalars(
                select(UserRole).where(
                    UserRole.role_id == role.id,
                    UserRole.id != row.id,
                )
            ).all()
            if _assignment_effective_status(r, now) == "Active"
        ]
        if not active_holders:
            raise HTTPException(
                status_code=409,
                detail=f"Cannot remove the last active '{role.name}' holder",
            )


def _assert_actor_assignment_boundary(
    db: Session,
    actor: Principal,
    role: Role,
    scope_instance_id: str | None,
    operation: str = "assign",
) -> None:
    """Enforce mandatory permission, capability, and scope-instance boundaries for delegated administrators."""
    assert_actor_authority(
        db,
        actor,
        target_scope_instance_id=scope_instance_id,
        target_role=role,
        operation=operation,
    )


def _validate_assignment_boundaries(
    db: Session,
    role: Role,
    scope_instance_id: str | None,
    expires_at: datetime | None,
    actor: Principal,
    target_kind: str,
) -> ScopeInstance | None:
    """Enforce role scope compatibility, assignment settings, expiration, and mandatory anti-privilege-escalation."""
    if role.status != "Active" or _is_system_locked(role):
        raise HTTPException(status_code=422, detail="Role is inactive or system-locked and cannot be assigned")

    settings = _merged_assignment_settings(role)
    if target_kind == "user" and not settings.get("allowDirectAssignment", True):
        raise HTTPException(status_code=403, detail=f"Direct user assignment is disabled for role '{role.name}'")
    if target_kind == "group" and not settings.get("allowGroupAssignment", True):
        raise HTTPException(status_code=403, detail=f"Group assignment is disabled for role '{role.name}'")

    now = datetime.now(timezone.utc)
    if settings.get("requireExpiration") and not expires_at:
        raise HTTPException(status_code=422, detail=f"Role '{role.name}' requires an expiration date for assignments")
    if expires_at is not None:
        exp_utc = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)
        if exp_utc <= now:
            raise HTTPException(status_code=422, detail="Expiration date must be in the future")

    # Scope mode validation
    mode = str(getattr(role, "scope_access_mode", "legacy") or "legacy").lower()
    if mode == "none":
        raise HTTPException(status_code=422, detail=f"Role '{role.name}' has scope access set to No Access and cannot be assigned")

    inst = None
    if scope_instance_id:
        inst = db.get(ScopeInstance, scope_instance_id)
        if not inst:
            raise HTTPException(status_code=422, detail="Unknown scope instance")
        if mode == "scoped":
            allowed_scope_ids = set(db.scalars(select(RoleScope.scope_id).where(RoleScope.role_id == role.id)).all())
            if not allowed_scope_ids:
                raise HTTPException(status_code=422, detail=f"Role '{role.name}' is Scoped but has no allowed scopes configured")
            if inst.scope_id not in allowed_scope_ids:
                raise HTTPException(status_code=422, detail="Selected scope instance does not match the role's allowed scopes")
    elif mode == "scoped":
        raise HTTPException(status_code=422, detail=f"Role '{role.name}' requires selecting a scope instance (global assignment not permitted)")

    # Mandatory anti-privilege-escalation & scope boundary (cannot be disabled by any administrator)
    _assert_actor_assignment_boundary(db, actor, role, scope_instance_id, operation="assign")
    return inst


class GroupMembershipWrite(BaseModel):
    userId: str
    groupId: str


class ResourceScopeToggleWrite(BaseModel):
    resourceActionId: str
    scopeIds: list[str]


class RoleScopesWrite(BaseModel):
    scopeIds: list[str]


class ScopeRoleToggleWrite(BaseModel):
    enabled: bool


class ScopePolicyWrite(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""
    effect: str = Field(default="Allow", pattern="^(Allow|Deny)$")
    type: str = Field(default="Scope", pattern="^(Conditional|Unconditional|Scope|Time-based|System)$")
    priority: int = Field(default=100, ge=1, le=10000)
    unconditional: bool = True
    allowWithoutRole: bool = False
    scopeInstanceId: str | None = None
    resourceId: str | None = None
    actionId: str | None = None
    roleId: str | None = None
    groupId: str | None = None
    subjectId: str | None = None


def _would_create_cycle(db: Session, model, item_id: str | None, parent_id: str | None) -> bool:
    if not parent_id:
        return False
    if item_id and parent_id == item_id:
        return True
    visited = {item_id} if item_id else set()
    current = parent_id
    while current:
        if current in visited:
            return True
        visited.add(current)
        node = db.get(model, current)
        current = node.parent_id if node else None
    return False


@router.get("/scope-types")
def list_scope_types(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        rows = db.scalars(select(ScopeType).order_by(ScopeType.hierarchy_order.asc(), ScopeType.name.asc())).all()
        depths = _compute_depth_map(rows)
        items = [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "resolverKey": r.resolver_key,
                "parentId": r.parent_id,
                "inheritPermissions": r.inherit_permissions,
                "hierarchyOrder": depths.get(r.id, 1),
                "level": depths.get(r.id, 1),
                "type": r.type,
                "isSystem": _is_system_locked(r),
                "status": r.status,
            }
            for r in rows
        ]
        items.sort(key=lambda x: (x["level"], x["name"].lower()))
        return items


@router.post("/scope-types", status_code=201)
def create_scope_type(body: ScopeTypeWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        all_types = db.scalars(select(ScopeType)).all()
        depths = _compute_depth_map(all_types)
        level = 1
        if body.parentId:
            if not db.get(ScopeType, body.parentId):
                raise HTTPException(status_code=422, detail="Parent scope type not found")
            level = depths.get(body.parentId, 1) + 1
        row = ScopeType(
            name=body.name,
            description=body.description,
            resolver_key=body.resolverKey,
            parent_id=body.parentId,
            inherit_permissions=body.inheritPermissions,
            hierarchy_order=level,
            status="Active",
            type=body.type,
        )
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, action="scope-type:create", target=row.id, result="Changed", source="Admin API", category="RBAC", metadata_json={"level": level}))
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Scope type already exists") from exc
        return {"id": row.id, "name": row.name, "level": level, "hierarchyOrder": level, "type": row.type, "isSystem": _is_system_locked(row)}


@router.patch("/scope-types/{type_id}")
def update_scope_type(type_id: str, body: ScopeTypePatch, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(ScopeType, type_id)
        if not row:
            raise HTTPException(status_code=404, detail="Scope type not found")
        if _is_system_locked(row):
            raise HTTPException(status_code=403, detail="System scope types cannot be edited")
        if body.parentId is not None:
            if body.parentId and not db.get(ScopeType, body.parentId):
                raise HTTPException(status_code=422, detail="Parent scope type not found")
            if _would_create_cycle(db, ScopeType, row.id, body.parentId or None):
                raise HTTPException(status_code=422, detail="Hierarchy cycle detected")
            row.parent_id = body.parentId or None
        if body.name is not None:
            row.name = body.name.strip()
        if body.description is not None:
            row.description = body.description.strip()
        if body.resolverKey is not None:
            row.resolver_key = body.resolverKey.strip()
        if body.inheritPermissions is not None:
            row.inherit_permissions = body.inheritPermissions
        all_types = db.scalars(select(ScopeType)).all()
        depths = _compute_depth_map(all_types)
        row.hierarchy_order = depths.get(row.id, 1)
        db.add(AuditEvent(actor=actor.subject, action="scope-type:update", target=row.id, result="Changed", source="Admin API", category="RBAC", metadata_json={"level": row.hierarchy_order}))
        db.commit()
        cache.invalidate_app(app.id)
        return {"id": row.id, "name": row.name, "level": row.hierarchy_order, "hierarchyOrder": row.hierarchy_order, "isSystem": False}


@router.delete("/scope-types/{type_id}")
def delete_scope_type(type_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(ScopeType, type_id)
        if not row:
            raise HTTPException(status_code=404, detail="Scope type not found")
        if _is_system_locked(row):
            raise HTTPException(status_code=403, detail="System scope types cannot be deleted")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="scope-type:delete", target=type_id, result="Changed", source="Admin API", category="RBAC"))
        db.commit()
    return {"success": True}


@router.get("/scopes/{scope_id}/instances")
def list_primary_scope_instances(scope_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        scope = db.get(Scope, scope_id)
        if not scope:
            raise HTTPException(status_code=404, detail="Scope not found")
        rows = db.scalars(select(ScopeInstance).where(ScopeInstance.scope_id == scope_id).order_by(ScopeInstance.value.asc())).all()
        depths = _compute_depth_map(rows)
        is_sys = _is_system_locked(scope)
        items = [
            {
                "id": r.id,
                "scopeId": r.scope_id,
                "value": r.value,
                "displayName": r.display_name or r.value,
                "parentId": r.parent_id,
                "inheritFromParent": r.inherit_from_parent,
                "level": depths.get(r.id, 1),
                "isSystem": is_sys,
                "metadata": r.metadata_json or {},
            }
            for r in rows
        ]
        items.sort(key=lambda x: (x["level"], x["value"].lower()))
        return items


@router.post("/scopes/{scope_id}/instances", status_code=201)
def create_primary_scope_instance(scope_id: str, body: ScopeInstanceWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        scope = db.get(Scope, scope_id)
        if not scope:
            raise HTTPException(status_code=404, detail="Scope not found")
        if _is_system_locked(scope):
            raise HTTPException(status_code=403, detail="System-level scopes cannot be modified")
        if body.parentId:
            parent = db.get(ScopeInstance, body.parentId)
            if not parent:
                raise HTTPException(status_code=422, detail="Parent scope instance not found")
            if _would_create_cycle(db, ScopeInstance, None, body.parentId):
                raise HTTPException(status_code=422, detail="Hierarchy cycle detected")
        row = ScopeInstance(
            scope_id=scope_id,
            value=body.value,
            display_name=body.displayName or body.value,
            parent_id=body.parentId,
            inherit_from_parent=body.inheritFromParent,
            metadata_json=body.metadata,
        )
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, action="scope-instance:create", target=row.id, result="Changed", source="Admin API", category="RBAC"))
            db.commit()
            cache.invalidate_app(app.id)
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Scope instance already exists") from exc
        return {"id": row.id, "value": row.value, "parentId": row.parent_id}


@router.get("/scope-instances")
def list_all_scope_instances(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        scopes_by_id = {s.id: s for s in db.scalars(select(Scope)).all()}
        rows = db.scalars(select(ScopeInstance).order_by(ScopeInstance.value.asc())).all()
        depths = _compute_depth_map(rows)
        items = [
            {
                "id": r.id,
                "scopeId": r.scope_id,
                "scopeName": scopes_by_id[r.scope_id].name if r.scope_id in scopes_by_id else "",
                "value": r.value,
                "displayName": r.display_name or r.value,
                "parentId": r.parent_id,
                "inheritFromParent": r.inherit_from_parent,
                "level": depths.get(r.id, 1),
                "isSystem": _is_system_locked(scopes_by_id.get(r.scope_id)),
            }
            for r in rows
        ]
        items.sort(key=lambda x: (x["level"], x["value"].lower()))
        return items


@router.delete("/scope-instances/{instance_id}")
def delete_scope_instance(instance_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(ScopeInstance, instance_id)
        if not row:
            raise HTTPException(status_code=404, detail="Scope instance not found")
        scope = db.get(Scope, row.scope_id)
        if scope and _is_system_locked(scope):
            raise HTTPException(status_code=403, detail="System-level scope instances cannot be deleted")
        if scope_instance_has_immutable_references(db, instance_id):
            db.add(AuditEvent(actor=actor.subject, action="scope-instance:delete-blocked-immutable", target=instance_id, result="Denied", source="Admin API", category="Security"))
            db.commit()
            raise HTTPException(status_code=409, detail="Cannot delete scope instance referenced by immutable assignments or provisioning rules")
        referencing_policies = db.scalars(select(Policy.id).where(Policy.scope_instance_id == instance_id)).all()
        if referencing_policies:
            db.add(AuditEvent(actor=actor.subject, action="scope-instance:delete-blocked-policy", target=instance_id, result="Denied", source="Admin API", category="Security"))
            db.commit()
            raise HTTPException(status_code=409, detail="Cannot delete scope instance while policies reference it")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="scope-instance:delete", target=instance_id, result="Changed", source="Admin API", category="RBAC"))
        db.commit()
        cache.invalidate_app(app.id)
    return {"success": True}


@router.get("/resource-scope-actions")
def list_resource_scope_actions(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        links = db.scalars(select(ResourceAction)).all()
        scopes = db.scalars(select(Scope)).all()
        toggles = db.scalars(select(ResourceScopeAction)).all()
        toggle_map: dict[str, list[str]] = {}
        for t in toggles:
            toggle_map.setdefault(t.resource_action_id, []).append(t.scope_id)
        items = []
        for link in links:
            res = db.get(Resource, link.resource_id)
            act = db.get(Action, link.action_id)
            if not res or not act:
                continue
            items.append({
                "resourceActionId": link.id,
                "resourceId": res.id,
                "resource": res.name,
                "actionId": act.id,
                "action": act.name,
                "allowedScopeIds": toggle_map.get(link.id, []),
            })
        return {
            "scopes": [{"id": s.id, "name": s.name, "inheritPermissions": s.inherit_permissions} for s in scopes],
            "resourceActions": items,
        }


@router.put("/resource-scope-actions")
def set_resource_scope_actions(body: ResourceScopeToggleWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        if not db.get(ResourceAction, body.resourceActionId):
            raise HTTPException(status_code=404, detail="Resource-action pair not found")
        existing_scope_ids = {
            t.scope_id for t in db.scalars(select(ResourceScopeAction).where(ResourceScopeAction.resource_action_id == body.resourceActionId)).all()
        }
        next_scope_ids = set(body.scopeIds)
        changed_ids = existing_scope_ids.symmetric_difference(next_scope_ids)
        for cid in changed_ids:
            sc = db.get(Scope, cid)
            if sc and _is_system_locked(sc):
                raise HTTPException(status_code=403, detail=f"System-level scope '{sc.name}' permissions cannot be modified")
        db.query(ResourceScopeAction).filter(ResourceScopeAction.resource_action_id == body.resourceActionId).delete()
        for sid in dict.fromkeys(body.scopeIds):
            if not db.get(Scope, sid):
                raise HTTPException(status_code=422, detail=f"Unknown scope ID: {sid}")
            db.add(ResourceScopeAction(resource_action_id=body.resourceActionId, scope_id=sid))
        db.add(AuditEvent(actor=actor.subject, action="scope-permission-toggle:update", target=body.resourceActionId, result="Changed", source="Admin API", category="RBAC"))
        db.commit()
        cache.invalidate_app(app.id)
    return {"updated": True, "allowedScopeIds": body.scopeIds}


@router.get("/assignments")
def list_assignments(
    search: str = Query(default=""),
    status: str = Query(default=""),
    kind: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=0, ge=0, le=500),
    request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    now = datetime.now(timezone.utc)
    q_search = search.strip().lower()
    q_status = status.strip().lower()
    q_kind = kind.strip().lower()
    with tenant_db(app.id, central) as db:
        user_global = db.scalars(select(UserRole)).all()
        user_scoped = db.scalars(select(RoleScopeAssignment)).all()
        group_global = db.scalars(select(GroupRoleMapping)).all()
        group_scoped = db.scalars(select(GroupRoleScopeAssignment)).all()
        users_by_id = {u.id: u for u in db.scalars(select(User)).all()}
        groups_by_id = {g.id: g for g in db.scalars(select(Group)).all()}
        roles_by_id = {r.id: r for r in db.scalars(select(Role)).all()}
        insts_by_id = {s.id: s for s in db.scalars(select(ScopeInstance)).all()}

        def sname(sid):
            s = insts_by_id.get(sid)
            return (s.display_name or s.value) if s else sid

        user_rows = [
            {
                "id": x.id,
                "kind": "user-global",
                "userId": x.user_id,
                "userName": users_by_id[x.user_id].name if x.user_id in users_by_id else x.user_id,
                "identitySource": (users_by_id[x.user_id].external_source or "Manual") if x.user_id in users_by_id else "Unknown",
                "roleId": x.role_id,
                "roleName": roles_by_id[x.role_id].name if x.role_id in roles_by_id else x.role_id,
                "scopeInstanceId": None,
                "scopeValue": "Global",
                "assignedBy": x.assigned_by,
                "assignedAt": x.created_at,
                "validFrom": getattr(x, "valid_from", None),
                "validUntil": getattr(x, "valid_until", getattr(x, "expires_at", None)),
                "expiresAt": getattr(x, "valid_until", getattr(x, "expires_at", None)),
                "status": _assignment_effective_status(x, now),
                "isImmutable": bool(getattr(x, "is_immutable", False)),
                "managedBy": getattr(x, "managed_by", "Manual"),
                "provisioningRuleId": getattr(x, "provisioning_rule_id", None),
            }
            for x in user_global
        ] + [
            {
                "id": x.id,
                "kind": "user-scoped",
                "userId": x.user_id,
                "userName": users_by_id[x.user_id].name if x.user_id in users_by_id else x.user_id,
                "identitySource": (users_by_id[x.user_id].external_source or "Manual") if x.user_id in users_by_id else "Unknown",
                "roleId": x.role_id,
                "roleName": roles_by_id[x.role_id].name if x.role_id in roles_by_id else x.role_id,
                "scopeInstanceId": x.scope_instance_id,
                "scopeValue": sname(x.scope_instance_id),
                "assignedBy": getattr(x, "assigned_by", "system"),
                "assignedAt": x.created_at,
                "validFrom": getattr(x, "valid_from", None),
                "validUntil": getattr(x, "valid_until", getattr(x, "expires_at", None)),
                "expiresAt": getattr(x, "valid_until", getattr(x, "expires_at", None)),
                "status": _assignment_effective_status(x, now),
                "isImmutable": bool(getattr(x, "is_immutable", False)),
                "managedBy": getattr(x, "managed_by", "Manual"),
                "provisioningRuleId": getattr(x, "provisioning_rule_id", None),
            }
            for x in user_scoped
        ]
        group_rows = [
            {
                "id": x.id,
                "kind": "group-global",
                "groupId": x.group_id,
                "groupName": groups_by_id[x.group_id].name if x.group_id in groups_by_id else x.group_id,
                "identitySource": (groups_by_id[x.group_id].external_source or "Manual") if x.group_id in groups_by_id else "Unknown",
                "roleId": x.role_id,
                "roleName": roles_by_id[x.role_id].name if x.role_id in roles_by_id else x.role_id,
                "scopeInstanceId": None,
                "scopeValue": "Global",
                "assignedBy": getattr(x, "assigned_by", "system"),
                "assignedAt": x.created_at,
                "validFrom": getattr(x, "valid_from", None),
                "validUntil": getattr(x, "valid_until", getattr(x, "expires_at", None)),
                "expiresAt": getattr(x, "valid_until", getattr(x, "expires_at", None)),
                "status": _assignment_effective_status(x, now),
                "isImmutable": False,
                "managedBy": "Manual",
            }
            for x in group_global
        ] + [
            {
                "id": x.id,
                "kind": "group-scoped",
                "groupId": x.group_id,
                "groupName": groups_by_id[x.group_id].name if x.group_id in groups_by_id else x.group_id,
                "identitySource": (groups_by_id[x.group_id].external_source or "Manual") if x.group_id in groups_by_id else "Unknown",
                "roleId": x.role_id,
                "roleName": roles_by_id[x.role_id].name if x.role_id in roles_by_id else x.role_id,
                "scopeInstanceId": x.scope_instance_id,
                "scopeValue": sname(x.scope_instance_id),
                "assignedBy": getattr(x, "assigned_by", "system"),
                "assignedAt": x.created_at,
                "validFrom": getattr(x, "valid_from", None),
                "validUntil": getattr(x, "valid_until", getattr(x, "expires_at", None)),
                "expiresAt": getattr(x, "valid_until", getattr(x, "expires_at", None)),
                "status": _assignment_effective_status(x, now),
                "isImmutable": False,
                "managedBy": "Manual",
            }
            for x in group_scoped
        ]

        def matches(row: dict) -> bool:
            if q_status and q_status != "all" and str(row.get("status", "")).lower() != q_status:
                return False
            if q_kind and q_kind != "all" and str(row.get("kind", "")).lower() != q_kind:
                return False
            if q_search:
                haystack = " ".join(
                    str(row.get(k, "") or "")
                    for k in ("userName", "groupName", "roleName", "scopeValue", "identitySource", "assignedBy", "kind")
                ).lower()
                if q_search not in haystack:
                    return False
            return True

        filtered_users = [r for r in user_rows if matches(r)]
        filtered_groups = [r for r in group_rows if matches(r)]
        total_users = len(filtered_users)
        total_groups = len(filtered_groups)
        total = total_users + total_groups

        if page_size > 0:
            combined = filtered_users + filtered_groups
            offset = (page - 1) * page_size
            window = combined[offset:offset + page_size]
            out_users = [r for r in window if str(r.get("kind", "")).startswith("user-")]
            out_groups = [r for r in window if str(r.get("kind", "")).startswith("group-")]
        else:
            out_users = filtered_users
            out_groups = filtered_groups

        return {
            "userAssignments": out_users,
            "groupAssignments": out_groups,
            "total": total,
            "totalUsers": total_users,
            "totalGroups": total_groups,
            "page": page,
            "pageSize": page_size or total,
        }


@router.post("/assignments/users", status_code=201)
def create_user_assignment(body: ScopedUserAssignmentWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_capability("roles:assign"))):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        user, role = db.get(User, body.userId), db.get(Role, body.roleId)
        if not user or not role:
            raise HTTPException(status_code=422, detail="Invalid user or role")
        is_self = user.subject == actor.subject
        if is_self and get_settings().environment != "development":
            raise HTTPException(status_code=403, detail="Self-assignment is not allowed")
        valid_from, valid_until = _resolve_time_bounds(body)
        _validate_assignment_boundaries(db, role, body.scopeInstanceId, valid_until, actor, "user")
        if body.scopeInstanceId:
            row = RoleScopeAssignment(
                user_id=user.id,
                role_id=role.id,
                scope_instance_id=body.scopeInstanceId,
                assigned_by=actor.subject,
                valid_from=valid_from,
                valid_until=valid_until,
                status="Active",
            )
        else:
            row = UserRole(
                user_id=user.id,
                role_id=role.id,
                assigned_by=actor.subject,
                valid_from=valid_from,
                valid_until=valid_until,
                status="Active",
            )
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, subject=user.subject, action="role:assign-user", target=f"{user.name}:{role.name}", result="Changed", source="Admin API", category="RBAC", metadata_json={"scopeInstanceId": body.scopeInstanceId, "validFrom": valid_from.isoformat() if valid_from else None, "validUntil": valid_until.isoformat() if valid_until else None, "expiresAt": valid_until.isoformat() if valid_until else None, "selfAssignment": is_self}))
            db.commit()
            cache.invalidate_app(app.id)
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Assignment already exists") from exc
        return {"id": row.id, "assigned": True}


@router.post("/assignments/groups", status_code=201)
def create_group_assignment(body: ScopedGroupAssignmentWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_capability("roles:assign"))):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        group, role = db.get(Group, body.groupId), db.get(Role, body.roleId)
        if not group or not role:
            raise HTTPException(status_code=422, detail="Invalid group or role")
        valid_from, valid_until = _resolve_time_bounds(body)
        _validate_assignment_boundaries(db, role, body.scopeInstanceId, valid_until, actor, "group")
        if body.scopeInstanceId:
            row = GroupRoleScopeAssignment(
                group_id=group.id,
                role_id=role.id,
                scope_instance_id=body.scopeInstanceId,
                assigned_by=actor.subject,
                valid_from=valid_from,
                valid_until=valid_until,
                status="Active",
            )
        else:
            row = GroupRoleMapping(
                group_id=group.id,
                role_id=role.id,
                assigned_by=actor.subject,
                valid_from=valid_from,
                valid_until=valid_until,
                status="Active",
            )
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, action="role:assign-group", target=f"{group.name}:{role.name}", result="Changed", source="Admin API", category="RBAC", metadata_json={"scopeInstanceId": body.scopeInstanceId, "validFrom": valid_from.isoformat() if valid_from else None, "validUntil": valid_until.isoformat() if valid_until else None, "expiresAt": valid_until.isoformat() if valid_until else None}))
            db.commit()
            cache.invalidate_app(app.id)
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Group assignment already exists") from exc
        return {"id": row.id, "mapped": True}


@router.post("/assignments/{kind}/{assignment_id}/revoke")
def revoke_assignment(kind: str, assignment_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_capability("roles:assign"))):
    models = {
        "user-global": UserRole,
        "user-scoped": RoleScopeAssignment,
        "group-global": GroupRoleMapping,
        "group-scoped": GroupRoleScopeAssignment,
    }
    model = models.get(kind)
    if not model:
        raise HTTPException(status_code=404, detail="Unknown assignment type")
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(model, assignment_id)
        if not row:
            raise HTTPException(status_code=404, detail="Assignment not found")
        if getattr(row, "is_immutable", False):
            db.add(AuditEvent(actor=actor.subject, action="assignment:immutable-revoke-blocked", target=assignment_id, result="Denied", source="Admin API", category="Security"))
            db.commit()
            raise HTTPException(status_code=403, detail="System-managed immutable assignment cannot be revoked directly; revoke the user instead")
        role_obj = db.get(Role, row.role_id)
        if role_obj:
            _assert_actor_assignment_boundary(db, actor, role_obj, getattr(row, "scope_instance_id", None), operation="revoke")
            _ensure_not_last_protected_holder(db, role_obj, row, kind)
        row.status = "Revoked"
        row.revoked_at = datetime.now(timezone.utc)
        row.revoked_by = actor.subject
        db.add(AuditEvent(actor=actor.subject, action=f"role:soft-revoke-{kind}", target=assignment_id, result="Changed", source="Admin API", category="RBAC"))
        db.commit()
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "grant.revoked", {"id": assignment_id, "kind": kind, "revokedBy": actor.subject})
        db.commit()
    return {"revoked": True, "id": assignment_id}


@router.delete("/assignments/{kind}/{assignment_id}")
def delete_assignment(kind: str, assignment_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_capability("roles:assign"))):
    models = {
        "user-global": UserRole,
        "user-scoped": RoleScopeAssignment,
        "group-global": GroupRoleMapping,
        "group-scoped": GroupRoleScopeAssignment,
    }
    model = models.get(kind)
    if not model:
        raise HTTPException(status_code=404, detail="Unknown assignment type")
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(model, assignment_id)
        if not row:
            raise HTTPException(status_code=404, detail="Assignment not found")
        if getattr(row, "is_immutable", False):
            db.add(AuditEvent(
                actor=actor.subject,
                action="assignment:immutable-modify-blocked",
                target=assignment_id,
                result="Denied",
                source="Admin API",
                category="Security",
                metadata_json={"kind": kind, "managedBy": getattr(row, "managed_by", "System")},
            ))
            db.commit()
            raise HTTPException(status_code=403, detail="System-managed immutable assignment cannot be modified or deleted")
        role_obj = db.get(Role, row.role_id)
        assert_actor_authority(
            db,
            actor,
            required_capabilities="roles:assign",
            target_scope_instance_id=getattr(row, "scope_instance_id", None),
            target_role=role_obj,
            operation="delete",
        )
        if role_obj:
            _ensure_not_last_protected_holder(db, role_obj, row, kind)
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action=f"role:revoke-{kind}", target=assignment_id, result="Changed", source="Admin API", category="RBAC"))
        db.commit()
        cache.invalidate_app(app.id)
        dispatch_lifecycle_event(db, "grant.revoked", {"id": assignment_id, "kind": kind, "revokedBy": actor.subject})
    return {"success": True}


@router.get("/group-memberships")
def list_group_memberships(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        rows = db.scalars(select(UserGroup)).all()
        users = {u.id: u.name for u in db.scalars(select(User)).all()}
        groups = {g.id: g.name for g in db.scalars(select(Group)).all()}
        return [
            {
                "id": r.id,
                "userId": r.user_id,
                "userName": users.get(r.user_id, r.user_id),
                "groupId": r.group_id,
                "groupName": groups.get(r.group_id, r.group_id),
                "createdAt": r.created_at,
            }
            for r in rows
        ]


@router.post("/group-memberships", status_code=201)
def add_group_membership(body: GroupMembershipWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_capability("members:manage"))):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        user, group = db.get(User, body.userId), db.get(Group, body.groupId)
        if not user or not group:
            raise HTTPException(status_code=422, detail="Unknown user or group")
        if group.external_source and group.external_source.lower() not in {"", "csv", "manual"}:
            raise HTTPException(status_code=403, detail=f"Membership of '{group.name}' is managed externally by {group.external_source}; update it in the source directory")
        # Prevent delegated admins from escalating users via group membership changes.
        now = datetime.now(timezone.utc)
        for gm in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.group_id == group.id)).all():
            if _assignment_active(gm, now):
                role_obj = db.get(Role, gm.role_id)
                if role_obj:
                    _assert_actor_assignment_boundary(db, actor, role_obj, None, operation="assign")
        for gsm in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.group_id == group.id)).all():
            if _assignment_active(gsm, now):
                role_obj = db.get(Role, gsm.role_id)
                if role_obj:
                    _assert_actor_assignment_boundary(db, actor, role_obj, gsm.scope_instance_id, operation="assign")
        row = UserGroup(user_id=user.id, group_id=group.id)
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, action="group-member:add", target=f"{user.name}:{group.name}", result="Changed", source="Admin API", category="RBAC"))
            db.commit()
            cache.invalidate_app(app.id)
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="User is already a member of this group") from exc
        return {"id": row.id, "added": True}


@router.delete("/group-memberships/{membership_id}")
def remove_group_membership(membership_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_capability("members:manage"))):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(UserGroup, membership_id)
        if not row:
            raise HTTPException(status_code=404, detail="Group membership not found")
        group = db.get(Group, row.group_id)
        if group and group.external_source and group.external_source.lower() not in {"", "csv", "manual"}:
            raise HTTPException(status_code=403, detail=f"Membership of '{group.name}' is managed externally by {group.external_source}; update it in the source directory")
        if group:
            now = datetime.now(timezone.utc)
            for gm in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.group_id == group.id)).all():
                if _assignment_active(gm, now):
                    role_obj = db.get(Role, gm.role_id)
                    if role_obj:
                        _assert_actor_assignment_boundary(db, actor, role_obj, None, operation="revoke")
            for gsm in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.group_id == group.id)).all():
                if _assignment_active(gsm, now):
                    role_obj = db.get(Role, gsm.role_id)
                    if role_obj:
                        _assert_actor_assignment_boundary(db, actor, role_obj, gsm.scope_instance_id, operation="revoke")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="group-member:remove", target=membership_id, result="Changed", source="Admin API", category="RBAC"))
        db.commit()
        cache.invalidate_app(app.id)
    return {"success": True}


@router.get("/scopes/{scope_id}/policies")
def list_scope_policies(scope_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        scope = db.get(Scope, scope_id)
        if not scope:
            raise HTTPException(status_code=404, detail="Scope not found")
        instance_map = {
            i.id: (i.display_name or i.value)
            for i in db.scalars(select(ScopeInstance).where(ScopeInstance.scope_id == scope_id)).all()
        }
        roles = {r.id: r.name for r in db.scalars(select(Role)).all()}
        groups = {g.id: g.name for g in db.scalars(select(Group)).all()}
        resources = {r.id: r.name for r in db.scalars(select(Resource)).all()}
        actions = {a.id: a.name for a in db.scalars(select(Action)).all()}
        rows = [
            p for p in db.scalars(select(Policy).order_by(Policy.priority.asc(), Policy.name.asc())).all()
            if p.scope_id == scope_id or (p.scope_instance_id and p.scope_instance_id in instance_map)
        ]
        return [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "effect": p.effect,
                "type": p.type,
                "isSystem": _is_system_locked(p),
                "priority": p.priority,
                "unconditional": p.unconditional,
                "allowWithoutRole": p.allow_without_role,
                "status": p.status,
                "scopeId": p.scope_id,
                "scopeInstanceId": p.scope_instance_id,
                "scopeInstanceLabel": instance_map.get(p.scope_instance_id) if p.scope_instance_id else "All instances",
                "resourceName": resources.get(p.resource_id) if p.resource_id else "All resources",
                "actionName": actions.get(p.action_id) if p.action_id else "All actions",
                "roleName": roles.get(p.role_id) if p.role_id else None,
                "groupName": groups.get(p.group_id) if p.group_id else None,
                "subjectId": p.subject_id,
            }
            for p in rows
        ]


@router.post("/scopes/{scope_id}/policies", status_code=201)
def create_scope_policy(scope_id: str, body: ScopePolicyWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_capability("policies:manage"))):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        scope = db.get(Scope, scope_id)
        if not scope:
            raise HTTPException(status_code=404, detail="Scope not found")
        if _is_system_locked(scope):
            raise HTTPException(status_code=403, detail="System-level scopes cannot be modified")
        if body.scopeInstanceId:
            inst = db.get(ScopeInstance, body.scopeInstanceId)
            if not inst or inst.scope_id != scope_id:
                raise HTTPException(status_code=422, detail="Scope instance does not belong to this scope")
        assert_actor_authority(
            db,
            actor,
            required_capabilities="policies:manage",
            target_scope_instance_id=body.scopeInstanceId or None,
            operation="create policy in",
        )
        if body.resourceId and not db.get(Resource, body.resourceId):
            raise HTTPException(status_code=422, detail="Unknown resource")
        if body.actionId and not db.get(Action, body.actionId):
            raise HTTPException(status_code=422, detail="Unknown action")
        if body.roleId and not db.get(Role, body.roleId):
            raise HTTPException(status_code=422, detail="Unknown role")
        if body.groupId and not db.get(Group, body.groupId):
            raise HTTPException(status_code=422, detail="Unknown group")
        row = Policy(
            name=body.name.strip(),
            description=body.description.strip(),
            effect=body.effect,
            priority=body.priority,
            unconditional=body.unconditional,
            allow_without_role=body.allowWithoutRole,
            status="Active",
            type=body.type,
            scope_id=scope_id,
            scope_instance_id=body.scopeInstanceId or None,
            resource_id=body.resourceId or None,
            action_id=body.actionId or None,
            role_id=body.roleId or None,
            group_id=body.groupId or None,
            subject_id=(body.subjectId or "").strip() or None,
        )
        db.add(row)
        db.flush()
        db.add(AuditEvent(
            actor=actor.subject,
            action="scope-policy:create",
            target=f"{scope.name}:{row.name}",
            result="Changed",
            source="Admin API",
            category="RBAC",
            policy_id=row.id,
        ))
        db.commit()
        cache.invalidate_app(app.id)
        return {"id": row.id, "name": row.name, "effect": row.effect, "type": row.type, "isSystem": _is_system_locked(row)}


@router.delete("/scopes/{scope_id}/policies/{policy_id}")
def delete_scope_policy(scope_id: str, policy_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_capability("policies:manage"))):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        row = db.get(Policy, policy_id)
        if not row:
            raise HTTPException(status_code=404, detail="Policy not found")
        belongs = row.scope_id == scope_id
        if not belongs and row.scope_instance_id:
            inst = db.get(ScopeInstance, row.scope_instance_id)
            belongs = bool(inst and inst.scope_id == scope_id)
        if not belongs:
            raise HTTPException(status_code=404, detail="Policy does not belong to this scope")
        if _is_system_locked(row):
            raise HTTPException(status_code=403, detail="System policies cannot be deleted")
        scope = db.get(Scope, scope_id)
        if scope and _is_system_locked(scope):
            raise HTTPException(status_code=403, detail="System-level scope policies cannot be deleted")
        assert_actor_authority(
            db,
            actor,
            required_capabilities="policies:manage",
            target_scope_instance_id=row.scope_instance_id,
            operation="delete policy in",
        )
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="scope-policy:delete", target=policy_id, result="Changed", source="Admin API", category="RBAC", policy_id=policy_id))
        db.commit()
        cache.invalidate_app(app.id)
    return {"deleted": True, "id": policy_id}


@router.get("/roles/scope-toggles")
def list_role_scope_toggles(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        scopes = db.scalars(select(Scope).order_by(Scope.name.asc())).all()
        roles = db.scalars(select(Role).order_by(Role.name.asc())).all()
        toggles = db.scalars(select(RoleScope)).all()
        toggle_map: dict[str, list[str]] = {}
        for row in toggles:
            toggle_map.setdefault(row.role_id, []).append(row.scope_id)
        perm_counts: dict[str, int] = {}
        for rp in db.scalars(select(RolePermission)).all():
            perm_counts[rp.role_id] = perm_counts.get(rp.role_id, 0) + 1
        return {
            "scopes": [
                {"id": s.id, "name": s.name, "type": s.type, "isSystem": _is_system_locked(s)}
                for s in scopes
            ],
            "roles": [
                {
                    "id": r.id,
                    "name": r.name,
                    "description": r.description,
                    "type": r.type,
                    "status": r.status,
                    "isSystem": _is_system_locked(r),
                    "permissionCount": perm_counts.get(r.id, 0),
                    "enabledScopeIds": toggle_map.get(r.id, []),
                }
                for r in roles
            ],
        }


@router.put("/roles/{role_id}/scopes")
def save_role_scopes(role_id: str, body: RoleScopesWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        role = db.get(Role, role_id)
        if not role:
            raise HTTPException(status_code=404, detail="Role not found")
        if _is_system_locked(role):
            raise HTTPException(status_code=403, detail="System roles cannot be modified")
        db.query(RoleScope).filter(RoleScope.role_id == role_id).delete()
        clean_ids = list(dict.fromkeys(body.scopeIds))
        for sid in clean_ids:
            if not db.get(Scope, sid):
                raise HTTPException(status_code=422, detail=f"Unknown scope: {sid}")
            db.add(RoleScope(role_id=role_id, scope_id=sid))
        db.add(AuditEvent(
            actor=actor.subject,
            action="role-scopes:update",
            target=role.name,
            result="Changed",
            source="Admin API",
            category="RBAC",
            metadata_json={"roleId": role_id, "scopeIds": clean_ids},
        ))
        db.commit()
        cache.invalidate_app(app.id)
    return {"updated": True, "roleId": role_id, "enabledScopeIds": clean_ids}


@router.post("/scopes/{scope_id}/roles/{role_id}/toggle")
def toggle_scope_role(scope_id: str, role_id: str, body: ScopeRoleToggleWrite, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        scope = db.get(Scope, scope_id)
        role = db.get(Role, role_id)
        if not scope or not role:
            raise HTTPException(status_code=404, detail="Scope or role not found")
        if _is_system_locked(scope):
            raise HTTPException(status_code=403, detail="System-level scopes cannot be modified")
        if _is_system_locked(role):
            raise HTTPException(status_code=403, detail="System roles cannot be modified")
        existing = db.scalar(select(RoleScope).where(RoleScope.role_id == role_id, RoleScope.scope_id == scope_id))
        if body.enabled and not existing:
            db.add(RoleScope(role_id=role_id, scope_id=scope_id))
        elif not body.enabled and existing:
            db.delete(existing)
        db.add(AuditEvent(
            actor=actor.subject,
            action="scope-role:toggle",
            target=f"{scope.name}:{role.name}",
            result="Changed",
            source="Admin API",
            category="RBAC",
            metadata_json={"scopeId": scope_id, "roleId": role_id, "enabled": body.enabled},
        ))
        db.commit()
        cache.invalidate_app(app.id)
        enabled_ids = list(db.scalars(select(RoleScope.scope_id).where(RoleScope.role_id == role_id)).all())
    return {"roleId": role_id, "scopeId": scope_id, "enabled": body.enabled, "enabledScopeIds": enabled_ids}


_DELEGATED_CAPABILITIES: list[dict] = [
    {"key": "users:invite", "label": "Invite Users", "category": "Users", "description": "Allow inviting new users into this application or scope."},
    {"key": "users:add", "label": "Add Users", "category": "Users", "description": "Allow adding/creating user records directly."},
    {"key": "users:revoke", "label": "Revoke / Restore Users", "category": "Users", "description": "Allow emergency revocation and restoration of user access."},
    {"key": "groups:manage", "label": "Manage Groups", "category": "Groups", "description": "Allow creating and updating groups."},
    {"key": "members:manage", "label": "Manage Group Members", "category": "Groups", "description": "Allow adding or removing users in groups."},
    {"key": "roles:create", "label": "Create Roles", "category": "Roles", "description": "Allow creating standard assignable roles."},
    {"key": "roles:custom_create", "label": "Create Custom Roles", "category": "Roles", "description": "Allow creating and editing custom roles (System roles stay locked)."},
    {"key": "roles:assign", "label": "Assign Roles", "category": "Roles", "description": "Allow assigning or revoking roles on users and groups."},
    {"key": "policies:manage", "label": "Manage Policies", "category": "Policies", "description": "Allow creating and attaching access policies (System policies stay locked)."},
]
_DELEGATED_KEY_SET = {c["key"]: c for c in _DELEGATED_CAPABILITIES}


class DelegatedPolicyToggleWrite(BaseModel):
    capability: str = Field(min_length=3, max_length=80)
    enabled: bool


def _policy_name_for_capability(capability: str) -> str:
    return to_snake_case(capability)


def _extract_delegated_capability(pol: Policy) -> str | None:
    if not pol or pol.status != "Active":
        return None
    for scope_key in pol.oauth_scopes or []:
        if scope_key in _DELEGATED_KEY_SET:
            return scope_key
    name = (pol.name or "").strip()
    if name.startswith("Delegated: "):
        cap = name.replace("Delegated: ", "", 1).strip()
        if cap in _DELEGATED_KEY_SET:
            return cap
    norm_name = to_snake_case(name)
    for key in _DELEGATED_KEY_SET:
        if to_snake_case(key) == norm_name:
            return key
    return None


@router.get("/roles/settings-matrix")
def role_settings_matrix(request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Return role configuration metadata where administrative capabilities are STRICTLY decoupled from scope hierarchy depth."""
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    now = datetime.now(timezone.utc)
    with tenant_db(app.id, central) as db:
        scope_types = db.scalars(select(ScopeType)).all()
        depths = _compute_depth_map(scope_types)
        st_by_name = {st.name.strip().lower(): st for st in scope_types}

        scopes = db.scalars(select(Scope).order_by(Scope.name.asc())).all()
        scope_info = []
        scopes_by_id: dict[str, dict] = {}
        for s in scopes:
            level = 1
            if s.scope_type_id and s.scope_type_id in depths:
                level = depths[s.scope_type_id]
            elif s.name.strip().lower() in st_by_name:
                level = depths[st_by_name[s.name.strip().lower()].id]
            elif len(scope_types) > 1:
                level = 2
            item = {
                "id": s.id,
                "name": s.name,
                "type": s.type,
                "scopeTypeId": s.scope_type_id,
                "inheritPermissions": s.inherit_permissions,
                "isSystem": _is_system_locked(s),
                "level": level,
            }
            scope_info.append(item)
            scopes_by_id[s.id] = item
        scope_info.sort(key=lambda x: (x["level"], x["name"].lower()))

        toggles = db.scalars(select(RoleScope)).all()
        role_scope_ids: dict[str, list[str]] = {}
        for row in toggles:
            role_scope_ids.setdefault(row.role_id, []).append(row.scope_id)

        perms_by_id = {p.id: p.name for p in db.scalars(select(Permission)).all()}
        role_perms_map: dict[str, list[str]] = {}
        for rp in db.scalars(select(RolePermission)).all():
            pname = perms_by_id.get(rp.permission_id)
            if pname:
                role_perms_map.setdefault(rp.role_id, []).append(pname)

        # Counts of active users/groups per role
        user_counts: dict[str, set[str]] = {}
        for row in db.scalars(select(UserRole)).all():
            if _assignment_active(row, now):
                user_counts.setdefault(row.role_id, set()).add(row.user_id)
        for row in db.scalars(select(RoleScopeAssignment)).all():
            if _assignment_active(row, now):
                user_counts.setdefault(row.role_id, set()).add(row.user_id)
        group_counts: dict[str, set[str]] = {}
        for row in db.scalars(select(GroupRoleMapping)).all():
            if _assignment_active(row, now):
                group_counts.setdefault(row.role_id, set()).add(row.group_id)
        for row in db.scalars(select(GroupRoleScopeAssignment)).all():
            if _assignment_active(row, now):
                group_counts.setdefault(row.role_id, set()).add(row.group_id)

        # Delegated governance capabilities come strictly from active role_policies links (NEVER scope depth).
        all_policies = {p.id: p for p in db.scalars(select(Policy)).all()}
        delegated_by_role: dict[str, set[str]] = {}
        for rpol in db.scalars(select(RolePolicy)).all():
            pol = all_policies.get(rpol.policy_id)
            cap = _extract_delegated_capability(pol) if pol else None
            if cap and pol.effect == "Allow":
                delegated_by_role.setdefault(rpol.role_id, set()).add(cap)

        roles = db.scalars(select(Role).order_by(Role.name.asc())).all()
        role_rows = []
        for r in roles:
            enabled_ids = role_scope_ids.get(r.id, [])
            is_sys = _is_system_locked(r)
            raw_mode = str(getattr(r, "scope_access_mode", "legacy") or "legacy").lower()
            if raw_mode == "legacy":
                eff_mode = "global" if not enabled_ids else "scoped"
            else:
                eff_mode = raw_mode
            perms = sorted(set(role_perms_map.get(r.id, [])))
            read_count = sum(1 for p in perms if p.endswith(":read"))
            write_count = sum(1 for p in perms if p.endswith(":write"))
            caps = sorted(delegated_by_role.get(r.id, set()))
            role_rows.append({
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "type": r.type,
                "status": r.status,
                "applicationId": app.id,
                "applicationName": app.name,
                "isSystem": is_sys,
                "isDefault": bool(r.is_default or str(r.type).lower() == "default"),
                "scopeAccessMode": raw_mode,
                "effectiveScopeMode": eff_mode,
                "enabledScopeIds": enabled_ids,
                "allowedScopes": [scopes_by_id[sid] for sid in enabled_ids if sid in scopes_by_id],
                "assignmentSettings": _merged_assignment_settings(r),
                "permissions": perms,
                "permissionCount": len(perms),
                "readCount": read_count,
                "writeCount": write_count,
                "assignedUserCount": len(user_counts.get(r.id, set())),
                "assignedGroupCount": len(group_counts.get(r.id, set())),
                "delegatedCapabilities": caps,
                "createdAt": r.created_at,
                "updatedAt": r.updated_at,
            })
        role_rows.sort(key=lambda x: (0 if x["isSystem"] else (1 if x["isDefault"] else 2), x["name"].lower()))

        return {
            "application": {"id": app.id, "name": app.name},
            "delegatedCatalog": _DELEGATED_CAPABILITIES,
            "scopes": scope_info,
            "roles": role_rows,
        }


def _build_resource_modules(db: Session) -> list[dict]:
    """Build dynamically discovered module/resource/action catalog (only supported actions shown)."""
    resources = db.scalars(select(Resource).where(Resource.status == "Active").order_by(Resource.name.asc())).all()
    actions_by_id = {a.id: a for a in db.scalars(select(Action).where(Action.status == "Active")).all()}
    links = db.scalars(select(ResourceAction)).all()
    perms_by_link = {
        p.resource_action_id: p.name
        for p in db.scalars(select(Permission).where(Permission.status == "Active")).all()
        if p.resource_action_id
    }
    rsa_map: dict[str, list[str]] = {}
    for row in db.scalars(select(ResourceScopeAction)).all():
        rsa_map.setdefault(row.resource_action_id, []).append(row.scope_id)

    actions_by_res: dict[str, list[dict]] = {}
    for link in links:
        act = actions_by_id.get(link.action_id)
        if not act:
            continue
        pname = perms_by_link.get(link.id)
        if not pname:
            continue
        actions_by_res.setdefault(link.resource_id, []).append({
            "resourceActionId": link.id,
            "actionId": act.id,
            "action": act.name,
            "permission": pname,
            "restrictedScopeIds": rsa_map.get(link.id, []),
        })

    grouped: dict[str, list[dict]] = {}
    for res in resources:
        module = str((res.config or {}).get("module") or res.type or "API Resources")
        acts = sorted(actions_by_res.get(res.id, []), key=lambda x: x["action"].lower())
        grouped.setdefault(module, []).append({
            "resourceId": res.id,
            "resource": res.name,
            "description": res.description,
            "type": res.type,
            "actions": acts,
        })
    return [{"module": mod, "resources": items} for mod, items in sorted(grouped.items())]


def _compute_effective_permissions(db: Session, user: User | None = None, group: Group | None = None, scope_value: str = "") -> list[dict]:
    """Compute effective permissions with explicit ALLOW/DENY explanation."""
    links = db.scalars(select(ResourceAction)).all()
    results = []
    if user:
        principal_key = user.subject
        ident = db.scalar(select(UserIdentity).where(UserIdentity.user_id == user.id).order_by(UserIdentity.verified_at.desc()))
        v_iss = ident.issuer if ident else None
        v_ext = ident.external_id if ident else None
        v_tid = ident.tenant_id if ident else None
        v_alias = ident.provider_alias if ident else None
        if ident and ident.subject:
            principal_key = ident.subject
        for link in links:
            res = db.get(Resource, link.resource_id)
            act = db.get(Action, link.action_id)
            if not res or not act or res.status != "Active" or act.status != "Active":
                continue
            dec = evaluate(
                db,
                DecisionRequest(appId="primary", principal=principal_key, resource=res.name, action=act.name, scope=scope_value),
                verified_issuer=v_iss,
                verified_external_id=v_ext,
                verified_tenant_id=v_tid,
                verified_provider_alias=v_alias,
            )
            results.append({
                "resource": res.name,
                "action": act.name,
                "permission": f"{res.name}:{act.name}",
                "scope": scope_value or "Global",
                "decision": dec.decision,
                "matchedPolicy": dec.matchedPolicy,
                "reason": dec.reason,
                "trace": dec.trace,
            })
    elif group:
        now = datetime.now(timezone.utc)
        role_ids = {
            r.role_id for r in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.group_id == group.id)).all()
            if _assignment_active(r, now)
        }
        scoped_rows = [
            r for r in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.group_id == group.id)).all()
            if _assignment_active(r, now)
        ]
        role_ids |= {r.role_id for r in scoped_rows}
        roles_by_id = {r.id: r for r in db.scalars(select(Role).where(Role.id.in_(role_ids), Role.status == "Active")).all()} if role_ids else {}
        perm_to_roles: dict[str, list[str]] = {}
        if roles_by_id:
            perms_by_id = {p.id: p.name for p in db.scalars(select(Permission)).all()}
            for rp in db.scalars(select(RolePermission).where(RolePermission.role_id.in_(roles_by_id.keys()))).all():
                pname = perms_by_id.get(rp.permission_id)
                if pname:
                    perm_to_roles.setdefault(pname, []).append(roles_by_id[rp.role_id].name)
        for link in links:
            res = db.get(Resource, link.resource_id)
            act = db.get(Action, link.action_id)
            if not res or not act or res.status != "Active" or act.status != "Active":
                continue
            pname = f"{res.name}:{act.name}"
            granting = sorted(set(perm_to_roles.get(pname, [])))
            results.append({
                "resource": res.name,
                "action": act.name,
                "permission": pname,
                "scope": scope_value or "Global",
                "decision": "ALLOW" if granting else "DENY",
                "matchedPolicy": f"Group role grant ({', '.join(granting)})" if granting else "Default deny",
                "reason": f"Granted by mapped role(s): {', '.join(granting)}" if granting else "No mapped active role grants this permission",
                "trace": [f"Group: {group.name}", f"Granting roles: {', '.join(granting) or 'none'}"],
            })
    results.sort(key=lambda x: (0 if x["decision"] == "ALLOW" else 1, x["permission"]))
    return results


@router.get("/roles/{role_id}/detail")
def get_role_detail(role_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    now = datetime.now(timezone.utc)
    with tenant_db(app.id, central) as db:
        role = db.get(Role, role_id)
        if not role:
            raise HTTPException(status_code=404, detail="Role not found")

        perms_by_id = {p.id: p.name for p in db.scalars(select(Permission)).all()}
        granted_perms = sorted({
            perms_by_id[rp.permission_id]
            for rp in db.scalars(select(RolePermission).where(RolePermission.role_id == role.id)).all()
            if rp.permission_id in perms_by_id
        })

        enabled_scope_ids = list(db.scalars(select(RoleScope.scope_id).where(RoleScope.role_id == role.id)).all())
        scope_types = db.scalars(select(ScopeType).order_by(ScopeType.hierarchy_order.asc())).all()
        depths = _compute_depth_map(scope_types)
        scopes = db.scalars(select(Scope).order_by(Scope.name.asc())).all()
        scope_list = [
            {
                "id": s.id,
                "name": s.name,
                "type": s.type,
                "scopeTypeId": s.scope_type_id,
                "inheritPermissions": s.inherit_permissions,
                "isSystem": _is_system_locked(s),
                "level": depths.get(s.scope_type_id, 1) if s.scope_type_id else 1,
                "enabled": s.id in enabled_scope_ids,
            }
            for s in scopes
        ]
        scope_list.sort(key=lambda x: (x["level"], x["name"].lower()))

        linked_pol_ids = list(db.scalars(select(RolePolicy.policy_id).where(RolePolicy.role_id == role.id)).all())
        enabled_caps: set[str] = set()
        applicable_policies = []
        for pid in linked_pol_ids:
            pol = db.get(Policy, pid)
            if not pol:
                continue
            cap = _extract_delegated_capability(pol)
            if cap and pol.effect == "Allow":
                enabled_caps.add(cap)
            applicable_policies.append({
                "id": pol.id,
                "name": pol.name,
                "effect": pol.effect,
                "priority": pol.priority,
                "status": pol.status,
                "type": pol.type,
                "oauthScopes": pol.oauth_scopes or [],
            })

        users_by_id = {u.id: u for u in db.scalars(select(User)).all()}
        groups_by_id = {g.id: g for g in db.scalars(select(Group)).all()}
        insts_by_id = {i.id: i for i in db.scalars(select(ScopeInstance)).all()}

        assignments = []
        for x in db.scalars(select(UserRole).where(UserRole.role_id == role.id)).all():
            u = users_by_id.get(x.user_id)
            assignments.append({
                "id": x.id,
                "kind": "user-global",
                "principalType": "User",
                "principalId": x.user_id,
                "principalName": u.name if u else x.user_id,
                "identitySource": (u.external_source or "Manual") if u else "Unknown",
                "scopeValue": "Global",
                "assignmentType": "Direct",
                "assignedBy": x.assigned_by,
                "assignedAt": x.created_at,
                "expiresAt": getattr(x, "expires_at", None),
                "status": _assignment_effective_status(x, now),
                "isImmutable": bool(getattr(x, "is_immutable", False)),
            })
        for x in db.scalars(select(RoleScopeAssignment).where(RoleScopeAssignment.role_id == role.id)).all():
            u = users_by_id.get(x.user_id)
            inst = insts_by_id.get(x.scope_instance_id)
            assignments.append({
                "id": x.id,
                "kind": "user-scoped",
                "principalType": "User",
                "principalId": x.user_id,
                "principalName": u.name if u else x.user_id,
                "identitySource": (u.external_source or "Manual") if u else "Unknown",
                "scopeValue": (inst.display_name or inst.value) if inst else x.scope_instance_id,
                "assignmentType": "Scoped",
                "assignedBy": getattr(x, "assigned_by", "system"),
                "assignedAt": x.created_at,
                "expiresAt": getattr(x, "expires_at", None),
                "status": _assignment_effective_status(x, now),
                "isImmutable": bool(getattr(x, "is_immutable", False)),
            })
        for x in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.role_id == role.id)).all():
            g = groups_by_id.get(x.group_id)
            assignments.append({
                "id": x.id,
                "kind": "group-global",
                "principalType": "Group",
                "principalId": x.group_id,
                "principalName": g.name if g else x.group_id,
                "identitySource": (g.external_source or "Manual") if g else "Unknown",
                "scopeValue": "Global",
                "assignmentType": "Group",
                "assignedBy": getattr(x, "assigned_by", "system"),
                "assignedAt": x.created_at,
                "expiresAt": getattr(x, "expires_at", None),
                "status": _assignment_effective_status(x, now),
                "isImmutable": False,
            })
        for x in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.role_id == role.id)).all():
            g = groups_by_id.get(x.group_id)
            inst = insts_by_id.get(x.scope_instance_id)
            assignments.append({
                "id": x.id,
                "kind": "group-scoped",
                "principalType": "Group",
                "principalId": x.group_id,
                "principalName": g.name if g else x.group_id,
                "identitySource": (g.external_source or "Manual") if g else "Unknown",
                "scopeValue": (inst.display_name or inst.value) if inst else x.scope_instance_id,
                "assignmentType": "Group (Scoped)",
                "assignedBy": getattr(x, "assigned_by", "system"),
                "assignedAt": x.created_at,
                "expiresAt": getattr(x, "expires_at", None),
                "status": _assignment_effective_status(x, now),
                "isImmutable": False,
            })

        mode = str(getattr(role, "scope_access_mode", "legacy") or "legacy").lower()
        effective_mode = ("global" if not enabled_scope_ids else "scoped") if mode == "legacy" else mode

        # Build effective access summary for this role
        effective_access = []
        for pname in granted_perms:
            if effective_mode == "none":
                decision = "DENY"
                reason = "Role scope access mode is set to No Access"
            elif mode == "scoped" and not enabled_scope_ids:
                decision = "DENY"
                reason = "Role is configured as Scoped Access with no scopes selected (empty selection never grants unrestricted access)"
            else:
                scope_desc = "Global (all scopes)" if effective_mode == "global" else f"Scoped to: {', '.join(s['name'] for s in scope_list if s['enabled'])}"
                decision = "ALLOW"
                reason = f"Granted by role '{role.name}' · {scope_desc}"
            effective_access.append({
                "permission": pname,
                "source": "Direct role permission",
                "scopeMode": effective_mode,
                "decision": decision,
                "reason": reason,
            })

        return {
            "role": {
                "id": role.id,
                "name": role.name,
                "description": role.description,
                "type": role.type,
                "status": role.status,
                "applicationId": app.id,
                "applicationName": app.name,
                "isSystem": _is_system_locked(role),
                "isDefault": bool(role.is_default or str(role.type).lower() == "default"),
                "scopeAccessMode": mode,
                "effectiveScopeMode": effective_mode,
                "enabledScopeIds": enabled_scope_ids,
                "assignmentSettings": _merged_assignment_settings(role),
                "createdAt": role.created_at,
                "updatedAt": role.updated_at,
            },
            "modules": _build_resource_modules(db),
            "permissions": granted_perms,
            "scopes": scope_list,
            "scopeTypes": [
                {"id": st.id, "name": st.name, "parentId": st.parent_id, "level": depths.get(st.id, 1), "inheritPermissions": st.inherit_permissions}
                for st in scope_types
            ],
            "delegatedCatalog": [
                {**c, "enabled": c["key"] in enabled_caps}
                for c in _DELEGATED_CAPABILITIES
            ],
            "policies": applicable_policies,
            "assignments": assignments,
            "effectiveAccess": effective_access,
            "privilegeEscalationPrevention": {
                "mandatory": True,
                "configurable": False,
                "description": "Delegated administrators cannot grant or assign permissions or administrative capabilities exceeding their own authorized boundary.",
            },
        }


@router.put("/roles/{role_id}/settings")
def update_role_settings(
    role_id: str,
    body: RoleSettingsUpdate,
    request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_capability("roles:create", "roles:custom_create")),
):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        role = db.get(Role, role_id)
        if not role:
            raise HTTPException(status_code=404, detail="Role not found")
        if _is_system_locked(role):
            raise HTTPException(status_code=403, detail="System roles are protected and cannot be modified")

        # Role definitions are global: delegated admins must hold global role-creation capability and boundary over the role.
        auth = assert_actor_authority(
            db,
            actor,
            required_capabilities=("roles:create", "roles:custom_create"),
            target_scope_instance_id=None,
            target_role=role,
            operation="edit role settings for",
        )
        if body.description is not None:
            role.description = body.description.strip()
        if body.status is not None:
            role.status = body.status
        if body.scopeAccessMode is not None:
            role.scope_access_mode = body.scopeAccessMode

        if body.scopeIds is not None:
            clean_ids = list(dict.fromkeys(body.scopeIds))
            for sid in clean_ids:
                if not db.get(Scope, sid):
                    raise HTTPException(status_code=422, detail=f"Unknown scope: {sid}")
            db.query(RoleScope).filter(RoleScope.role_id == role.id).delete()
            for sid in clean_ids:
                db.add(RoleScope(role_id=role.id, scope_id=sid))

        if body.permissions is not None:
            norm_perms = list(dict.fromkeys(normalize_permission_name(p) for p in body.permissions if p.strip()))
            if not auth["isPlatformAdmin"] and not set(norm_perms).issubset(auth["permissions"]):
                raise HTTPException(status_code=403, detail="Cannot grant permissions exceeding your authorized boundary")
            db.query(RolePermission).filter(RolePermission.role_id == role.id).delete()
            for pname in norm_perms:
                perm = db.scalar(select(Permission).where(Permission.name == pname, Permission.status == "Active"))
                if not perm:
                    raise HTTPException(status_code=422, detail=f"Unknown permission: {pname}")
                db.add(RolePermission(role_id=role.id, permission_id=perm.id))

        if body.assignmentSettings is not None:
            merged = _merged_assignment_settings(role)
            for key in DEFAULT_ASSIGNMENT_SETTINGS:
                if key in body.assignmentSettings:
                    merged[key] = body.assignmentSettings[key]
            # Never store a toggle that tries to disable privilege escalation prevention.
            merged.pop("disablePrivilegeEscalationCheck", None)
            role.assignment_settings = merged

        db.add(AuditEvent(
            actor=actor.subject,
            action="role-settings:update",
            target=role.name,
            result="Changed",
            source="Admin API",
            category="RBAC",
            metadata_json={"roleId": role.id, "scopeAccessMode": role.scope_access_mode},
        ))
        db.commit()
        cache.invalidate_app(app.id)
    return {"updated": True, "roleId": role_id}


@router.get("/users/{user_id}/detail")
def get_user_detail(user_id: str, scope: str = Query(default=""), request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    now = datetime.now(timezone.utc)
    with tenant_db(app.id, central) as db:
        user = db.get(User, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        memberships = db.scalars(select(UserGroup).where(UserGroup.user_id == user.id)).all()
        groups_out = []
        for m in memberships:
            g = db.get(Group, m.group_id)
            if g:
                groups_out.append({
                    "membershipId": m.id,
                    "groupId": g.id,
                    "name": g.name,
                    "type": g.type,
                    "externalSource": g.external_source or "Manual",
                    "localMembershipEditable": not bool(g.external_source and g.external_source.lower() not in {"", "csv", "manual"}),
                })

        roles_by_id = {r.id: r for r in db.scalars(select(Role)).all()}
        insts_by_id = {i.id: i for i in db.scalars(select(ScopeInstance)).all()}
        role_assignments = []
        for x in db.scalars(select(UserRole).where(UserRole.user_id == user.id)).all():
            r = roles_by_id.get(x.role_id)
            role_assignments.append({
                "id": x.id, "kind": "user-global", "roleId": x.role_id, "roleName": r.name if r else x.role_id,
                "scopeValue": "Global", "assignmentType": "Direct", "assignedBy": x.assigned_by,
                "assignedAt": x.created_at, "expiresAt": getattr(x, "expires_at", None),
                "status": _assignment_effective_status(x, now), "isImmutable": bool(x.is_immutable),
            })
        for x in db.scalars(select(RoleScopeAssignment).where(RoleScopeAssignment.user_id == user.id)).all():
            r = roles_by_id.get(x.role_id)
            inst = insts_by_id.get(x.scope_instance_id)
            role_assignments.append({
                "id": x.id, "kind": "user-scoped", "roleId": x.role_id, "roleName": r.name if r else x.role_id,
                "scopeValue": (inst.display_name or inst.value) if inst else x.scope_instance_id,
                "assignmentType": "Scoped", "assignedBy": getattr(x, "assigned_by", "system"),
                "assignedAt": x.created_at, "expiresAt": getattr(x, "expires_at", None),
                "status": _assignment_effective_status(x, now), "isImmutable": bool(x.is_immutable),
            })
        group_ids = [g["groupId"] for g in groups_out]
        if group_ids:
            groups_by_id = {g["groupId"]: g["name"] for g in groups_out}
            for x in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.group_id.in_(group_ids))).all():
                r = roles_by_id.get(x.role_id)
                role_assignments.append({
                    "id": x.id, "kind": "group-global", "roleId": x.role_id, "roleName": r.name if r else x.role_id,
                    "scopeValue": "Global", "assignmentType": f"Via group ({groups_by_id.get(x.group_id, '')})",
                    "assignedBy": getattr(x, "assigned_by", "system"), "assignedAt": x.created_at,
                    "expiresAt": getattr(x, "expires_at", None), "status": _assignment_effective_status(x, now), "isImmutable": False,
                })
            for x in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.group_id.in_(group_ids))).all():
                r = roles_by_id.get(x.role_id)
                inst = insts_by_id.get(x.scope_instance_id)
                role_assignments.append({
                    "id": x.id, "kind": "group-scoped", "roleId": x.role_id, "roleName": r.name if r else x.role_id,
                    "scopeValue": (inst.display_name or inst.value) if inst else x.scope_instance_id,
                    "assignmentType": f"Via group ({groups_by_id.get(x.group_id, '')})",
                    "assignedBy": getattr(x, "assigned_by", "system"), "assignedAt": x.created_at,
                    "expiresAt": getattr(x, "expires_at", None), "status": _assignment_effective_status(x, now), "isImmutable": False,
                })

        audits = db.scalars(
            select(AuditEvent)
            .where((AuditEvent.subject == user.subject) | (AuditEvent.actor == user.subject) | (AuditEvent.target == user.id) | (AuditEvent.target == user.subject))
            .order_by(AuditEvent.time.desc())
            .limit(40)
        ).all()

        return {
            "user": {
                "id": user.id, "name": user.name, "email": user.email, "subject": user.subject,
                "status": user.status, "type": user.type,
                "externalSource": user.external_source or "Manual",
                "isDirectoryManaged": bool(user.external_source and user.external_source.lower() not in {"", "csv", "manual"}),
                "accessRevoked": bool(user.access_revoked),
                "revokedReason": user.revoked_reason,
                "lastSyncedAt": user.last_synced_at,
                "createdAt": user.created_at, "updatedAt": user.updated_at,
            },
            "groups": groups_out,
            "assignments": role_assignments,
            "scopedAccess": [a for a in role_assignments if a["scopeValue"] != "Global"],
            "reviewSummary": {
                "activeAssignments": sum(1 for a in role_assignments if a["status"] == "Active"),
                "expiredAssignments": sum(1 for a in role_assignments if a["status"] == "Expired"),
                "revokedAssignments": sum(1 for a in role_assignments if a["status"] == "Revoked"),
                "directAssignments": sum(1 for a in role_assignments if str(a["kind"]).startswith("user-")),
                "inheritedAssignments": sum(1 for a in role_assignments if str(a["kind"]).startswith("group-")),
            },
            "effectivePermissions": _compute_effective_permissions(db, user=user, scope_value=scope),
            "activity": [
                {"id": a.id, "time": a.time, "actor": a.actor, "action": a.action, "target": a.target, "result": a.result, "source": a.source, "category": a.category}
                for a in audits
            ],
        }


@router.get("/groups/{group_id}/detail")
def get_group_detail(group_id: str, scope: str = Query(default=""), request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    now = datetime.now(timezone.utc)
    with tenant_db(app.id, central) as db:
        group = db.get(Group, group_id)
        if not group:
            raise HTTPException(status_code=404, detail="Group not found")
        src_lower = (group.external_source or "").strip().lower()
        is_system = _is_system_locked(group)
        if is_system:
            group_source_type = "System"
        elif src_lower == "csv":
            group_source_type = "CSV-imported"
        elif src_lower:
            group_source_type = "External directory"
        else:
            group_source_type = "Manual"
        local_editable = not is_system and src_lower in {"", "csv", "manual"}

        memberships = db.scalars(select(UserGroup).where(UserGroup.group_id == group.id)).all()
        members = []
        for m in memberships:
            u = db.get(User, m.user_id)
            if u:
                members.append({
                    "membershipId": m.id, "userId": u.id, "name": u.name,
                    "email": u.email, "status": u.status,
                    "externalSource": u.external_source or "Manual",
                })

        roles_by_id = {r.id: r for r in db.scalars(select(Role)).all()}
        insts_by_id = {i.id: i for i in db.scalars(select(ScopeInstance)).all()}
        mappings = []
        for x in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.group_id == group.id)).all():
            r = roles_by_id.get(x.role_id)
            mappings.append({
                "id": x.id, "kind": "group-global", "roleId": x.role_id, "roleName": r.name if r else x.role_id,
                "scopeValue": "Global", "assignedBy": getattr(x, "assigned_by", "system"),
                "assignedAt": x.created_at, "expiresAt": getattr(x, "expires_at", None),
                "status": _assignment_effective_status(x, now),
            })
        for x in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.group_id == group.id)).all():
            r = roles_by_id.get(x.role_id)
            inst = insts_by_id.get(x.scope_instance_id)
            mappings.append({
                "id": x.id, "kind": "group-scoped", "roleId": x.role_id, "roleName": r.name if r else x.role_id,
                "scopeValue": (inst.display_name or inst.value) if inst else x.scope_instance_id,
                "assignedBy": getattr(x, "assigned_by", "system"),
                "assignedAt": x.created_at, "expiresAt": getattr(x, "expires_at", None),
                "status": _assignment_effective_status(x, now),
            })

        audits = db.scalars(
            select(AuditEvent)
            .where((AuditEvent.target.ilike(f"%{group.name}%")) | (AuditEvent.target == group.id))
            .order_by(AuditEvent.time.desc())
            .limit(40)
        ).all()

        return {
            "group": {
                "id": group.id, "name": group.name, "description": group.description,
                "status": group.status, "type": group.type,
                "externalSource": group.external_source or "Manual",
                "groupSourceType": group_source_type,
                "localMembershipEditable": local_editable,
                "lastSyncedAt": group.last_synced_at,
                "createdAt": group.created_at, "updatedAt": group.updated_at,
            },
            "members": members,
            "roleMappings": mappings,
            "scopedAccess": [m for m in mappings if m["scopeValue"] != "Global"],
            "effectivePermissions": _compute_effective_permissions(db, group=group, scope_value=scope),
            "activity": [
                {"id": a.id, "time": a.time, "actor": a.actor, "action": a.action, "target": a.target, "result": a.result, "source": a.source, "category": a.category}
                for a in audits
            ],
        }


@router.get("/effective-access")
def get_effective_access(
    principalType: str = Query(pattern="^(user|group)$"),
    principalId: str = Query(min_length=1),
    scope: str = Query(default=""),
    request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        if principalType == "user":
            user = db.get(User, principalId)
            if not user:
                raise HTTPException(status_code=404, detail="User not found")
            return {"principalType": "user", "principalId": user.id, "principalName": user.name, "scope": scope or "Global", "permissions": _compute_effective_permissions(db, user=user, scope_value=scope)}
        group = db.get(Group, principalId)
        if not group:
            raise HTTPException(status_code=404, detail="Group not found")
        return {"principalType": "group", "principalId": group.id, "principalName": group.name, "scope": scope or "Global", "permissions": _compute_effective_permissions(db, group=group, scope_value=scope)}


@router.post("/roles/{role_id}/impact-preview")
def preview_role_impact(
    role_id: str,
    body: RoleSettingsUpdate,
    request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    """Read-only impact preview showing affected users, groups, scopes, and permission diffs (no DB mutations)."""
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    now = datetime.now(timezone.utc)
    with tenant_db(app.id, central) as db:
        role = db.get(Role, role_id)
        if not role:
            raise HTTPException(status_code=404, detail="Role not found")

        cur_perm_ids = set(db.scalars(select(RolePermission.permission_id).where(RolePermission.role_id == role.id)).all())
        cur_perms = set(db.scalars(select(Permission.name).where(Permission.id.in_(cur_perm_ids))).all()) if cur_perm_ids else set()
        next_perms = (
            {normalize_permission_name(p) for p in body.permissions if p.strip()}
            if body.permissions is not None else cur_perms
        )

        cur_scope_ids = set(db.scalars(select(RoleScope.scope_id).where(RoleScope.role_id == role.id)).all())
        next_scope_ids = set(body.scopeIds) if body.scopeIds is not None else cur_scope_ids
        scopes_by_id = {s.id: s.name for s in db.scalars(select(Scope)).all()}

        direct_user_ids = {r.user_id for r in db.scalars(select(UserRole).where(UserRole.role_id == role.id)).all() if _assignment_active(r, now)}
        scoped_user_rows = [r for r in db.scalars(select(RoleScopeAssignment).where(RoleScopeAssignment.role_id == role.id)).all() if _assignment_active(r, now)]
        direct_group_ids = {r.group_id for r in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.role_id == role.id)).all() if _assignment_active(r, now)}
        scoped_group_rows = [r for r in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.role_id == role.id)).all() if _assignment_active(r, now)]
        affected_group_ids = direct_group_ids | {r.group_id for r in scoped_group_rows}
        inherited_user_ids = (
            set(
                db.scalars(
                    select(UserGroup.user_id)
                    .join(Group, Group.id == UserGroup.group_id)
                    .where(
                        UserGroup.group_id.in_(affected_group_ids),
                        Group.status == "Active",
                        Group.deleted_in_source.is_(False),
                    )
                )
            )
            if affected_group_ids else set()
        )
        affected_user_ids = direct_user_ids | {r.user_id for r in scoped_user_rows} | inherited_user_ids
        affected_scope_inst_ids = {r.scope_instance_id for r in scoped_user_rows} | {r.scope_instance_id for r in scoped_group_rows}

        return {
            "roleId": role.id,
            "roleName": role.name,
            "currentScopeAccessMode": getattr(role, "scope_access_mode", "legacy"),
            "proposedScopeAccessMode": body.scopeAccessMode or getattr(role, "scope_access_mode", "legacy"),
            "permissionsAdded": sorted(next_perms - cur_perms),
            "permissionsRemoved": sorted(cur_perms - next_perms),
            "scopesAdded": sorted(scopes_by_id.get(sid, sid) for sid in (next_scope_ids - cur_scope_ids)),
            "scopesRemoved": sorted(scopes_by_id.get(sid, sid) for sid in (cur_scope_ids - next_scope_ids)),
            "affectedUserCount": len(affected_user_ids),
            "affectedGroupCount": len(affected_group_ids),
            "affectedScopeInstanceCount": len(affected_scope_inst_ids),
            "mutated": False,
        }


@router.get("/roles/{role_id}/delegated-policies")
def list_role_delegated_policies(role_id: str, request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        role = db.get(Role, role_id)
        if not role:
            raise HTTPException(status_code=404, detail="Role not found")
        linked_ids = set(db.scalars(select(RolePolicy.policy_id).where(RolePolicy.role_id == role_id)).all())
        enabled_caps: set[str] = set()
        for pid in linked_ids:
            pol = db.get(Policy, pid)
            cap = _extract_delegated_capability(pol) if pol else None
            if cap:
                enabled_caps.add(cap)
        return {
            "roleId": role.id,
            "roleName": role.name,
            "isSystem": _is_system_locked(role),
            "capabilities": [
                {**c, "enabled": c["key"] in enabled_caps}
                for c in _DELEGATED_CAPABILITIES
            ],
        }


@router.post("/roles/{role_id}/delegated-policies")
def toggle_role_delegated_policy(
    role_id: str,
    body: DelegatedPolicyToggleWrite,
    request: Request = None, appId: str | None = None, central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
):
    """Map/unmap delegated admin policies (invite/add users, manage groups/members, create/assign custom roles) to any derived role."""
    cap = _DELEGATED_KEY_SET.get(body.capability)
    if not cap:
        raise HTTPException(status_code=422, detail=f"Unknown delegated capability: {body.capability}")
    app = resolve_target_application(request, central, actor, explicit_app_id=appId)
    with tenant_db(app.id, central) as db:
        role = db.get(Role, role_id)
        if not role:
            raise HTTPException(status_code=404, detail="Role not found")
        if _is_system_locked(role):
            raise HTTPException(status_code=403, detail="System roles cannot be modified")
        pol_name = _policy_name_for_capability(body.capability)
        legacy_name = f"Delegated: {body.capability}"
        policy = db.scalar(select(Policy).where(Policy.name == pol_name))
        if not policy:
            policy = db.scalar(select(Policy).where(Policy.name == legacy_name))
            if policy:
                policy.name = pol_name
        if not policy:
            policy = Policy(
                name=pol_name,
                description=cap["description"],
                type="Delegated",
                effect="Allow",
                priority=50,
                unconditional=True,
                allow_without_role=False,
                status="Active",
                oauth_scopes=[body.capability],
            )
            db.add(policy)
            db.flush()
        link = db.scalar(select(RolePolicy).where(RolePolicy.role_id == role_id, RolePolicy.policy_id == policy.id))
        if body.enabled and not link:
            db.add(RolePolicy(role_id=role_id, policy_id=policy.id, attached_by=actor.subject))
        elif not body.enabled and link:
            db.delete(link)
        db.add(AuditEvent(
            actor=actor.subject,
            action="delegated-policy:toggle",
            target=f"{role.name}:{body.capability}",
            result="Changed",
            source="Admin API",
            category="RBAC",
            policy_id=policy.id,
            metadata_json={"roleId": role_id, "capability": body.capability, "enabled": body.enabled},
        ))
        db.commit()
        cache.invalidate_app(app.id)
        return {"roleId": role_id, "capability": body.capability, "enabled": body.enabled, "policyId": policy.id}
