from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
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
    ResourceScopeAction,
    Role,
    RolePermission,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    ScopeType,
    User,
    UserGroup,
    UserRole,
)
from app.services.cache import cache
from app.services.provisioning import scope_instance_has_immutable_references
from app.services.tenants import ensure_primary_application, tenant_db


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


class ScopedGroupAssignmentWrite(BaseModel):
    groupId: str
    roleId: str
    scopeInstanceId: str | None = None


class GroupMembershipWrite(BaseModel):
    userId: str
    groupId: str


class ResourceScopeToggleWrite(BaseModel):
    resourceActionId: str
    scopeIds: list[str]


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
def list_scope_types(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def create_scope_type(body: ScopeTypeWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def update_scope_type(type_id: str, body: ScopeTypePatch, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
        cache.invalidate_app(app.id)
        db.commit()
        return {"id": row.id, "name": row.name, "level": row.hierarchy_order, "hierarchyOrder": row.hierarchy_order, "isSystem": False}


@router.delete("/scope-types/{type_id}")
def delete_scope_type(type_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def list_primary_scope_instances(scope_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def create_primary_scope_instance(scope_id: str, body: ScopeInstanceWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
            cache.invalidate_app(app.id)
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Scope instance already exists") from exc
        return {"id": row.id, "value": row.value, "parentId": row.parent_id}


@router.get("/scope-instances")
def list_all_scope_instances(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def delete_scope_instance(instance_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="scope-instance:delete", target=instance_id, result="Changed", source="Admin API", category="RBAC"))
        cache.invalidate_app(app.id)
        db.commit()
    return {"success": True}


@router.get("/resource-scope-actions")
def list_resource_scope_actions(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def set_resource_scope_actions(body: ResourceScopeToggleWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
        cache.invalidate_app(app.id)
        db.commit()
    return {"updated": True, "allowedScopeIds": body.scopeIds}


@router.get("/assignments")
def list_assignments(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        user_global = db.scalars(select(UserRole)).all()
        user_scoped = db.scalars(select(RoleScopeAssignment)).all()
        group_global = db.scalars(select(GroupRoleMapping)).all()
        group_scoped = db.scalars(select(GroupRoleScopeAssignment)).all()

        def uname(uid):
            u = db.get(User, uid)
            return u.name if u else uid

        def gname(gid):
            g = db.get(Group, gid)
            return g.name if g else gid

        def rname(rid):
            r = db.get(Role, rid)
            return r.name if r else rid

        def sname(sid):
            s = db.get(ScopeInstance, sid)
            return s.display_name or s.value if s else sid

        return {
            "userAssignments": [
                {
                    "id": x.id,
                    "kind": "user-global",
                    "userId": x.user_id,
                    "userName": uname(x.user_id),
                    "roleId": x.role_id,
                    "roleName": rname(x.role_id),
                    "scopeInstanceId": None,
                    "scopeValue": "Global",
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
                    "userName": uname(x.user_id),
                    "roleId": x.role_id,
                    "roleName": rname(x.role_id),
                    "scopeInstanceId": x.scope_instance_id,
                    "scopeValue": sname(x.scope_instance_id),
                    "isImmutable": bool(getattr(x, "is_immutable", False)),
                    "managedBy": getattr(x, "managed_by", "Manual"),
                    "provisioningRuleId": getattr(x, "provisioning_rule_id", None),
                }
                for x in user_scoped
            ],
            "groupAssignments": [
                {"id": x.id, "kind": "group-global", "groupId": x.group_id, "groupName": gname(x.group_id), "roleId": x.role_id, "roleName": rname(x.role_id), "scopeInstanceId": None, "scopeValue": "Global", "isImmutable": False, "managedBy": "Manual"}
                for x in group_global
            ] + [
                {"id": x.id, "kind": "group-scoped", "groupId": x.group_id, "groupName": gname(x.group_id), "roleId": x.role_id, "roleName": rname(x.role_id), "scopeInstanceId": x.scope_instance_id, "scopeValue": sname(x.scope_instance_id), "isImmutable": False, "managedBy": "Manual"}
                for x in group_scoped
            ],
        }


@router.post("/assignments/users", status_code=201)
def create_user_assignment(body: ScopedUserAssignmentWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        user, role = db.get(User, body.userId), db.get(Role, body.roleId)
        if not user or not role or role.status != "Active" or role.type == "System":
            raise HTTPException(status_code=422, detail="Invalid user or assignable role")
        if user.subject == actor.subject:
            raise HTTPException(status_code=403, detail="Self-assignment is not allowed")
        if body.scopeInstanceId:
            if not db.get(ScopeInstance, body.scopeInstanceId):
                raise HTTPException(status_code=422, detail="Unknown scope instance")
            row = RoleScopeAssignment(user_id=user.id, role_id=role.id, scope_instance_id=body.scopeInstanceId)
        else:
            row = UserRole(user_id=user.id, role_id=role.id, assigned_by=actor.subject)
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, action="role:assign-user", target=f"{user.name}:{role.name}", result="Changed", source="Admin API", category="RBAC", metadata_json={"scopeInstanceId": body.scopeInstanceId}))
            cache.invalidate_app(app.id)
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Assignment already exists") from exc
        return {"id": row.id, "assigned": True}


@router.post("/assignments/groups", status_code=201)
def create_group_assignment(body: ScopedGroupAssignmentWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        group, role = db.get(Group, body.groupId), db.get(Role, body.roleId)
        if not group or not role or role.status != "Active" or role.type == "System":
            raise HTTPException(status_code=422, detail="Invalid group or assignable role")
        if body.scopeInstanceId:
            if not db.get(ScopeInstance, body.scopeInstanceId):
                raise HTTPException(status_code=422, detail="Unknown scope instance")
            row = GroupRoleScopeAssignment(group_id=group.id, role_id=role.id, scope_instance_id=body.scopeInstanceId)
        else:
            row = GroupRoleMapping(group_id=group.id, role_id=role.id)
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, action="role:assign-group", target=f"{group.name}:{role.name}", result="Changed", source="Admin API", category="RBAC", metadata_json={"scopeInstanceId": body.scopeInstanceId}))
            cache.invalidate_app(app.id)
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Group assignment already exists") from exc
        return {"id": row.id, "mapped": True}


@router.delete("/assignments/{kind}/{assignment_id}")
def delete_assignment(kind: str, assignment_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    models = {
        "user-global": UserRole,
        "user-scoped": RoleScopeAssignment,
        "group-global": GroupRoleMapping,
        "group-scoped": GroupRoleScopeAssignment,
    }
    model = models.get(kind)
    if not model:
        raise HTTPException(status_code=404, detail="Unknown assignment type")
    app = ensure_primary_application(central, actor.subject)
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
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action=f"role:revoke-{kind}", target=assignment_id, result="Changed", source="Admin API", category="RBAC"))
        cache.invalidate_app(app.id)
        db.commit()
    return {"success": True}


@router.get("/group-memberships")
def list_group_memberships(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def add_group_membership(body: GroupMembershipWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        user, group = db.get(User, body.userId), db.get(Group, body.groupId)
        if not user or not group:
            raise HTTPException(status_code=422, detail="Unknown user or group")
        row = UserGroup(user_id=user.id, group_id=group.id)
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, action="group-member:add", target=f"{user.name}:{group.name}", result="Changed", source="Admin API", category="RBAC"))
            cache.invalidate_app(app.id)
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="User is already a member of this group") from exc
        return {"id": row.id, "added": True}


@router.delete("/group-memberships/{membership_id}")
def remove_group_membership(membership_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        row = db.get(UserGroup, membership_id)
        if not row:
            raise HTTPException(status_code=404, detail="Group membership not found")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="group-member:remove", target=membership_id, result="Changed", source="Admin API", category="RBAC"))
        cache.invalidate_app(app.id)
        db.commit()
    return {"success": True}


@router.get("/scopes/{scope_id}/policies")
def list_scope_policies(scope_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
def create_scope_policy(scope_id: str, body: ScopePolicyWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
        cache.invalidate_app(app.id)
        db.commit()
        return {"id": row.id, "name": row.name, "effect": row.effect, "type": row.type, "isSystem": _is_system_locked(row)}


@router.delete("/scopes/{scope_id}/policies/{policy_id}")
def delete_scope_policy(scope_id: str, policy_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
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
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="scope-policy:delete", target=policy_id, result="Changed", source="Admin API", category="RBAC", policy_id=policy_id))
        cache.invalidate_app(app.id)
        db.commit()
    return {"deleted": True, "id": policy_id}
