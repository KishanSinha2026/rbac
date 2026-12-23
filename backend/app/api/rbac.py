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
    UserRole,
)
from app.services.cache import cache
from app.services.tenants import ensure_primary_application, tenant_db


router = APIRouter(tags=["Dynamic RBAC & Hierarchy"])


class ScopeTypeWrite(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""
    resolverKey: str = Field(min_length=1, max_length=180)
    parentId: str | None = None
    inheritPermissions: bool = True
    hierarchyOrder: int = 0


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


class ResourceScopeToggleWrite(BaseModel):
    resourceActionId: str
    scopeIds: list[str]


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
        return [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "resolverKey": r.resolver_key,
                "parentId": r.parent_id,
                "inheritPermissions": r.inherit_permissions,
                "hierarchyOrder": r.hierarchy_order,
                "status": r.status,
            }
            for r in rows
        ]


@router.post("/scope-types", status_code=201)
def create_scope_type(body: ScopeTypeWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        if body.parentId and not db.get(ScopeType, body.parentId):
            raise HTTPException(status_code=422, detail="Parent scope type not found")
        row = ScopeType(
            name=body.name,
            description=body.description,
            resolver_key=body.resolverKey,
            parent_id=body.parentId,
            inherit_permissions=body.inheritPermissions,
            hierarchy_order=body.hierarchyOrder,
            status="Active",
            type="Dynamic",
        )
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, action="scope-type:create", target=row.id, result="Changed", source="Admin API", category="RBAC"))
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Scope type already exists") from exc
        return {"id": row.id, "name": row.name}


@router.delete("/scope-types/{type_id}")
def delete_scope_type(type_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        row = db.get(ScopeType, type_id)
        if not row:
            raise HTTPException(status_code=404, detail="Scope type not found")
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action="scope-type:delete", target=type_id, result="Changed", source="Admin API", category="RBAC"))
        db.commit()
    return {"success": True}


@router.get("/scopes/{scope_id}/instances")
def list_primary_scope_instances(scope_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        if not db.get(Scope, scope_id):
            raise HTTPException(status_code=404, detail="Scope not found")
        rows = db.scalars(select(ScopeInstance).where(ScopeInstance.scope_id == scope_id).order_by(ScopeInstance.value.asc())).all()
        return [
            {
                "id": r.id,
                "scopeId": r.scope_id,
                "value": r.value,
                "displayName": r.display_name or r.value,
                "parentId": r.parent_id,
                "inheritFromParent": r.inherit_from_parent,
                "metadata": r.metadata_json or {},
            }
            for r in rows
        ]


@router.post("/scopes/{scope_id}/instances", status_code=201)
def create_primary_scope_instance(scope_id: str, body: ScopeInstanceWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        if not db.get(Scope, scope_id):
            raise HTTPException(status_code=404, detail="Scope not found")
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


@router.delete("/scope-instances/{instance_id}")
def delete_scope_instance(instance_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        row = db.get(ScopeInstance, instance_id)
        if not row:
            raise HTTPException(status_code=404, detail="Scope instance not found")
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
                {"id": x.id, "kind": "user-global", "userId": x.user_id, "userName": uname(x.user_id), "roleId": x.role_id, "roleName": rname(x.role_id), "scopeInstanceId": None, "scopeValue": "Global"}
                for x in user_global
            ] + [
                {"id": x.id, "kind": "user-scoped", "userId": x.user_id, "userName": uname(x.user_id), "roleId": x.role_id, "roleName": rname(x.role_id), "scopeInstanceId": x.scope_instance_id, "scopeValue": sname(x.scope_instance_id)}
                for x in user_scoped
            ],
            "groupAssignments": [
                {"id": x.id, "kind": "group-global", "groupId": x.group_id, "groupName": gname(x.group_id), "roleId": x.role_id, "roleName": rname(x.role_id), "scopeInstanceId": None, "scopeValue": "Global"}
                for x in group_global
            ] + [
                {"id": x.id, "kind": "group-scoped", "groupId": x.group_id, "groupName": gname(x.group_id), "roleId": x.role_id, "roleName": rname(x.role_id), "scopeInstanceId": x.scope_instance_id, "scopeValue": sname(x.scope_instance_id)}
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
        db.delete(row)
        db.add(AuditEvent(actor=actor.subject, action=f"role:revoke-{kind}", target=assignment_id, result="Changed", source="Admin API", category="RBAC"))
        cache.invalidate_app(app.id)
        db.commit()
    return {"success": True}
