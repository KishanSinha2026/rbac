"""Headless mountable FastAPI Admin & Decision API Router for teams building custom RBAC screens."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from nexyom_rbac_sdk.engine import EmbeddedRBAC, compute_depths, is_system_locked
from nexyom_rbac_sdk.models import (
    Action,
    AuditEvent,
    AuthorizationDecision,
    ExternalAccessGrant,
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
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    ScopeType,
    User,
    UserGroup,
    UserRole,
)
from nexyom_rbac_sdk.security import SDKPrincipal


class _UserWrite(BaseModel):
    subject: str
    name: str
    email: str | None = None
    userType: str = "Human"


class _NameWrite(BaseModel):
    name: str
    description: str = ""
    kind: str = "Custom"


class _RoleGrantWrite(BaseModel):
    permissionId: str


class _AssignWrite(BaseModel):
    principalId: str
    roleId: str
    scopeInstanceId: str | None = None


class _ScopeTypeWrite(BaseModel):
    name: str
    resolverKey: str
    parentId: str | None = None
    inheritPermissions: bool = True


class _ScopeInstanceWrite(BaseModel):
    value: str
    displayName: str | None = None
    parentId: str | None = None
    inheritFromParent: bool = True


class _PolicyWrite(BaseModel):
    name: str
    effect: Literal["Allow", "Deny"] = "Deny"
    priority: int = 100
    unconditional: bool = True
    allowWithoutRole: bool = False
    resourceId: str | None = None
    actionId: str | None = None
    roleId: str | None = None
    groupId: str | None = None
    scopeId: str | None = None
    scopeInstanceId: str | None = None
    oauthScopes: list[str] = Field(default_factory=list)


class _GrantWrite(BaseModel):
    connector: str
    principalType: Literal["user", "group", "role", "service_account"]
    principalId: str
    scopeKey: str
    resourceBoundary: str = "*"
    effect: Literal["Allow", "Deny"] = "Allow"
    expiresInHours: int | None = None


class _DecisionWrite(BaseModel):
    principal: str
    resource: str
    action: str
    scope: str = ""
    context: dict[str, Any] = Field(default_factory=dict)


def create_rbac_router(rbac: EmbeddedRBAC, host_app: FastAPI | None = None) -> APIRouter:
    """Create a headless RBAC Admin & Decision API router mounted directly inside the host FastAPI app."""
    router = APIRouter(tags=["Embedded RBAC"])
    admin_dep = rbac.verifier.require_admin_dep()
    user_dep = rbac.verifier.current_principal_dep()

    @router.get("/health")
    def rbac_health():
        return {"status": "ok", "mode": "embedded", "schema": rbac.config.schema}

    # --- Users ---
    @router.get("/users")
    def list_users(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            return [{"id": u.id, "subject": u.subject, "name": u.name, "email": u.email, "status": u.status, "accessRevoked": u.access_revoked} for u in db.scalars(select(User)).all()]

    @router.post("/users", status_code=201)
    def create_user(body: _UserWrite, actor: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            row = User(subject=body.subject, name=body.name, email=body.email, user_type=body.userType)
            db.add(row)
            db.flush()
            db.add(AuditEvent(actor=actor.subject, subject=row.subject, action="user:create", target=row.id, result="Changed"))
            db.commit()
            rbac.invalidate_cache()
            return {"id": row.id, "subject": row.subject, "name": row.name}

    @router.post("/users/{user_id}/revoke")
    def revoke_user(user_id: str, actor: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            row = db.get(User, user_id)
            if not row:
                raise HTTPException(404, "User not found")
            row.access_revoked = True
            row.status = "Paused"
            db.add(AuditEvent(actor=actor.subject, subject=row.subject, action="user:revoke", target=row.id, result="Denied"))
            db.commit()
            rbac.invalidate_cache()
            return {"revoked": True, "id": row.id}

    # --- Groups ---
    @router.get("/groups")
    def list_groups(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            return [{"id": g.id, "name": g.name, "description": g.description, "status": g.status} for g in db.scalars(select(Group)).all()]

    @router.post("/groups", status_code=201)
    def create_group(body: _NameWrite, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            row = Group(name=body.name, description=body.description)
            db.add(row)
            db.commit()
            return {"id": row.id, "name": row.name}

    @router.post("/groups/{group_id}/members/{user_id}", status_code=201)
    def add_group_member(group_id: str, user_id: str, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            db.add(UserGroup(group_id=group_id, user_id=user_id))
            db.commit()
            rbac.invalidate_cache()
            return {"added": True}

    # --- Roles & Permissions ---
    @router.get("/roles")
    def list_roles(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            return [{"id": r.id, "name": r.name, "description": r.description, "type": r.role_type, "isSystem": is_system_locked(r.role_type), "status": r.status} for r in db.scalars(select(Role)).all()]

    @router.post("/roles", status_code=201)
    def create_role(body: _NameWrite, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            row = Role(name=body.name, description=body.description, role_type=body.kind)
            db.add(row)
            db.commit()
            return {"id": row.id, "name": row.name}

    @router.delete("/roles/{role_id}")
    def delete_role(role_id: str, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            row = db.get(Role, role_id)
            if not row:
                raise HTTPException(404, "Role not found")
            if is_system_locked(row.role_type):
                raise HTTPException(403, "System roles cannot be deleted")
            db.delete(row)
            db.commit()
            rbac.invalidate_cache()
            return {"deleted": True}

    @router.get("/permissions")
    def list_permissions(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            return [{"id": p.id, "name": p.name, "description": p.description, "status": p.status} for p in db.scalars(select(Permission)).all()]

    @router.post("/roles/{role_id}/permissions", status_code=201)
    def grant_role_permission(role_id: str, body: _RoleGrantWrite, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            role = db.get(Role, role_id)
            if not role or is_system_locked(role.role_type):
                raise HTTPException(403 if role else 404, "Role missing or system-locked")
            db.add(RolePermission(role_id=role_id, permission_id=body.permissionId))
            db.commit()
            rbac.invalidate_cache()
            return {"granted": True}

    # --- Assignments ---
    @router.post("/assignments/users", status_code=201)
    def assign_user_role(body: _AssignWrite, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            row = RoleScopeAssignment(user_id=body.principalId, role_id=body.roleId, scope_instance_id=body.scopeInstanceId) if body.scopeInstanceId else UserRole(user_id=body.principalId, role_id=body.roleId)
            db.add(row)
            db.commit()
            rbac.invalidate_cache()
            return {"id": row.id, "assigned": True}

    @router.post("/assignments/groups", status_code=201)
    def assign_group_role(body: _AssignWrite, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            row = GroupRoleScopeAssignment(group_id=body.principalId, role_id=body.roleId, scope_instance_id=body.scopeInstanceId) if body.scopeInstanceId else GroupRoleMapping(group_id=body.principalId, role_id=body.roleId)
            db.add(row)
            db.commit()
            rbac.invalidate_cache()
            return {"id": row.id, "assigned": True}

    # --- Scope Types, Scopes & 1-Indexed Hierarchy ---
    @router.get("/scope-types")
    def list_scope_types(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            rows = db.scalars(select(ScopeType)).all()
            depths = compute_depths(rows)
            return sorted(
                [{"id": r.id, "name": r.name, "resolverKey": r.resolver_key, "parentId": r.parent_id, "level": depths[r.id], "isSystem": is_system_locked(r.scope_kind)} for r in rows],
                key=lambda x: (x["level"], x["name"].lower()),
            )

    @router.post("/scope-types", status_code=201)
    def create_scope_type(body: _ScopeTypeWrite, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            rows = db.scalars(select(ScopeType)).all()
            depths = compute_depths(rows)
            level = (depths.get(body.parentId, 1) + 1) if body.parentId else 1
            row = ScopeType(name=body.name, resolver_key=body.resolverKey, parent_id=body.parentId, inherit_permissions=body.inheritPermissions, hierarchy_order=level)
            db.add(row)
            db.commit()
            return {"id": row.id, "name": row.name, "level": level}

    @router.delete("/scope-types/{type_id}")
    def delete_scope_type(type_id: str, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            row = db.get(ScopeType, type_id)
            if not row:
                raise HTTPException(404, "Scope type not found")
            if is_system_locked(row.scope_kind):
                raise HTTPException(403, "System scope types cannot be deleted")
            db.delete(row)
            db.commit()
            return {"deleted": True}

    @router.get("/scopes")
    def list_scopes(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            return [{"id": s.id, "name": s.name, "type": s.scope_kind, "isSystem": is_system_locked(s.scope_kind), "inheritPermissions": s.inherit_permissions} for s in db.scalars(select(Scope)).all()]

    @router.post("/scopes", status_code=201)
    def create_scope(body: _NameWrite, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            row = Scope(name=body.name, description=body.description, scope_kind=body.kind)
            db.add(row)
            db.commit()
            return {"id": row.id, "name": row.name}

    @router.get("/scopes/{scope_id}/instances")
    def list_scope_instances(scope_id: str, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            rows = db.scalars(select(ScopeInstance).where(ScopeInstance.scope_id == scope_id)).all()
            depths = compute_depths(rows)
            return sorted(
                [{"id": i.id, "value": i.value, "parentId": i.parent_id, "level": depths[i.id]} for i in rows],
                key=lambda x: (x["level"], x["value"].lower()),
            )

    @router.post("/scopes/{scope_id}/instances", status_code=201)
    def create_scope_instance(scope_id: str, body: _ScopeInstanceWrite, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            scope = db.get(Scope, scope_id)
            if not scope:
                raise HTTPException(404, "Scope not found")
            if is_system_locked(scope.scope_kind):
                raise HTTPException(403, "System-level scopes cannot be modified")
            row = ScopeInstance(scope_id=scope_id, value=body.value, display_name=body.displayName or body.value, parent_id=body.parentId, inherit_from_parent=body.inheritFromParent)
            db.add(row)
            db.commit()
            rbac.invalidate_cache()
            return {"id": row.id, "value": row.value}

    @router.put("/scopes/{scope_id}/permissions/{resource_action_id}")
    def enable_scope_permission(scope_id: str, resource_action_id: str, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            scope = db.get(Scope, scope_id)
            if not scope or is_system_locked(scope.scope_kind):
                raise HTTPException(403 if scope else 404, "Scope missing or system-locked")
            if not db.scalar(select(ResourceScopeAction.id).where(ResourceScopeAction.scope_id == scope_id, ResourceScopeAction.resource_action_id == resource_action_id)):
                db.add(ResourceScopeAction(scope_id=scope_id, resource_action_id=resource_action_id))
                db.commit()
                rbac.invalidate_cache()
            return {"enabled": True}

    # --- Policies & M2M Role-Policy Links ---
    @router.get("/policies")
    def list_policies(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            return [{"id": p.id, "name": p.name, "effect": p.effect, "priority": p.priority, "scopeId": p.scope_id, "oauthScopes": p.oauth_scopes, "status": p.status} for p in db.scalars(select(Policy)).all()]

    @router.post("/policies", status_code=201)
    def create_policy(body: _PolicyWrite, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            if body.scopeId:
                sc = db.get(Scope, body.scopeId)
                if sc and is_system_locked(sc.scope_kind):
                    raise HTTPException(403, "System-level scope policies cannot be created")
            row = Policy(
                name=body.name, effect=body.effect, priority=body.priority,
                unconditional=body.unconditional, allow_without_role=body.allowWithoutRole,
                resource_id=body.resourceId, action_id=body.actionId, role_id=body.roleId,
                group_id=body.groupId, scope_id=body.scopeId, scope_instance_id=body.scopeInstanceId,
                oauth_scopes=body.oauthScopes,
            )
            db.add(row)
            db.commit()
            rbac.invalidate_cache()
            return {"id": row.id, "name": row.name}

    @router.post("/roles/{role_id}/policies/{policy_id}", status_code=201)
    def attach_policy_to_role(role_id: str, policy_id: str, _: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            db.add(RolePolicy(role_id=role_id, policy_id=policy_id))
            db.commit()
            rbac.invalidate_cache()
            return {"attached": True}

    # --- Discovery & Endpoints ---
    @router.get("/endpoints")
    def list_endpoints(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            return [{"id": e.id, "method": e.method, "path": e.path, "operation": e.operation, "mapped": bool(e.resource_action_id)} for e in db.scalars(select(ResourceEndpoint)).all()]

    @router.post("/discover")
    def discover_routes(_: SDKPrincipal = Depends(admin_dep)):
        if host_app is None:
            raise HTTPException(400, "No host FastAPI app attached for route discovery")
        return rbac.discover_from_fastapi(host_app)

    # --- External Access Grants ---
    @router.get("/external-grants")
    def list_external_grants(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            return [{"id": g.id, "connector": g.connector, "principalType": g.principal_type, "principalId": g.principal_id, "scopeKey": g.scope_key, "resourceBoundary": g.resource_boundary, "effect": g.effect, "status": g.status} for g in db.scalars(select(ExternalAccessGrant)).all()]

    @router.post("/external-grants", status_code=201)
    def create_external_grant(body: _GrantWrite, _: SDKPrincipal = Depends(admin_dep)):
        exp = (datetime.now(timezone.utc) + timedelta(hours=body.expiresInHours)) if body.expiresInHours else None
        with rbac.session() as db:
            row = ExternalAccessGrant(connector=body.connector.lower(), principal_type=body.principalType, principal_id=body.principalId, scope_key=body.scopeKey, resource_boundary=body.resourceBoundary, effect=body.effect, expires_at=exp)
            db.add(row)
            db.commit()
            return {"id": row.id, "status": row.status}

    # --- Decisions & Audit (for custom UIs and service checks) ---
    @router.post("/decisions")
    def decide(body: _DecisionWrite, actor: SDKPrincipal = Depends(user_dep)):
        if not actor.is_admin and actor.subject != body.principal:
            raise HTTPException(403, "Cannot evaluate another principal")
        with rbac.session() as db:
            res = rbac.evaluate(db, body.principal, body.resource, body.action, scope=body.scope, context=body.context)
            db.add(AuthorizationDecision(actor=actor.subject, subject=body.principal, resource=body.resource, action=body.action, scope=body.scope, decision=res.decision, reason=res.reason, policy_id=res.policy_id, cache_hit=res.cache_hit))
            db.add(AuditEvent(actor=actor.subject, subject=body.principal, policy_id=res.policy_id, action=f"{body.resource}:{body.action}", target=body.scope, result="Allowed" if res.decision == "ALLOW" else "Denied"))
            db.commit()
            return {"decision": res.decision, "reason": res.reason, "matchedPolicy": res.matched_policy, "trace": res.trace}

    @router.get("/audit")
    def list_audit(_: SDKPrincipal = Depends(admin_dep)):
        with rbac.session() as db:
            rows = db.scalars(select(AuditEvent).order_by(AuditEvent.time.desc()).limit(100)).all()
            return [{"id": r.id, "time": r.time, "actor": r.actor, "subject": r.subject, "policyId": r.policy_id, "action": r.action, "target": r.target, "result": r.result} for r in rows]

    return router
