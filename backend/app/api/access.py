from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.schemas import AssignmentWrite, DecisionRequest, DecisionResponse, GroupRoleWrite, PermissionGrantWrite
from app.core.db import get_central_db
from app.core.security import Principal, current_principal, require_admin, require_tenant_access
from app.models.tenant import AuditEvent, AuthorizationDecision, Group, GroupRoleMapping, Permission, Role, RolePermission, RoleScopeAssignment, ScopeInstance, User, UserRole
from app.services.cache import cache
from app.services.decisions import evaluate
from app.services.tenants import tenant_db


router = APIRouter(tags=["Authorization"])


@router.post("/decisions", response_model=DecisionResponse)
def decide(body: DecisionRequest, central: Session = Depends(get_central_db), actor: Principal = Depends(current_principal)):
    require_tenant_access(body.appId, actor)
    if not actor.platform_admin and actor.subject != body.principal and actor.claims.get("service_account") is not True:
        raise HTTPException(status_code=403, detail="Cannot evaluate another principal")
    key = cache.key(body.appId, body.principal, body.resource, body.action, body.scope)
    try:
        cached = cache.get(key) if not body.context else None
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="Authorization unavailable") from exc
    with tenant_db(body.appId, central) as db:
        result = DecisionResponse.model_validate(cached) if cached else evaluate(db, body)
        db.add(AuthorizationDecision(subject=body.principal, resource=body.resource, action=body.action, scope=body.scope, decision=result.decision, reason=result.reason))
        db.add(AuditEvent(actor=body.principal, action=f"{body.resource}:{body.action}", target=body.scope, result="Allowed" if result.decision == "ALLOW" else "Denied", source="Decision API"))
        db.commit()
    if not cached and not body.context:
        try:
            cache.set(key, result.model_dump())
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail="Authorization unavailable") from exc
    return result


@router.post("/simulate", response_model=DecisionResponse)
def simulate(body: DecisionRequest, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(body.appId, central) as db:
        return evaluate(db, body)


@router.post("/apps/{app_id}/assignments", status_code=201)
def assign_role(app_id: str, body: AssignmentWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(app_id, central) as db:
        user, role = db.get(User, body.user_id), db.get(Role, body.role_id)
        if not user or not role or role.status != "Active" or role.type == "System":
            raise HTTPException(status_code=422, detail="Invalid user or assignable role")
        if user.subject == actor.subject:
            raise HTTPException(status_code=403, detail="Self-assignment is not allowed")
        if body.scope_instance_id:
            if not db.get(ScopeInstance, body.scope_instance_id):
                raise HTTPException(status_code=422, detail="Unknown scope instance")
            db.add(RoleScopeAssignment(user_id=user.id, role_id=role.id, scope_instance_id=body.scope_instance_id))
        else:
            db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by=actor.subject))
        db.add(AuditEvent(actor=actor.subject, action="role:assign", target=f"{user.id}:{role.id}", result="Changed", source="Admin API"))
        cache.invalidate_app(app_id)
        db.commit()
        return {"assigned": True}


@router.post("/apps/{app_id}/group-role-mappings", status_code=201)
def map_group_role(app_id: str, body: GroupRoleWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(app_id, central) as db:
        role = db.get(Role, body.role_id)
        if not db.get(Group, body.group_id) or not role or role.type == "System" or role.status != "Active":
            raise HTTPException(status_code=422, detail="Unknown group or role")
        db.add(GroupRoleMapping(group_id=body.group_id, role_id=body.role_id))
        cache.invalidate_app(app_id)
        db.commit()
        return {"mapped": True}


@router.post("/apps/{app_id}/role-permissions", status_code=201)
def grant_permission(app_id: str, body: PermissionGrantWrite, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(app_id, central) as db:
        role, permission = db.get(Role, body.role_id), db.get(Permission, body.permission_id)
        if not role or not permission or role.type == "System":
            raise HTTPException(status_code=422, detail="Invalid role or permission")
        db.add(RolePermission(role_id=role.id, permission_id=permission.id))
        cache.invalidate_app(app_id)
        db.commit()
        return {"granted": True}
