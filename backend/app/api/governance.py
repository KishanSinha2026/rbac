from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.central import PlatformAuditLog, PlatformRole, PlatformRoleAssignment, PlatformUser
from app.models.tenant import Scope, ScopeInstance
from app.services.tenants import tenant_db


router = APIRouter(tags=["Platform governance"])


class PlatformRoleInput(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""


class PlatformAssignmentInput(BaseModel):
    subject: str
    issuer: str | None = Field(default=None, max_length=500)
    role_id: str


class ScopeInstanceInput(BaseModel):
    value: str = Field(min_length=1, max_length=180)
    parent_id: str | None = None


@router.get("/platform/users")
def platform_users(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    return [{"id": row.id, "issuer": row.issuer, "subject": row.subject, "email": row.email, "displayName": row.display_name, "active": row.active} for row in central.scalars(select(PlatformUser).limit(100)).all()]


@router.get("/platform/roles")
def platform_roles(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    return [{"id": row.id, "name": row.name, "description": row.description, "status": row.status} for row in central.scalars(select(PlatformRole).limit(100)).all()]


@router.post("/platform/roles", status_code=201)
def create_platform_role(body: PlatformRoleInput, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    if central.scalar(select(PlatformRole.id).where(PlatformRole.name == body.name)):
        raise HTTPException(status_code=409, detail="Role already exists")
    role = PlatformRole(name=body.name, description=body.description, status="Active", type="Platform")
    central.add(role)
    central.commit()
    return {"id": role.id, "name": role.name}


@router.post("/platform/assignments", status_code=201)
def assign_platform_role(body: PlatformAssignmentInput, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    norm_issuer = (body.issuer or "").strip().rstrip("/")
    if not norm_issuer:
        raise HTTPException(status_code=422, detail="Trusted issuer is required for platform administrator assignments")
    actor_issuer = str((actor.claims or {}).get("iss") or "").strip().rstrip("/")
    if body.subject == actor.subject and norm_issuer == actor_issuer:
        raise HTTPException(status_code=403, detail="Self-assignment is not allowed")
    role = central.get(PlatformRole, body.role_id)
    if not role or role.status != "Active":
        raise HTTPException(status_code=422, detail="Role not active")
    user = central.scalar(select(PlatformUser).where(PlatformUser.issuer == norm_issuer, PlatformUser.subject == body.subject))
    if not user:
        user = PlatformUser(issuer=norm_issuer, subject=body.subject)
        central.add(user)
        central.flush()
    if central.scalar(select(PlatformRoleAssignment.id).where(PlatformRoleAssignment.user_id == user.id, PlatformRoleAssignment.role_id == role.id)):
        raise HTTPException(status_code=409, detail="Assignment exists")
    central.add(PlatformRoleAssignment(user_id=user.id, role_id=role.id))
    central.add(PlatformAuditLog(
        actor_subject=actor.subject,
        action="platform-role:assign",
        target=f"{user.id}:{role.id}",
        result="Changed",
        metadata_json={"issuer": norm_issuer, "subject": body.subject, "roleId": role.id},
    ))
    central.commit()
    return {"assigned": True, "issuer": norm_issuer, "subject": body.subject}


@router.get("/apps/{app_id}/scopes/{scope_id}/instances")
def list_scope_instances(app_id: str, scope_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(app_id, central) as db:
        if not db.get(Scope, scope_id):
            raise HTTPException(status_code=404, detail="Scope not found")
        return [{"id": row.id, "value": row.value, "parentId": row.parent_id} for row in db.scalars(select(ScopeInstance).where(ScopeInstance.scope_id == scope_id)).all()]


@router.post("/apps/{app_id}/scopes/{scope_id}/instances", status_code=201)
def create_scope_instance(app_id: str, scope_id: str, body: ScopeInstanceInput, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    from sqlalchemy.exc import IntegrityError
    from app.api.rbac import _is_system_locked, _would_create_cycle
    from app.core.security import require_tenant_access
    from app.models.tenant import AuditEvent
    from app.services.cache import cache
    from app.services.tenants import resolve_app_id

    resolved = resolve_app_id(app_id, central)
    require_tenant_access(resolved, actor, central=central)
    with tenant_db(resolved, central) as db:
        scope = db.get(Scope, scope_id)
        if not scope:
            raise HTTPException(status_code=404, detail="Scope not found")
        if _is_system_locked(scope):
            raise HTTPException(status_code=403, detail="System-level scopes cannot be modified")
        if body.parent_id:
            parent = db.get(ScopeInstance, body.parent_id)
            if not parent:
                raise HTTPException(status_code=422, detail="Parent scope instance not found")
            if _would_create_cycle(db, ScopeInstance, None, body.parent_id):
                raise HTTPException(status_code=422, detail="Hierarchy cycle detected")
        if db.scalar(select(ScopeInstance.id).where(ScopeInstance.scope_id == scope_id, ScopeInstance.value == body.value)):
            raise HTTPException(status_code=409, detail="Scope value already exists")
        row = ScopeInstance(scope_id=scope_id, value=body.value, parent_id=body.parent_id)
        db.add(row)
        try:
            db.flush()
            db.add(AuditEvent(actor=actor.subject, action="scope-instance:create", target=row.id, result="Changed", source="Admin API", category="RBAC"))
            db.commit()
            cache.invalidate_app(resolved)
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Scope value already exists") from exc
        return {"id": row.id, "value": row.value, "parentId": row.parent_id}
