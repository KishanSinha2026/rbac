from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.central import Application, ApplicationIdentityProvider, IdentityProvider, PlatformAuditLog, PlatformRole, PlatformRoleAssignment, PlatformUser
from app.models.tenant import Scope, ScopeInstance
from app.services.tenants import tenant_db


router = APIRouter(tags=["Platform governance"])


class PlatformRoleInput(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""


class PlatformAssignmentInput(BaseModel):
    subject: str
    role_id: str


class ScopeInstanceInput(BaseModel):
    value: str = Field(min_length=1, max_length=180)
    parent_id: str | None = None


@router.get("/platform/users")
def platform_users(central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    return [{"id": row.id, "subject": row.subject, "email": row.email, "displayName": row.display_name, "active": row.active} for row in central.scalars(select(PlatformUser).limit(100)).all()]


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
    if body.subject == actor.subject:
        raise HTTPException(status_code=403, detail="Self-assignment is not allowed")
    role = central.get(PlatformRole, body.role_id)
    if not role or role.status != "Active":
        raise HTTPException(status_code=422, detail="Role not active")
    user = central.scalar(select(PlatformUser).where(PlatformUser.subject == body.subject))
    if not user:
        user = PlatformUser(subject=body.subject)
        central.add(user)
        central.flush()
    if central.scalar(select(PlatformRoleAssignment.id).where(PlatformRoleAssignment.user_id == user.id, PlatformRoleAssignment.role_id == role.id)):
        raise HTTPException(status_code=409, detail="Assignment exists")
    central.add(PlatformRoleAssignment(user_id=user.id, role_id=role.id))
    central.add(PlatformAuditLog(actor_subject=actor.subject, action="platform-role:assign", target=f"{user.id}:{role.id}", result="Changed"))
    central.commit()
    return {"assigned": True}


@router.post("/apps/{app_id}/identity-providers/{provider_id}", status_code=201)
def attach_identity_provider(app_id: str, provider_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    if not central.get(Application, app_id) or not central.get(IdentityProvider, provider_id):
        raise HTTPException(status_code=404, detail="Application or provider not found")
    if central.scalar(select(ApplicationIdentityProvider.id).where(ApplicationIdentityProvider.application_id == app_id, ApplicationIdentityProvider.provider_id == provider_id)):
        raise HTTPException(status_code=409, detail="Provider already attached")
    central.add(ApplicationIdentityProvider(application_id=app_id, provider_id=provider_id))
    central.commit()
    return {"attached": True}


@router.get("/apps/{app_id}/scopes/{scope_id}/instances")
def list_scope_instances(app_id: str, scope_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(app_id, central) as db:
        if not db.get(Scope, scope_id):
            raise HTTPException(status_code=404, detail="Scope not found")
        return [{"id": row.id, "value": row.value, "parentId": row.parent_id} for row in db.scalars(select(ScopeInstance).where(ScopeInstance.scope_id == scope_id)).all()]


@router.post("/apps/{app_id}/scopes/{scope_id}/instances", status_code=201)
def create_scope_instance(app_id: str, scope_id: str, body: ScopeInstanceInput, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(app_id, central) as db:
        if not db.get(Scope, scope_id):
            raise HTTPException(status_code=404, detail="Scope not found")
        if body.parent_id and not db.get(ScopeInstance, body.parent_id):
            raise HTTPException(status_code=422, detail="Parent scope instance not found")
        if db.scalar(select(ScopeInstance.id).where(ScopeInstance.scope_id == scope_id, ScopeInstance.value == body.value)):
            raise HTTPException(status_code=409, detail="Scope value already exists")
        row = ScopeInstance(scope_id=scope_id, value=body.value, parent_id=body.parent_id)
        db.add(row)
        db.commit()
        return {"id": row.id, "value": row.value}
