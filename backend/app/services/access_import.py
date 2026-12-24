from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.api.schemas import AccessModelImport
from app.core.naming import normalize_permission_name, to_snake_case
from app.core.security import Principal
from app.models.tenant import Action, AuditEvent, Group, GroupRoleMapping, Permission, Resource, ResourceAction, ResourceEndpoint, Role, RolePermission
from app.services.cache import cache
from app.services.endpoint_rules import is_authentication_endpoint
from app.services.keycloak import KeycloakAdminClient
from app.services.tenants import tenant_db
from app.api.directory import keycloak_groups, sync_selected_groups


def import_access_model(app_id: str, body: AccessModelImport, central: Session, actor: Principal) -> dict:
    group_ids = list(dict.fromkeys(item.externalGroupId for item in body.groupRoleMappings))
    sources: list[dict] = []
    memberships: dict[str, list[dict]] = {}
    if group_ids:
        keycloak = KeycloakAdminClient()
        inventory = keycloak_groups(keycloak)
        if any(group_id not in inventory for group_id in group_ids):
            raise HTTPException(status_code=422, detail="One or more Keycloak groups do not exist")
        sources = [inventory[group_id] for group_id in group_ids]
        memberships = {group_id: keycloak.group_members(group_id) for group_id in group_ids}

    with tenant_db(app_id, central) as db:
        try:
            for spec in body.resources:
                res_name = to_snake_case(spec.name)
                norm_actions = list(dict.fromkeys(to_snake_case(a) for a in spec.actions if str(a or "").strip()))
                resource = db.scalar(select(Resource).where(func.lower(Resource.name) == res_name))
                if not resource:
                    resource = Resource(name=res_name, description=spec.description, status="Active", type="API resource")
                    db.add(resource)
                    db.flush()
                resource.tags = sorted({to_snake_case(a) for a in (resource.tags or [])} | set(norm_actions))
                for action_name in norm_actions:
                    action = db.scalar(select(Action).where(func.lower(Action.name) == action_name))
                    if not action:
                        action = Action(name=action_name, description=f"{action_name} action", status="Active", type="Action")
                        db.add(action)
                        db.flush()
                    link = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == resource.id, ResourceAction.action_id == action.id))
                    if not link:
                        link = ResourceAction(resource_id=resource.id, action_id=action.id)
                        db.add(link)
                        db.flush()
                    permission_name = f"{to_snake_case(resource.name)}:{action_name}"
                    permission = db.scalar(select(Permission).where(func.lower(Permission.name) == permission_name))
                    if not permission:
                        db.add(Permission(name=permission_name, description=f"{action_name} {res_name}", status="Active", type="Resource action", resource_action_id=link.id))
                    elif permission.resource_action_id not in (None, link.id):
                        raise HTTPException(status_code=409, detail=f"Permission {permission_name} belongs to another resource action")
                    else:
                        permission.name = permission_name
                        permission.resource_action_id = link.id
                db.flush()

            for spec in body.roles:
                role = db.scalar(select(Role).where(Role.name == spec.name))
                if not role:
                    role = Role(name=spec.name, description=spec.description, status="Active", type="Custom")
                    db.add(role)
                    db.flush()
                if role.type == "System":
                    raise HTTPException(status_code=403, detail=f"System role {role.name} cannot be imported")
                norm_perms = list(dict.fromkeys(normalize_permission_name(p) for p in spec.permissions if str(p or "").strip()))
                role.tags = sorted(set(role.tags or []) | set(norm_perms))
                for permission_name in norm_perms:
                    permission = db.scalar(select(Permission).where(func.lower(Permission.name) == permission_name, Permission.status == "Active"))
                    if not permission:
                        raise HTTPException(status_code=422, detail=f"Unknown permission: {permission_name}")
                    if not db.scalar(select(RolePermission).where(RolePermission.role_id == role.id, RolePermission.permission_id == permission.id)):
                        db.add(RolePermission(role_id=role.id, permission_id=permission.id))
                db.flush()

            for spec in body.endpointMappings:
                if is_authentication_endpoint(spec.path):
                    raise HTTPException(status_code=422, detail=f"Authentication endpoint cannot be mapped: {spec.path}")
                resource = db.scalar(select(Resource).where(Resource.name == spec.resource))
                action = db.scalar(select(Action).where(Action.name == spec.action))
                if not resource or not action:
                    raise HTTPException(status_code=422, detail=f"Unknown resource action for {spec.method} {spec.path}")
                link = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == resource.id, ResourceAction.action_id == action.id))
                if not link:
                    raise HTTPException(status_code=422, detail=f"Action is unavailable on {resource.name}")
                endpoint = db.scalar(select(ResourceEndpoint).where(ResourceEndpoint.method == spec.method, ResourceEndpoint.path == spec.path))
                if not endpoint:
                    endpoint = ResourceEndpoint(method=spec.method, path=spec.path, operation=spec.operation or f"{spec.method} {spec.path}")
                    db.add(endpoint)
                endpoint.resource_action_id = link.id

            if sources:
                sync_selected_groups(db, sources, memberships)
            for spec in body.groupRoleMappings:
                group = db.scalar(select(Group).where(Group.external_id == spec.externalGroupId))
                role = db.scalar(select(Role).where(Role.name == spec.roleName, Role.status == "Active"))
                if not group or not role or role.type == "System":
                    raise HTTPException(status_code=422, detail=f"Unknown assignable role for Keycloak group: {spec.roleName}")
                if not db.scalar(select(GroupRoleMapping).where(GroupRoleMapping.group_id == group.id, GroupRoleMapping.role_id == role.id)):
                    db.add(GroupRoleMapping(group_id=group.id, role_id=role.id))
                group.config = {**(group.config or {}), "owner": role.name}

            summary = {"resources": len(body.resources), "roles": len(body.roles), "endpoints": len(body.endpointMappings), "groups": len(group_ids)}
            db.add(AuditEvent(actor=actor.subject, action="access-model:import", target=app_id, result="Changed", source="Admin API", metadata_json=summary))
            cache.invalidate_app(app_id)
            db.commit()
            return summary
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="Imported access model conflicts with existing records") from exc
