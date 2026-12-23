from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.tenant import AuditEvent, DirectoryConnection, Group, GroupRoleMapping, Role, SyncRun, User, UserGroup
from app.services.cache import cache
from app.services.keycloak import KeycloakAdminClient
from app.services.tenants import tenant_db


router = APIRouter(prefix="/apps/{app_id}/directory", tags=["Directory synchronization"])


class ImportGroups(BaseModel):
    groupIds: list[str] = Field(min_length=1, max_length=100)
    roleId: str | None = None

    @field_validator("groupIds")
    @classmethod
    def unique_groups(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("Group IDs must be unique")
        return value


def keycloak_groups(client: KeycloakAdminClient) -> dict[str, dict]:
    return {item["id"]: item for item in client.list_items("groups") if item.get("id")}


def sync_selected_groups(db: Session, sources: list[dict], memberships: dict[str, list[dict]]) -> tuple[int, int]:
    user_count = 0
    for source in sources:
        external_id = source["id"]
        group = db.scalar(select(Group).where(Group.external_id == external_id))
        if not group:
            group = Group(external_id=external_id, name=source.get("name", external_id), description="Synced from Keycloak", type="Synced", status="Active")
            db.add(group)
            db.flush()
        else:
            group.name = source.get("name", group.name)
            group.status = "Active"
        member_ids: set[str] = set()
        for source_user in memberships.get(external_id, []):
            subject = source_user.get("id")
            if not subject:
                continue
            user = db.scalar(select(User).where(User.subject == subject))
            if not user and source_user.get("email"):
                user = db.scalar(select(User).where(User.email == source_user["email"]))
            if not user:
                name = (f"{source_user.get('firstName', '')} {source_user.get('lastName', '')}").strip() or source_user.get("username") or subject
                user = User(subject=subject, name=name, description=source_user.get("email") or "", type="Human")
                db.add(user)
            else:
                user.subject = subject
            user.email = source_user.get("email")
            user.status = "Active" if source_user.get("enabled", True) else "Paused"
            db.flush()
            member_ids.add(user.id)
            user_count += 1
            if not db.scalar(select(UserGroup).where(UserGroup.user_id == user.id, UserGroup.group_id == group.id)):
                db.add(UserGroup(user_id=user.id, group_id=group.id))
        for membership in db.scalars(select(UserGroup).where(UserGroup.group_id == group.id)).all():
            if membership.user_id not in member_ids:
                db.delete(membership)
    return len(sources), user_count


def record_sync(db: Session, actor: Principal, app_id: str, group_count: int, user_count: int, action: str) -> None:
    connection = db.scalar(select(DirectoryConnection).where(DirectoryConnection.provider_alias == "keycloak"))
    if not connection:
        connection = DirectoryConnection(name="Keycloak realm", description="Brokered directory", status="Active", type="Keycloak", provider_alias="keycloak")
        db.add(connection)
        db.flush()
    db.add(SyncRun(connection_id=connection.id, status="Success", imported=group_count + user_count))
    db.add(AuditEvent(actor=actor.subject, action=action, target=connection.id, result="Changed", source="Keycloak Admin API", metadata_json={"groups": group_count, "users": user_count}))
    cache.invalidate_app(app_id)
    db.commit()


@router.get("/available-groups")
def available_groups(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(app_id, central) as db:
        selected = {group.external_id for group in db.scalars(select(Group).where(Group.external_id.is_not(None))).all()}
    return [{"id": group_id, "name": source.get("name", group_id), "selected": group_id in selected} for group_id, source in keycloak_groups(KeycloakAdminClient()).items()]


@router.post("/import-groups")
def import_groups(app_id: str, body: ImportGroups, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    client = KeycloakAdminClient()
    inventory = keycloak_groups(client)
    if any(group_id not in inventory for group_id in body.groupIds):
        raise HTTPException(status_code=422, detail="One or more Keycloak groups do not exist")
    sources = [inventory[group_id] for group_id in body.groupIds]
    memberships = {group_id: client.group_members(group_id) for group_id in body.groupIds}
    with tenant_db(app_id, central) as db:
        role = db.get(Role, body.roleId) if body.roleId else None
        if body.roleId and (not role or role.status != "Active" or role.type == "System"):
            raise HTTPException(status_code=422, detail="Choose an active custom role in this application")
        group_count, user_count = sync_selected_groups(db, sources, memberships)
        if role:
            for group_id in body.groupIds:
                group = db.scalar(select(Group).where(Group.external_id == group_id))
                if not db.scalar(select(GroupRoleMapping).where(GroupRoleMapping.group_id == group.id, GroupRoleMapping.role_id == role.id)):
                    db.add(GroupRoleMapping(group_id=group.id, role_id=role.id))
        record_sync(db, actor, app_id, group_count, user_count, "directory:import-groups")
    return {"status": "Success", "groups": group_count, "users": user_count}


@router.post("/sync")
def sync_directory(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    with tenant_db(app_id, central) as db:
        selected_ids = [group.external_id for group in db.scalars(select(Group).where(Group.external_id.is_not(None))).all()]
    if not selected_ids:
        raise HTTPException(status_code=400, detail="Select Keycloak groups for this application before syncing")
    client = KeycloakAdminClient()
    inventory = keycloak_groups(client)
    if any(group_id not in inventory for group_id in selected_ids):
        raise HTTPException(status_code=422, detail="A selected Keycloak group no longer exists")
    sources = [inventory[group_id] for group_id in selected_ids]
    memberships = {group_id: client.group_members(group_id) for group_id in selected_ids}
    with tenant_db(app_id, central) as db:
        group_count, user_count = sync_selected_groups(db, sources, memberships)
        record_sync(db, actor, app_id, group_count, user_count, "directory:sync")
    return {"status": "Success", "groups": group_count, "users": user_count, "imported": group_count + user_count}
