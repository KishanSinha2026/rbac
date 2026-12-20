from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.models.tenant import AuditEvent, DirectoryConnection, Group, SyncRun, User, UserGroup
from app.services.cache import cache
from app.services.keycloak import KeycloakAdminClient
from app.services.tenants import tenant_db


router = APIRouter(prefix="/apps/{app_id}/directory", tags=["Directory synchronization"])


@router.post("/sync")
def sync_directory(app_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    client = KeycloakAdminClient()
    users = client.list_items("users")
    groups = client.list_items("groups")
    memberships = {source["id"]: client.group_members(source["id"]) for source in groups if source.get("id")}
    with tenant_db(app_id, central) as db:
        connection = db.scalar(select(DirectoryConnection).where(DirectoryConnection.provider_alias == "keycloak"))
        if not connection:
            connection = DirectoryConnection(name="Keycloak realm", description="Brokered directory", status="Active", type="Keycloak", provider_alias="keycloak")
            db.add(connection)
            db.flush()
        imported = 0
        for source in users:
            subject = source.get("id")
            if not subject:
                continue
            user = db.scalar(select(User).where(User.subject == subject))
            if not user and source.get("email"):
                user = db.scalar(select(User).where(User.email == source["email"]))
            if not user:
                user = User(subject=subject, name=source.get("firstName", "") + " " + source.get("lastName", ""), description=source.get("email", ""), type="Human")
                db.add(user)
            else:
                user.subject = subject
            user.email = source.get("email")
            user.status = "Active" if source.get("enabled", True) else "Paused"
            imported += 1
        db.flush()
        for source in groups:
            external_id = source.get("id")
            if not external_id:
                continue
            group = db.scalar(select(Group).where(Group.external_id == external_id))
            if not group:
                group = Group(external_id=external_id, name=source.get("name", external_id), description="Synced from Keycloak", type="Synced", status="Active")
                db.add(group)
            db.flush()
            for member in memberships.get(external_id, []):
                user = db.scalar(select(User).where(User.subject == member.get("id")))
                if user and not db.scalar(select(UserGroup).where(UserGroup.user_id == user.id, UserGroup.group_id == group.id)):
                    db.add(UserGroup(user_id=user.id, group_id=group.id))
            imported += 1
        db.add(SyncRun(connection_id=connection.id, status="Success", imported=imported))
        db.add(AuditEvent(actor=actor.subject, action="directory:sync", target=connection.id, result="Changed", source="Keycloak Admin API"))
        cache.invalidate_app(app_id)
        db.commit()
    return {"status": "Success", "imported": imported}
