"""Production-grade SCIM 2.0 (RFC 7643 / RFC 7644) provisioning API.

Mounted at ``/api/v1/scim/v2``. Every endpoint requires an authenticated
platform-admin bearer JWT (or a configured SCIM 2.0 bearer token stored encrypted
on the active ``SCIM 2.0`` IdentityProvider record — never unauthenticated).
"""
from __future__ import annotations

import hmac
from datetime import datetime, timezone
from typing import Any
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.db import get_central_db
from app.core.security import Principal, decode_token, decrypt
from app.models.central import IdentityProvider
from app.models.tenant import AuditEvent, Group, User, UserGroup
from app.services.cache import cache
from app.services.identity_correlation import link_verified_identity
from app.services.tenants import ensure_primary_application, tenant_db


router = APIRouter(prefix="/scim/v2", tags=["SCIM 2.0 Provisioning"])


def _require_scim_auth(
    authorization: str = Header(default=""),
    central: Session = Depends(get_central_db),
) -> Principal:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="SCIM bearer token required")
    presented = authorization.split(" ", 1)[1].strip()
    if not presented:
        raise HTTPException(status_code=401, detail="SCIM bearer token required")

    # 1. Check dedicated SCIM 2.0 provider bearer token (constant-time compare)
    scim_idps = central.scalars(
        select(IdentityProvider).where(IdentityProvider.type == "SCIM 2.0", IdentityProvider.status == "Active")
    ).all()
    for idp in scim_idps:
        if idp.encrypted_api_token:
            expected = decrypt(idp.encrypted_api_token)
            if expected and hmac.compare_digest(presented, expected):
                return Principal(subject=f"scim:{idp.alias}", email=None, client_id=idp.alias, platform_admin=True, claims={"scope": "scim"})

    # 2. Fall back to verified platform-admin JWT
    try:
        principal = decode_token(presented)
    except HTTPException as exc:
        raise HTTPException(status_code=401, detail="Invalid SCIM bearer token") from exc
    if not principal.platform_admin:
        raise HTTPException(status_code=403, detail="SCIM provisioning requires admin or SCIM bearer token")
    return principal


def _scim_user(user: User) -> dict[str, Any]:
    parts = (user.name or "").split(" ", 1)
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "id": user.id,
        "externalId": user.subject,
        "userName": user.email or user.subject,
        "name": {"formatted": user.name, "givenName": parts[0], "familyName": parts[1] if len(parts) > 1 else ""},
        "emails": ([{"value": user.email, "primary": True}] if user.email else []),
        "active": user.status == "Active" and not getattr(user, "deleted_in_source", False) and not getattr(user, "access_revoked", False),
        "meta": {"resourceType": "User", "created": user.created_at.isoformat() if user.created_at else None, "lastModified": user.updated_at.isoformat() if user.updated_at else None},
    }


def _scim_group(group: Group, members: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "id": group.id,
        "externalId": group.external_id,
        "displayName": group.name,
        "members": members,
        "meta": {"resourceType": "Group", "created": group.created_at.isoformat() if group.created_at else None, "lastModified": group.updated_at.isoformat() if group.updated_at else None},
    }


class SCIMPatchOp(BaseModel):
    schemas: list[str] = Field(default_factory=lambda: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"])
    Operations: list[dict[str, Any]] = Field(default_factory=list)


@router.get("/ServiceProviderConfig")
def service_provider_config(actor: Principal = Depends(_require_scim_auth)):
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": 200},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [{"type": "oauthbearertoken", "name": "OAuth Bearer Token", "primary": True}],
    }


@router.get("/Schemas")
def schemas(actor: Principal = Depends(_require_scim_auth)):
    return {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 2,
        "Resources": [
            {"id": "urn:ietf:params:scim:schemas:core:2.0:User", "name": "User"},
            {"id": "urn:ietf:params:scim:schemas:core:2.0:Group", "name": "Group"},
        ],
    }


@router.get("/Users")
def list_scim_users(
    filter: str | None = Query(default=None),
    startIndex: int = Query(default=1, ge=1),
    count: int = Query(default=100, ge=1, le=200),
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(_require_scim_auth),
):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        rows = db.scalars(select(User).order_by(User.created_at.asc())).all()
        if filter:
            fl = filter.lower()
            if 'eq "' in fl:
                val = filter.split('"', 2)[1].strip().lower()
                if "username" in fl or "email" in fl:
                    rows = [u for u in rows if (u.email or "").lower() == val or (u.subject or "").lower() == val]
                elif "externalid" in fl:
                    rows = [u for u in rows if (u.subject or "").lower() == val]
        total = len(rows)
        page = rows[startIndex - 1 : startIndex - 1 + count]
        return {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": total,
            "startIndex": startIndex,
            "itemsPerPage": len(page),
            "Resources": [_scim_user(u) for u in page],
        }


@router.post("/Users", status_code=201)
def create_scim_user(
    payload: dict[str, Any],
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(_require_scim_auth),
):
    user_name = str(payload.get("userName") or "").strip()
    ext_id = str(payload.get("externalId") or user_name).strip()
    if not ext_id:
        raise HTTPException(status_code=422, detail="userName or externalId is required")
    emails = payload.get("emails") or []
    email = next((e.get("value") for e in emails if isinstance(e, dict) and e.get("value")), user_name if "@" in user_name else None)
    name_obj = payload.get("name") or {}
    full_name = str(name_obj.get("formatted") or f"{name_obj.get('givenName', '')} {name_obj.get('familyName', '')}".strip() or user_name or ext_id)
    active = bool(payload.get("active", True))
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        user = db.scalar(select(User).where(User.subject == ext_id))
        if not user and email:
            user = db.scalar(select(User).where(User.email == email))
        if not user:
            user = User(subject=ext_id, name=full_name, email=email, description=email or "", type="Human", external_source="scim", status="Active" if active else "Paused")
            db.add(user)
        else:
            user.name = full_name
            user.email = email
            user.external_source = "scim"
            user.deleted_in_source = False
            if not getattr(user, "access_revoked", False):
                user.status = "Active" if active else "Paused"
        user.last_synced_at = datetime.now(timezone.utc)
        db.flush()
        link_verified_identity(db, user, issuer=None, subject=ext_id, provider_alias="scim", external_id=ext_id)
        db.add(AuditEvent(actor=actor.subject, action="scim:user-upsert", target=user.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        cache.invalidate_app(app.id)
        db.commit()
        return _scim_user(user)


@router.get("/Users/{user_id}")
def get_scim_user(user_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        user = db.get(User, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        return _scim_user(user)


@router.patch("/Users/{user_id}")
def patch_scim_user(user_id: str, body: SCIMPatchOp, central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        user = db.get(User, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        for op in body.Operations:
            path = str(op.get("path") or "").lower()
            val = op.get("value")
            if path == "active" or (not path and isinstance(val, dict) and "active" in val):
                is_active = bool(val["active"] if isinstance(val, dict) else val)
                user.status = "Active" if is_active else "Paused"
                user.deleted_in_source = not is_active
                if not is_active:
                    user.access_revoked = True
            if path == "name.formatted" and isinstance(val, str):
                user.name = val
        user.last_synced_at = datetime.now(timezone.utc)
        db.add(AuditEvent(actor=actor.subject, action="scim:user-patch", target=user.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        cache.invalidate_app(app.id)
        db.commit()
        return _scim_user(user)


@router.delete("/Users/{user_id}", status_code=204)
def delete_scim_user(user_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        user = db.get(User, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        user.status = "Paused"
        user.deleted_in_source = True
        user.access_revoked = True
        db.add(AuditEvent(actor=actor.subject, action="scim:user-delete", target=user.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        cache.invalidate_app(app.id)
        db.commit()
    return Response(status_code=204)


@router.get("/Groups")
def list_scim_groups(central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        groups = db.scalars(select(Group).order_by(Group.name.asc())).all()
        resources = []
        for g in groups:
            ugs = db.scalars(select(UserGroup).where(UserGroup.group_id == g.id)).all()
            members = [{"value": ug.user_id} for ug in ugs]
            resources.append(_scim_group(g, members))
        return {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": len(resources),
            "startIndex": 1,
            "itemsPerPage": len(resources),
            "Resources": resources,
        }


@router.post("/Groups", status_code=201)
def create_scim_group(payload: dict[str, Any], central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    display_name = str(payload.get("displayName") or "").strip()
    if not display_name:
        raise HTTPException(status_code=422, detail="displayName is required")
    ext_id = str(payload.get("externalId") or display_name).strip()
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        group = db.scalar(select(Group).where(Group.external_id == ext_id))
        if not group:
            group = Group(name=display_name, external_id=ext_id, description="Provisioned via SCIM 2.0", type="Synced", status="Active", external_source="scim", last_synced_at=datetime.now(timezone.utc))
            db.add(group)
            db.flush()
        members_out = []
        for m in payload.get("members") or []:
            uid = str(m.get("value") or "") if isinstance(m, dict) else ""
            if uid and db.get(User, uid):
                if not db.scalar(select(UserGroup).where(UserGroup.user_id == uid, UserGroup.group_id == group.id)):
                    db.add(UserGroup(user_id=uid, group_id=group.id))
                members_out.append({"value": uid})
        db.add(AuditEvent(actor=actor.subject, action="scim:group-upsert", target=group.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        cache.invalidate_app(app.id)
        db.commit()
        return _scim_group(group, members_out)


@router.patch("/Groups/{group_id}")
def patch_scim_group(group_id: str, body: SCIMPatchOp, central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        group = db.get(Group, group_id)
        if not group:
            raise HTTPException(status_code=404, detail="Group not found")
        for op in body.Operations:
            kind = str(op.get("op") or "").lower()
            path = str(op.get("path") or "").lower()
            val = op.get("value")
            if "members" in path:
                items = val if isinstance(val, list) else ([val] if isinstance(val, dict) else [])
                for m in items:
                    uid = str(m.get("value") or "") if isinstance(m, dict) else ""
                    if not uid:
                        continue
                    if kind == "remove":
                        existing = db.scalar(select(UserGroup).where(UserGroup.user_id == uid, UserGroup.group_id == group.id))
                        if existing:
                            db.delete(existing)
                    elif db.get(User, uid) and not db.scalar(select(UserGroup).where(UserGroup.user_id == uid, UserGroup.group_id == group.id)):
                        db.add(UserGroup(user_id=uid, group_id=group.id))
            elif path == "displayname" and isinstance(val, str):
                group.name = val
        group.last_synced_at = datetime.now(timezone.utc)
        db.add(AuditEvent(actor=actor.subject, action="scim:group-patch", target=group.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        cache.invalidate_app(app.id)
        db.commit()
        ugs = db.scalars(select(UserGroup).where(UserGroup.group_id == group.id)).all()
        return _scim_group(group, [{"value": ug.user_id} for ug in ugs])


@router.delete("/Groups/{group_id}", status_code=204)
def delete_scim_group(group_id: str, central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app = ensure_primary_application(central, actor.subject)
    with tenant_db(app.id, central) as db:
        group = db.get(Group, group_id)
        if not group:
            raise HTTPException(status_code=404, detail="Group not found")
        group.status = "Paused"
        group.deleted_in_source = True
        db.add(AuditEvent(actor=actor.subject, action="scim:group-delete", target=group.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        cache.invalidate_app(app.id)
        db.commit()
    return Response(status_code=204)
