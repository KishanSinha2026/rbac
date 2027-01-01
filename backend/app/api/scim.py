"""Production-grade SCIM 2.0 (RFC 7643 / RFC 7644) provisioning API.

Mounted at ``/api/v1/scim/v2``. Every endpoint requires an authenticated
platform-admin bearer JWT (or a configured SCIM 2.0 bearer token stored encrypted
on the active ``SCIM 2.0`` IdentityProvider record — never unauthenticated).
"""
from __future__ import annotations

import hmac
import re
from datetime import datetime, timezone
from typing import Any
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, decode_token, decrypt
from app.models.central import IdentityProvider
from app.models.tenant import AuditEvent, Group, User, UserGroup
from app.services.cache import cache
from app.services.identity_correlation import find_correlated_user, link_verified_identity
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
                claims: dict[str, Any] = {"scope": "scim", "scim_provider_alias": idp.alias}
                if getattr(idp, "application_id", None):
                    claims["application_id"] = idp.application_id
                return Principal(subject=f"scim:{idp.alias}", email=None, client_id=idp.alias, platform_admin=not bool(getattr(idp, "application_id", None)), claims=claims)

    # 2. Fall back to verified platform-admin JWT (never accept arbitrary user ID tokens as SCIM credentials)
    try:
        principal = decode_token(presented)
    except HTTPException as exc:
        raise HTTPException(status_code=401, detail="Invalid SCIM bearer token") from exc
    if principal.claims.get("token_use") == "id" or (principal.claims.get("at_hash") and "scope" not in principal.claims):
        raise HTTPException(status_code=401, detail="User ID tokens cannot be used as SCIM provisioning credentials")
    if not principal.platform_admin:
        raise HTTPException(status_code=403, detail="SCIM provisioning requires admin or SCIM bearer token")
    return principal


def _scim_provider_alias(actor: Principal) -> str:
    alias = str((actor.claims or {}).get("scim_provider_alias") or "default").strip()
    return f"scim:{alias}" if not alias.startswith("scim:") else alias


def _scim_user(user: User, external_id: str | None = None) -> dict[str, Any]:
    parts = (user.name or "").split(" ", 1)
    ext_val = external_id
    if ext_val is None:
        raw_sub = user.subject or ""
        if raw_sub.startswith("scim:") and raw_sub.count(":") >= 2:
            ext_val = raw_sub.split(":", 2)[2]
        else:
            ext_val = raw_sub
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "id": user.id,
        "externalId": ext_val,
        "userName": user.email or ext_val,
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
    x_nexyom_app_id: str = Header(default=""),
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(_require_scim_auth),
):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    conn_alias = _scim_provider_alias(actor)
    with tenant_db(app_id, central) as db:
        from app.models.tenant import UserIdentity
        rows = db.scalars(select(User).order_by(User.created_at.asc())).all()
        ext_by_uid = {
            ui.user_id: ui.external_id
            for ui in db.scalars(select(UserIdentity).where(UserIdentity.provider_alias == conn_alias, UserIdentity.external_id.is_not(None))).all()
        }
        # Restrict listing strictly to users linked to this SCIM connection when called with a dedicated SCIM credential.
        if (actor.claims or {}).get("scim_provider_alias"):
            rows = [u for u in rows if u.id in ext_by_uid]
        if filter:
            fl = filter.lower()
            if 'eq "' in fl:
                val = filter.split('"', 2)[1].strip().lower()
                if "username" in fl or "email" in fl:
                    rows = [u for u in rows if (u.email or "").lower() == val or (ext_by_uid.get(u.id) or "").lower() == val]
                elif "externalid" in fl:
                    rows = [u for u in rows if (ext_by_uid.get(u.id) or "").lower() == val]
        total = len(rows)
        page = rows[startIndex - 1 : startIndex - 1 + count]
        return {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": total,
            "startIndex": startIndex,
            "itemsPerPage": len(page),
            "Resources": [_scim_user(u, external_id=ext_by_uid.get(u.id)) for u in page],
        }


def _resolve_scim_app_id(central: Session, actor: Principal, x_nexyom_app_id: str = "") -> str:
    """Resolve SCIM target application strictly respecting credential binding (prevents cross-app provisioning)."""
    from app.services.tenants import resolve_app_id
    bound_app = str(actor.claims.get("application_id") or "").strip()
    requested = x_nexyom_app_id.strip() if isinstance(x_nexyom_app_id, str) else ""
    if bound_app and requested and resolve_app_id(requested, central) != bound_app:
        raise HTTPException(status_code=403, detail="SCIM credential is not authorized for the requested application")
    if bound_app:
        return bound_app
    if requested:
        return resolve_app_id(requested, central)
    if not get_settings().single_application_mode:
        raise HTTPException(status_code=400, detail="Explicit application identifier is required for SCIM operations in multi-application mode")
    return ensure_primary_application(central, actor.subject).id


def _parse_scim_bool(raw: Any, default: bool = True) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return raw != 0
    if isinstance(raw, str):
        lowered = raw.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return True
        if lowered in {"false", "0", "no", "off", ""}:
            return False
    raise HTTPException(status_code=422, detail=f"Invalid boolean value for active: {raw!r}")


@router.post("/Users", status_code=201)
def create_scim_user(
    payload: dict[str, Any],
    x_nexyom_app_id: str = Header(default=""),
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
    active = _parse_scim_bool(payload.get("active"), True)
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    conn_alias = _scim_provider_alias(actor)
    scoped_subject = f"{conn_alias}:{ext_id}"
    with tenant_db(app_id, central) as db:
        # Strictly correlate within this SCIM connection's provider_alias (never merge across connections or by email).
        user = find_correlated_user(
            db,
            subject=scoped_subject,
            issuer=None,
            external_id=ext_id,
            provider_alias=conn_alias,
        )
        is_new = user is None
        if is_new:
            user = User(
                subject=scoped_subject,
                name=full_name,
                email=email,
                description=email or "",
                type="Human",
                external_source=conn_alias,
                status="Active" if active else "Paused",
            )
            if not active:
                user.deleted_in_source = True
                user.access_revoked = True
                user.revoked_reason = "scim:deactivated"
            db.add(user)
        else:
            user.name = full_name
            user.email = email
            user.external_source = conn_alias
            user.deleted_in_source = not active
            if not active and not getattr(user, "access_revoked", False):
                user.access_revoked = True
                user.revoked_reason = "scim:deactivated"
                user.revoked_at = datetime.now(timezone.utc)
            elif active and getattr(user, "revoked_reason", None) == "scim:deactivated":
                user.access_revoked = False
                user.revoked_reason = None
                user.revoked_at = None
            if not getattr(user, "access_revoked", False):
                user.status = "Active" if active else "Paused"
        user.last_synced_at = datetime.now(timezone.utc)
        db.flush()
        link_verified_identity(db, user, issuer=None, subject=None, provider_alias=conn_alias, external_id=ext_id, actor_subject=actor.subject, allow_initial_link=is_new)
        db.add(AuditEvent(actor=actor.subject, action="scim:user-upsert", target=user.id, result="Changed", source="SCIM 2.0", category="DirectorySync", metadata_json={"providerAlias": conn_alias, "externalId": ext_id}))
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass
        return _scim_user(user, external_id=ext_id)


@router.get("/Users/{user_id}")
def get_scim_user(user_id: str, x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    with tenant_db(app_id, central) as db:
        user = db.get(User, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        return _scim_user(user)


@router.patch("/Users/{user_id}")
def patch_scim_user(user_id: str, body: SCIMPatchOp, x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    with tenant_db(app_id, central) as db:
        user = db.get(User, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        for op in body.Operations:
            path = str(op.get("path") or "").lower()
            val = op.get("value")
            if path == "active" or (not path and isinstance(val, dict) and "active" in val):
                is_active = _parse_scim_bool(val["active"] if isinstance(val, dict) else val, True)
                if not is_active:
                    user.status = "Paused"
                    user.deleted_in_source = True
                    user.access_revoked = True
                    if not user.revoked_reason:
                        user.revoked_reason = "scim:deactivated"
                        user.revoked_at = datetime.now(timezone.utc)
                else:
                    user.deleted_in_source = False
                    # Only clear revocation if it was caused by SCIM deactivation (never override admin emergency revoke).
                    if getattr(user, "revoked_reason", None) == "scim:deactivated":
                        user.access_revoked = False
                        user.revoked_reason = None
                        user.revoked_at = None
                    if not getattr(user, "access_revoked", False):
                        user.status = "Active"
            if path == "name.formatted" and isinstance(val, str):
                user.name = val
        user.last_synced_at = datetime.now(timezone.utc)
        db.add(AuditEvent(actor=actor.subject, action="scim:user-patch", target=user.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass
        return _scim_user(user)


@router.delete("/Users/{user_id}", status_code=204)
def delete_scim_user(user_id: str, x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    with tenant_db(app_id, central) as db:
        user = db.get(User, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        user.status = "Paused"
        user.deleted_in_source = True
        if not getattr(user, "access_revoked", False):
            user.access_revoked = True
            user.revoked_reason = "scim:deactivated"
            user.revoked_at = datetime.now(timezone.utc)
        db.add(AuditEvent(actor=actor.subject, action="scim:user-delete", target=user.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass
    return Response(status_code=204)


@router.get("/Groups")
def list_scim_groups(x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    with tenant_db(app_id, central) as db:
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
def create_scim_group(payload: dict[str, Any], x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    display_name = str(payload.get("displayName") or "").strip()
    if not display_name:
        raise HTTPException(status_code=422, detail="displayName is required")
    ext_id = str(payload.get("externalId") or display_name).strip()
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    conn_alias = _scim_provider_alias(actor)
    with tenant_db(app_id, central) as db:
        group = db.scalar(select(Group).where(Group.external_id == ext_id, Group.external_source == conn_alias))
        if not group:
            group = Group(name=display_name, external_id=ext_id, description="Provisioned via SCIM 2.0", type="Synced", status="Active", external_source=conn_alias, last_synced_at=datetime.now(timezone.utc))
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
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass
        return _scim_group(group, members_out)


@router.patch("/Groups/{group_id}")
def patch_scim_group(group_id: str, body: SCIMPatchOp, x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    with tenant_db(app_id, central) as db:
        group = db.get(Group, group_id)
        if not group:
            raise HTTPException(status_code=404, detail="Group not found")
        for op in body.Operations:
            kind = str(op.get("op") or "").lower()
            raw_path = str(op.get("path") or "")
            path = raw_path.lower()
            val = op.get("value")
            if "members" in path:
                # RFC 7644 filter removal: e.g. path = 'members[value eq "user-id"]'
                filter_match = re.search(r'members\[\s*value\s+eq\s+"([^"]+)"\s*\]', raw_path, flags=re.IGNORECASE)
                if kind == "remove" and filter_match:
                    uid = filter_match.group(1).strip()
                    existing = db.scalar(select(UserGroup).where(UserGroup.user_id == uid, UserGroup.group_id == group.id))
                    if existing:
                        db.delete(existing)
                    continue
                items = val if isinstance(val, list) else ([val] if isinstance(val, dict) else [])
                target_ids = {str(m.get("value") or "").strip() for m in items if isinstance(m, dict) and str(m.get("value") or "").strip()}
                if kind == "remove":
                    if not target_ids:
                        for existing in db.scalars(select(UserGroup).where(UserGroup.group_id == group.id)).all():
                            db.delete(existing)
                    else:
                        for uid in target_ids:
                            existing = db.scalar(select(UserGroup).where(UserGroup.user_id == uid, UserGroup.group_id == group.id))
                            if existing:
                                db.delete(existing)
                elif kind == "replace":
                    existing_rows = db.scalars(select(UserGroup).where(UserGroup.group_id == group.id)).all()
                    existing_ids = {r.user_id for r in existing_rows}
                    for r in existing_rows:
                        if r.user_id not in target_ids:
                            db.delete(r)
                    for uid in target_ids - existing_ids:
                        if db.get(User, uid):
                            db.add(UserGroup(user_id=uid, group_id=group.id))
                else:
                    for uid in target_ids:
                        if db.get(User, uid) and not db.scalar(select(UserGroup).where(UserGroup.user_id == uid, UserGroup.group_id == group.id)):
                            db.add(UserGroup(user_id=uid, group_id=group.id))
            elif path == "displayname" and isinstance(val, str):
                group.name = val
        group.last_synced_at = datetime.now(timezone.utc)
        db.add(AuditEvent(actor=actor.subject, action="scim:group-patch", target=group.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass
        ugs = db.scalars(select(UserGroup).where(UserGroup.group_id == group.id)).all()
        return _scim_group(group, [{"value": ug.user_id} for ug in ugs])


@router.delete("/Groups/{group_id}", status_code=204)
def delete_scim_group(group_id: str, x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    with tenant_db(app_id, central) as db:
        group = db.get(Group, group_id)
        if not group:
            raise HTTPException(status_code=404, detail="Group not found")
        group.status = "Paused"
        group.deleted_in_source = True
        db.add(AuditEvent(actor=actor.subject, action="scim:group-delete", target=group.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass
    return Response(status_code=204)
