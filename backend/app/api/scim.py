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
from sqlalchemy import or_, select
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, decode_token, decrypt
from app.models.central import IdentityProvider
from app.models.tenant import AuditEvent, Group, User, UserGroup, UserIdentity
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
    # Match protocol='SCIM', type='SCIM 2.0', or providers with provisioning explicitly enabled.
    scim_idps = central.scalars(
        select(IdentityProvider).where(
            or_(
                IdentityProvider.protocol == "SCIM",
                IdentityProvider.type == "SCIM 2.0",
                IdentityProvider.supports_provisioning.is_(True),
            ),
            IdentityProvider.status == "Active",
        )
    ).all()
    for idp in scim_idps:
        if idp.encrypted_api_token:
            try:
                expected = decrypt(idp.encrypted_api_token)
            except Exception:
                continue
            if expected and hmac.compare_digest(presented, expected):
                claims: dict[str, Any] = {"scope": "scim", "scim_provider_alias": idp.alias, "scim_provider_id": idp.id}
                if getattr(idp, "application_id", None):
                    claims["application_id"] = idp.application_id
                # Never grant platform_admin privileges to SCIM bearer tokens.
                return Principal(subject=f"scim:{idp.alias}", email=None, client_id=idp.alias, platform_admin=False, claims=claims)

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


def _is_scim_token(actor: Principal) -> bool:
    return bool((actor.claims or {}).get("scim_provider_alias"))


def _parse_scim_eq_filter(raw_filter: str) -> tuple[str, str] | None:
    """Parse RFC 7644 simple equality filters, including complex paths like emails[type eq "work"].value eq "a@b.com"."""
    text = (raw_filter or "").strip()
    if not text:
        return None
    m_str = re.match(
        r'^(emails\[[^\]]+\]\.value|userName|emails\.value|email|externalId|displayName|id)\s+eq\s+"([^"]*)"$',
        text,
        flags=re.IGNORECASE,
    )
    if m_str:
        return m_str.group(1).lower(), m_str.group(2).strip().lower()
    m_bool = re.match(r'^(active)\s+eq\s+(true|false)$', text, flags=re.IGNORECASE)
    if m_bool:
        return "active", m_bool.group(2).lower()
    return ("__unsupported__", "")


def _get_scoped_user(db: Session, user_id: str, actor: Principal) -> tuple[User, str | None]:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    conn_alias = _scim_provider_alias(actor)
    identity = db.scalar(
        select(UserIdentity).where(UserIdentity.user_id == user.id, UserIdentity.provider_alias == conn_alias)
    )
    if _is_scim_token(actor) and identity is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user, identity.external_id if identity else None


def _get_scoped_group(db: Session, group_id: str, actor: Principal) -> Group:
    group = db.get(Group, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    if _is_scim_token(actor) and group.external_source != _scim_provider_alias(actor):
        raise HTTPException(status_code=404, detail="Group not found")
    return group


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
        rows = db.scalars(select(User).order_by(User.created_at.asc())).all()
        ext_by_uid = {
            ui.user_id: ui.external_id
            for ui in db.scalars(select(UserIdentity).where(UserIdentity.provider_alias == conn_alias, UserIdentity.external_id.is_not(None))).all()
        }
        # Restrict listing strictly to users linked to this SCIM connection when called with a dedicated SCIM credential.
        if _is_scim_token(actor):
            rows = [u for u in rows if u.id in ext_by_uid]
        if filter:
            parsed = _parse_scim_eq_filter(filter)
            if parsed:
                attr, val = parsed
                if attr in {"username", "email", "emails.value"} or attr.startswith("emails["):
                    rows = [u for u in rows if (u.email or "").lower() == val or (ext_by_uid.get(u.id) or "").lower() == val]
                elif attr == "externalid":
                    rows = [u for u in rows if (ext_by_uid.get(u.id) or "").lower() == val]
                elif attr == "id":
                    rows = [u for u in rows if u.id.lower() == val]
                elif attr == "active":
                    want = val == "true"
                    rows = [
                        u for u in rows
                        if (u.status == "Active" and not getattr(u, "deleted_in_source", False) and not getattr(u, "access_revoked", False)) == want
                    ]
                else:
                    rows = []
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
    """Resolve SCIM target application strictly respecting credential binding and ApplicationIdentityProvider links."""
    from app.models.central import ApplicationIdentityProvider
    from app.services.tenants import resolve_app_id
    bound_app = str(actor.claims.get("application_id") or "").strip()
    scim_idp_id = str(actor.claims.get("scim_provider_id") or "").strip()
    requested = x_nexyom_app_id.strip() if isinstance(x_nexyom_app_id, str) else ""
    if bound_app and requested and resolve_app_id(requested, central) != bound_app:
        raise HTTPException(status_code=403, detail="SCIM credential is not authorized for the requested application")
    if bound_app:
        return bound_app
    if requested:
        target_app_id = resolve_app_id(requested, central)
    elif get_settings().single_application_mode:
        target_app_id = ensure_primary_application(central, actor.subject).id
    else:
        raise HTTPException(status_code=400, detail="Explicit application identifier is required for SCIM operations in multi-application mode")
    if scim_idp_id and not actor.platform_admin:
        from app.services.identity_correlation import authorize_application_providers
        idp_row = central.get(IdentityProvider, scim_idp_id) if hasattr(central, "get") else None
        if idp_row is not None:
            if not authorize_application_providers(central, target_app_id, [idp_row], usage="provisioning", require_active=True):
                raise HTTPException(status_code=403, detail="SCIM credential is not authorized for the requested application")
        else:
            linked = central.scalar(
                select(ApplicationIdentityProvider.id).where(
                    ApplicationIdentityProvider.application_id == target_app_id,
                    ApplicationIdentityProvider.identity_provider_id == scim_idp_id,
                )
            )
            if not linked:
                raise HTTPException(status_code=403, detail="SCIM credential is not authorized for the requested application")
    return target_app_id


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
                user.revoked_at = datetime.now(timezone.utc)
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


def _apply_user_active_flag(user: User, is_active: bool) -> None:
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


def _set_name_part(user: User, part: str, value: str) -> None:
    parts = (user.name or "").split(" ", 1)
    given = parts[0] if parts else ""
    family = parts[1] if len(parts) > 1 else ""
    if part == "given":
        given = value.strip()
    else:
        family = value.strip()
    combined = f"{given} {family}".strip()
    if combined:
        user.name = combined


@router.get("/Users/{user_id}")
def get_scim_user(user_id: str, x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    with tenant_db(app_id, central) as db:
        user, ext_id = _get_scoped_user(db, user_id, actor)
        return _scim_user(user, external_id=ext_id)


@router.patch("/Users/{user_id}")
def patch_scim_user(user_id: str, body: SCIMPatchOp, x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    conn_alias = _scim_provider_alias(actor)
    with tenant_db(app_id, central) as db:
        user, ext_id = _get_scoped_user(db, user_id, actor)
        for op in body.Operations:
            path = str(op.get("path") or "").strip().lower()
            val = op.get("value")
            if not path and isinstance(val, dict):
                if "active" in val:
                    _apply_user_active_flag(user, _parse_scim_bool(val["active"], True))
                if isinstance(val.get("userName"), str) and "@" in val["userName"]:
                    user.email = val["userName"].strip()
                if isinstance(val.get("name"), dict):
                    nobj = val["name"]
                    if isinstance(nobj.get("formatted"), str) and nobj["formatted"].strip():
                        user.name = nobj["formatted"].strip()
                    else:
                        if isinstance(nobj.get("givenName"), str):
                            _set_name_part(user, "given", nobj["givenName"])
                        if isinstance(nobj.get("familyName"), str):
                            _set_name_part(user, "family", nobj["familyName"])
                if isinstance(val.get("emails"), list):
                    primary = next((e.get("value") for e in val["emails"] if isinstance(e, dict) and e.get("value")), None)
                    if primary:
                        user.email = str(primary).strip()
                if isinstance(val.get("externalId"), str) and val["externalId"].strip():
                    ext_id = val["externalId"].strip()
                    ident = db.scalar(select(UserIdentity).where(UserIdentity.user_id == user.id, UserIdentity.provider_alias == conn_alias))
                    if ident:
                        ident.external_id = ext_id
                continue
            if path == "active":
                _apply_user_active_flag(user, _parse_scim_bool(val, True))
            elif path == "name.formatted" and isinstance(val, str) and val.strip():
                user.name = val.strip()
            elif path == "name.givenname" and isinstance(val, str):
                _set_name_part(user, "given", val)
            elif path == "name.familyname" and isinstance(val, str):
                _set_name_part(user, "family", val)
            elif path == "username" and isinstance(val, str) and "@" in val:
                user.email = val.strip()
            elif (path == "emails" and isinstance(val, list)):
                primary = next((e.get("value") for e in val if isinstance(e, dict) and e.get("value")), None)
                if primary:
                    user.email = str(primary).strip()
            elif path.startswith("emails[") and path.endswith("].value") and isinstance(val, str) and val.strip():
                user.email = val.strip()
            elif path == "externalid" and isinstance(val, str) and val.strip():
                ext_id = val.strip()
                ident = db.scalar(select(UserIdentity).where(UserIdentity.user_id == user.id, UserIdentity.provider_alias == conn_alias))
                if ident:
                    ident.external_id = ext_id
        user.last_synced_at = datetime.now(timezone.utc)
        db.add(AuditEvent(actor=actor.subject, action="scim:user-patch", target=user.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass
        return _scim_user(user, external_id=ext_id)


@router.delete("/Users/{user_id}", status_code=204)
def delete_scim_user(user_id: str, x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    with tenant_db(app_id, central) as db:
        user, _ = _get_scoped_user(db, user_id, actor)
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
def list_scim_groups(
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
        groups = db.scalars(select(Group).order_by(Group.name.asc())).all()
        if _is_scim_token(actor):
            groups = [g for g in groups if g.external_source == conn_alias]
        if filter:
            parsed = _parse_scim_eq_filter(filter)
            if parsed:
                attr, val = parsed
                if attr == "displayname":
                    groups = [g for g in groups if (g.name or "").lower() == val]
                elif attr == "externalid":
                    groups = [g for g in groups if (g.external_id or "").lower() == val]
                elif attr == "id":
                    groups = [g for g in groups if g.id.lower() == val]
                else:
                    groups = []
        total = len(groups)
        page = groups[startIndex - 1 : startIndex - 1 + count]
        resources = []
        for g in page:
            ugs = db.scalars(select(UserGroup).where(UserGroup.group_id == g.id)).all()
            members = [{"value": ug.user_id} for ug in ugs]
            resources.append(_scim_group(g, members))
        return {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": total,
            "startIndex": startIndex,
            "itemsPerPage": len(resources),
            "Resources": resources,
        }


@router.get("/Groups/{group_id}")
def get_scim_group(group_id: str, x_nexyom_app_id: str = Header(default=""), central: Session = Depends(get_central_db), actor: Principal = Depends(_require_scim_auth)):
    app_id = _resolve_scim_app_id(central, actor, x_nexyom_app_id)
    with tenant_db(app_id, central) as db:
        group = _get_scoped_group(db, group_id, actor)
        ugs = db.scalars(select(UserGroup).where(UserGroup.group_id == group.id)).all()
        return _scim_group(group, [{"value": ug.user_id} for ug in ugs])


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
        group = _get_scoped_group(db, group_id, actor)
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
        group = _get_scoped_group(db, group_id, actor)
        group.status = "Paused"
        group.deleted_in_source = True
        db.add(AuditEvent(actor=actor.subject, action="scim:group-delete", target=group.id, result="Changed", source="SCIM 2.0", category="DirectorySync"))
        db.commit()
        try:
            cache.invalidate_app(app_id)
        except Exception:
            pass
    return Response(status_code=204)
