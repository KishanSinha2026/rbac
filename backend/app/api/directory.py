import csv
import io
import time
from datetime import datetime, timezone
from typing import Any, Literal
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, decrypt, require_admin
from app.models.central import IdentityProvider
from app.models.tenant import AuditEvent, DirectoryConnection, Group, GroupRoleMapping, Role, SyncRun, User, UserGroup, UserRole
from app.services.cache import cache
from app.services.directory_connectors import build_directory_connector
from app.services.keycloak import KeycloakAdminClient
from app.services.ldap_connector import LDAPConnector
from app.services.identity_correlation import find_correlated_user, link_verified_identity, normalize_ad_guid
from app.services.tenants import ensure_primary_application, resolve_app_id, tenant_db


router = APIRouter(tags=["Directory synchronization"])


class ImportGroups(BaseModel):
    groupIds: list[str] = Field(min_length=1, max_length=200)
    roleId: str | None = None

    @field_validator("groupIds")
    @classmethod
    def unique_groups(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("Group IDs must be unique")
        return value


class DirectorySyncRequest(BaseModel):
    source: Literal[
        "auto",
        "keycloak",
        "active_directory",
        "ldap",
        "entra_id",
        "okta",
        "google_workspace",
        "jumpcloud",
        "onelogin",
        "ping_identity",
        "oidc",
        "saml",
        "kerberos",
    ] = "auto"
    incremental: bool = False
    reconcileDeleted: bool = True
    allowEmptyReconcile: bool = False
    scope: Literal["all", "users", "groups"] = "all"


class CsvImportRequest(BaseModel):
    csvText: str = Field(min_length=1, max_length=25_000_000)
    dryRun: bool = False
    reconcileDeleted: bool = False
    defaultRoleId: str | None = None


CSV_TEMPLATE_HEADER = ["external_id", "username", "email", "full_name", "status", "groups", "role", "ad_object_guid"]
CSV_TEMPLATE_BODY = (
    "external_id,username,email,full_name,status,groups,role,ad_object_guid\n"
    "u-1001,jdoe,jdoe@company.com,Jane Doe,Active,engineering;finance,viewer,\n"
    "u-1002,asmith,asmith@company.com,Alex Smith,Active,operations,editor,\n"
    "u-1003,bpatel,bpatel@company.com,Bina Patel,Paused,engineering,,\n"
)


def keycloak_groups(client: KeycloakAdminClient) -> dict[str, dict]:
    return {item["id"]: item for item in client.list_items("groups") if item.get("id")}


def _directory_ad_guid(source_user: dict, source_name: str) -> str | None:
    if source_name == "ldap":
        return normalize_ad_guid(source_user.get("id"))
    attributes = source_user.get("attributes") or {}
    raw = attributes.get("ad_object_guid") or attributes.get("objectGUID")
    return normalize_ad_guid(raw[0] if isinstance(raw, list) and raw else raw)


def _resolve_directory_app_id(
    request: Request | None,
    central: Session,
    app_id: str | None,
    actor_subject: str = "system",
) -> str:
    """Resolve explicit application context for directory routes; fail closed in multi-app mode."""
    candidates: list[str] = []
    raw_param = str(app_id or "").strip()
    if raw_param and raw_param not in {"global", "default", "primary"}:
        candidates.append(raw_param)
    if request is not None:
        h_val = str(request.headers.get("X-Nexyom-App-Id") or "").strip()
        if h_val and h_val not in {"global", "default", "primary"}:
            candidates.append(h_val)
        q_val = str(request.query_params.get("appId") or "").strip()
        if q_val and q_val not in {"global", "default", "primary"}:
            candidates.append(q_val)
    if candidates:
        resolved = [resolve_app_id(c, central) for c in candidates]
        if len(set(resolved)) > 1:
            raise HTTPException(status_code=400, detail="Conflicting application identifiers supplied")
        return resolved[0]
    if not get_settings().single_application_mode:
        raise HTTPException(status_code=400, detail="Explicit application identifier is required for directory operations in multi-application mode")
    return resolve_app_id(app_id, central)


def _conn_key(source_name: str, provider_id: str | None) -> str:
    pid = str(provider_id or "").strip()
    return f"{source_name}:{pid}" if pid else source_name


def _find_or_create_external_group(
    db: Session,
    *,
    external_id: str,
    name: str,
    description: str,
    source_name: str,
    now: datetime,
    tenant_id: str | None = None,
    provider_id: str | None = None,
    prune_stale_if_deleted: bool = False,
) -> Group:
    """Find a group strictly scoped by (external_id, external_source, tenant_id, provider_id)."""
    eff_tenant = tenant_id.strip() if tenant_id else None
    eff_provider = provider_id.strip() if provider_id else None
    scoped_ext_id = f"{eff_tenant}:{external_id}" if (eff_tenant and not external_id.startswith(f"{eff_tenant}:")) else external_id
    candidates = db.scalars(
        select(Group).where(
            Group.external_id.in_([external_id, scoped_ext_id]),
            Group.external_source == source_name,
        )
    ).all()
    group = None
    for cand in candidates:
        cand_cfg = cand.config or {}
        cand_tenant = str(cand_cfg.get("tenantId") or "").strip() or None
        cand_provider = str(cand_cfg.get("providerId") or "").strip() or None
        if eff_provider and cand_provider != eff_provider:
            if cand_provider is not None:
                continue
            # Do not silently merge a legacy un-scoped group into a second connection when another matches.
            continue
        if cand_tenant == eff_tenant or (cand.external_id == scoped_ext_id and eff_tenant):
            group = cand
            break
        if eff_tenant is None and cand_tenant is None and cand.external_id == external_id:
            group = cand
            break
    if not group:
        cfg: dict[str, Any] = {}
        if eff_tenant:
            cfg["tenantId"] = eff_tenant
        if eff_provider:
            cfg["providerId"] = eff_provider
        final_name = name
        if db.scalar(select(Group.id).where(Group.name == final_name)):
            suffix = eff_provider[:8] if eff_provider else (eff_tenant[:8] if eff_tenant else source_name)
            final_name = f"{name} ({suffix})"
        group = Group(
            external_id=scoped_ext_id if eff_tenant else external_id,
            name=final_name,
            description=description,
            type="Synced",
            status="Active",
            external_source=source_name,
            last_synced_at=now,
            deleted_in_source=False,
            config=cfg,
        )
        db.add(group)
        db.flush()
    else:
        was_deleted = bool(group.deleted_in_source)
        if prune_stale_if_deleted and was_deleted:
            for stale_ug in db.scalars(select(UserGroup).where(UserGroup.group_id == group.id)).all():
                db.delete(stale_ug)
        if not db.scalar(select(Group.id).where(Group.name == name, Group.id != group.id)):
            group.name = name
        cfg = dict(group.config or {})
        if eff_tenant and not cfg.get("tenantId"):
            cfg["tenantId"] = eff_tenant
        if eff_provider and not cfg.get("providerId"):
            cfg["providerId"] = eff_provider
        group.config = cfg
        # Do not override an explicit local admin pause (Paused while still present in source).
        if not (group.status == "Paused" and not was_deleted):
            group.status = "Active"
        group.last_synced_at = now
        group.deleted_in_source = False
    return group


def _sync_groups_only(
    db: Session,
    sources: list[dict],
    source_name: str,
    tenant_id: str | None = None,
    provider_id: str | None = None,
) -> int:
    """Create or update Group rows without touching User rows or reactivating stale memberships."""
    now = datetime.now(timezone.utc)
    count = 0
    for source in sources:
        external_id = source.get("id")
        if not external_id:
            continue
        _find_or_create_external_group(
            db,
            external_id=external_id,
            name=source.get("name", external_id),
            description=source.get("description") or f"Synced from {source_name}",
            source_name=source_name,
            now=now,
            tenant_id=tenant_id,
            provider_id=provider_id,
            prune_stale_if_deleted=True,
        )
        count += 1
    db.flush()
    return count


def sync_selected_groups(
    db: Session,
    sources: list[dict],
    memberships: dict[str, list[dict]],
    source_name: str = "keycloak",
    failed_group_ids: set[str] | None = None,
    preserve_missing_members: bool = False,
    tenant_id: str | None = None,
    provider_id: str | None = None,
) -> tuple[int, int]:
    now = datetime.now(timezone.utc)
    failed = failed_group_ids or set()
    eff_provider = str(provider_id or "").strip() or None
    conn_alias = _conn_key(source_name, eff_provider)
    user_count = 0
    for source in sources:
        external_id = source["id"]
        group = _find_or_create_external_group(
            db,
            external_id=external_id,
            name=source.get("name", external_id),
            description=source.get("description") or f"Synced from {source_name}",
            source_name=source_name,
            now=now,
            tenant_id=tenant_id,
            provider_id=eff_provider,
        )
        # Never prune existing memberships when fetching members for this group failed or was incomplete.
        if external_id in failed:
            continue
        existing_memberships = {
            m.user_id: m
            for m in db.scalars(select(UserGroup).where(UserGroup.group_id == group.id)).all()
        }
        member_ids: set[str] = set()
        for source_user in memberships.get(external_id, []):
            subject = source_user.get("id")
            if not subject:
                continue
            ad_guid = _directory_ad_guid(source_user, source_name)
            eff_tenant = tenant_id.strip() if tenant_id else None
            if source_name == "keycloak":
                issuer = get_settings().issuer
                scoped_subject = f"{conn_alias}:{subject}" if eff_provider else subject
            elif source_name == "entra_id" and eff_tenant:
                issuer = f"https://login.microsoftonline.com/{eff_tenant}/v2.0"
                scoped_subject = f"{conn_alias}:{eff_tenant}:{subject}" if eff_provider else f"entra:{eff_tenant}:{subject}"
            else:
                issuer = None
                scoped_subject = f"{conn_alias}:{subject}" if eff_provider else subject
            user = find_correlated_user(
                db,
                scoped_subject,
                issuer,
                ad_guid,
                external_id=subject,
                provider_alias=conn_alias,
                tenant_id=eff_tenant,
            )
            is_new = user is None
            if is_new:
                name = (f"{source_user.get('firstName', '')} {source_user.get('lastName', '')}").strip() or source_user.get("name") or source_user.get("username") or subject
                user = User(subject=scoped_subject, name=name, description=source_user.get("email") or "", type="Human", external_source=source_name)
                db.add(user)
            user.email = source_user.get("email")
            if source_name == "keycloak" or user.external_source != "keycloak":
                user.external_source = source_name
            user.last_synced_at = now
            is_revoked = bool(getattr(user, "access_revoked", False))
            # Respect explicit emergency revocation even when directory sync runs.
            if not is_revoked:
                user.deleted_in_source = False
                if (not (user.provisioned_at and user.status != "Active")
                        and (source_name == "keycloak" or user.external_source != "keycloak")):
                    user.status = "Active" if source_user.get("enabled", True) else "Paused"
            db.flush()
            link_verified_identity(db, user, issuer=issuer, subject=scoped_subject if issuer else None, provider_alias=conn_alias, external_id=subject, ad_guid=ad_guid, tenant_id=eff_tenant, allow_initial_link=is_new)
            # Do not re-add stale group memberships for administratively revoked users.
            if is_revoked:
                stale_ug = existing_memberships.pop(user.id, None)
                if stale_ug:
                    db.delete(stale_ug)
                continue
            member_ids.add(user.id)
            user_count += 1
            if user.id not in existing_memberships:
                ug = UserGroup(user_id=user.id, group_id=group.id)
                db.add(ug)
                existing_memberships[user.id] = ug
        if not preserve_missing_members:
            for uid, membership in existing_memberships.items():
                if uid not in member_ids:
                    db.delete(membership)
    return len(sources), user_count


def _reconcile_deleted_users(
    db: Session,
    source_name: str,
    seen_subjects: set[str],
    complete: bool = True,
    allow_empty: bool = False,
    tenant_id: str | None = None,
    provider_id: str | None = None,
) -> int:
    """Deactivate missing users strictly within the same provider connection (and tenant when supplied)."""
    if not complete or (not seen_subjects and not allow_empty):
        return 0
    from app.models.tenant import UserIdentity
    eff_tenant = tenant_id.strip() if tenant_id else None
    eff_provider = str(provider_id or "").strip() or None
    conn_alias = _conn_key(source_name, eff_provider)
    disabled = 0
    if eff_provider:
        # Strictly select users belonging to this immutable provider connection ID.
        q = select(UserIdentity.user_id).where(UserIdentity.provider_alias == conn_alias)
        if eff_tenant is not None:
            q = q.where(UserIdentity.tenant_id == eff_tenant)
        target_ids = set(db.scalars(q).all())
        if not target_ids:
            return 0
        existing_users = db.scalars(select(User).where(User.id.in_(target_ids), User.deleted_in_source.is_(False))).all()
    else:
        existing_users = db.scalars(select(User).where(User.external_source == source_name, User.deleted_in_source.is_(False))).all()
    for user in existing_users:
        if not eff_provider and eff_tenant is not None:
            ident_tenants = {
                str(ti).strip()
                for ti in db.scalars(
                    select(UserIdentity.tenant_id).where(
                        UserIdentity.user_id == user.id,
                        UserIdentity.provider_alias == conn_alias,
                        UserIdentity.tenant_id.is_not(None),
                    )
                ).all()
                if ti
            }
            if eff_tenant not in ident_tenants:
                continue
        if user.subject not in seen_subjects:
            user.status = "Paused"
            user.deleted_in_source = True
            disabled += 1
    return disabled


def _pause_unselected_ldap_groups(
    db: Session,
    selected_ids: set[str],
    complete: bool = True,
    *,
    provider_id: str | None = None,
    allow_empty: bool = False,
) -> int:
    if not complete or (not selected_ids and not allow_empty):
        return 0
    eff_provider = provider_id.strip() if provider_id else None
    paused = 0
    groups = db.scalars(select(Group).where(Group.external_source == "ldap", Group.deleted_in_source.is_(False))).all()
    for group in groups:
        grp_provider = str((getattr(group, "config", None) or {}).get("providerId") or "").strip() or None
        if eff_provider and grp_provider != eff_provider:
            continue
        if group.external_id not in selected_ids:
            group.status = "Paused"
            group.deleted_in_source = True
            paused += 1
    return paused


def record_sync(
    db: Session,
    actor: Principal,
    app_id: str,
    group_count: int,
    user_count: int,
    action: str,
    provider_alias: str = "keycloak",
    sync_mode: str = "full",
    status: str = "Success",
    errors: list[str] | None = None,
    created: int = 0,
    updated: int = 0,
    disabled: int = 0,
    deleted: int = 0,
    duration_ms: int = 0,
    cursor: str | None = None,
) -> SyncRun:
    connection = db.scalar(select(DirectoryConnection).where(DirectoryConnection.provider_alias == provider_alias))
    if not connection:
        connection = DirectoryConnection(name=f"{provider_alias.upper()} Directory", description="Synchronized enterprise directory", status="Active", type=provider_alias.upper(), provider_alias=provider_alias)
        db.add(connection)
        db.flush()
    err_list = list(errors or [])
    effective_status = "Partial" if (status == "Success" and err_list) else status
    run = SyncRun(
        connection_id=connection.id,
        status=effective_status,
        sync_mode=sync_mode,
        imported=group_count + user_count,
        created_count=created,
        updated_count=updated,
        disabled_count=disabled,
        deleted_count=deleted,
        duration_ms=duration_ms,
        cursor=cursor,
    )
    db.add(run)
    db.add(AuditEvent(
        actor=actor.subject,
        action=action,
        target=connection.id,
        result="Changed" if effective_status == "Success" else "Partial",
        source=f"Directory ({provider_alias})",
        category="DirectorySync",
        duration_ms=duration_ms,
        metadata_json={"groups": group_count, "users": user_count, "disabled": disabled, "deleted": deleted, "mode": sync_mode, "errorCount": len(err_list), "errors": err_list[:10]},
    ))
    db.commit()
    cache.invalidate_app(app_id)
    return run


@router.get("/directory/sync-history")
@router.get("/apps/{app_id}/directory/sync-history")
def sync_history(app_id: str = "primary", central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin), request: Request = None):
    resolved = _resolve_directory_app_id(request, central, app_id, actor.subject)
    with tenant_db(resolved, central) as db:
        runs = db.scalars(select(SyncRun).order_by(SyncRun.created_at.desc()).limit(50)).all()
        return [
            {
                "id": r.id,
                "status": r.status,
                "syncMode": r.sync_mode,
                "imported": r.imported,
                "created": r.created_count,
                "updated": r.updated_count,
                "disabled": r.disabled_count,
                "deleted": r.deleted_count,
                "durationMs": r.duration_ms,
                "cursor": r.cursor,
                "createdAt": r.created_at,
            }
            for r in runs
        ]


@router.get("/directory/available-groups")
@router.get("/apps/{app_id}/directory/available-groups")
def available_groups(app_id: str = "primary", central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin), request: Request = None):
    if get_settings().is_on_premises:
        raise HTTPException(status_code=403, detail="Keycloak is disabled in on-premises mode")
    resolved = _resolve_directory_app_id(request, central, app_id, actor.subject)
    with tenant_db(resolved, central) as db:
        selected = {group.external_id for group in db.scalars(select(Group).where(Group.external_id.is_not(None))).all()}
    return [{"id": group_id, "name": source.get("name", group_id), "selected": group_id in selected} for group_id, source in keycloak_groups(KeycloakAdminClient()).items()]


@router.post("/directory/import-groups")
@router.post("/apps/{app_id}/directory/import-groups")
def import_groups(body: ImportGroups, app_id: str = "primary", central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin), request: Request = None):
    if get_settings().is_on_premises:
        raise HTTPException(status_code=403, detail="Keycloak is disabled in on-premises mode")
    started = time.monotonic()
    resolved = _resolve_directory_app_id(request, central, app_id, actor.subject)
    client = KeycloakAdminClient()
    inventory = keycloak_groups(client)
    if any(group_id not in inventory for group_id in body.groupIds):
        raise HTTPException(status_code=422, detail="One or more Keycloak groups do not exist")
    sources = [inventory[group_id] for group_id in body.groupIds]
    memberships = {group_id: client.group_members(group_id) for group_id in body.groupIds}
    with tenant_db(resolved, central) as db:
        role = db.get(Role, body.roleId) if body.roleId else None
        if body.roleId and (not role or role.status != "Active" or role.type == "System"):
            raise HTTPException(status_code=422, detail="Choose an active custom role in this application")
        group_count, user_count = sync_selected_groups(db, sources, memberships, source_name="keycloak")
        if role:
            for group_id in body.groupIds:
                group = db.scalar(select(Group).where(Group.external_id == group_id, Group.external_source == "keycloak"))
                if group and not db.scalar(select(GroupRoleMapping).where(GroupRoleMapping.group_id == group.id, GroupRoleMapping.role_id == role.id)):
                    db.add(GroupRoleMapping(group_id=group.id, role_id=role.id))
        record_sync(db, actor, resolved, group_count, user_count, "directory:import-groups", provider_alias="keycloak", duration_ms=int((time.monotonic() - started) * 1000))
    return {"status": "Success", "groups": group_count, "users": user_count}


@router.post("/directory/sync")
@router.post("/apps/{app_id}/directory/sync")
def sync_directory(app_id: str = "primary", body: DirectorySyncRequest | None = None, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin), request: Request = None):
    started = time.monotonic()
    opts = body or DirectorySyncRequest()
    settings = get_settings()
    if opts.source == "keycloak" and settings.is_on_premises:
        raise HTTPException(status_code=403, detail="Keycloak is disabled in on-premises mode")
    resolved = _resolve_directory_app_id(request, central, app_id, actor.subject)
    type_match_map = {
        "entra_id": "Microsoft Entra ID",
        "okta": "Okta",
        "google_workspace": "Google Workspace",
        "jumpcloud": "JumpCloud",
        "onelogin": "OneLogin",
        "ping_identity": "Ping Identity",
        "oidc": "Other OIDC",
        "saml": "SAML 2.0",
    }
    reverse_type_map = {v: k for k, v in type_match_map.items()}
    effective_source = opts.source

    def _authorized_provider_rows(stmt, *, usage: str = "sync") -> list:
        from app.services.identity_correlation import authorize_application_providers
        if not hasattr(central, "scalars"):
            single = central.scalar(stmt)
            rows = [single] if single is not None else []
        else:
            rows = list(central.scalars(stmt).all())
        return authorize_application_providers(central, resolved, rows, usage=usage, require_active=True)

    def _pick_single_provider(rows: list, label: str):
        if len(rows) > 1:
            primary = [r for r in rows if getattr(r, "is_primary", False)]
            if len(primary) == 1:
                return primary[0]
            raise HTTPException(
                status_code=409,
                detail=f"Multiple active {label} providers are authorized for this application; mark one primary or remove unused links.",
            )
        return rows[0] if rows else None

    if effective_source == "auto" and settings.is_on_premises:
        active_idps = _authorized_provider_rows(
            select(IdentityProvider)
            .where(IdentityProvider.status == "Active")
            .order_by(IdentityProvider.is_primary.desc(), IdentityProvider.updated_at.desc()),
            usage="sync",
        )
        ldap_idp = next((p for p in active_idps if p.protocol == "LDAP"), None)
        if ldap_idp:
            effective_source = "ldap"
        else:
            api_idp = next(
                (
                    p for p in active_idps
                    if p.protocol != "SCIM"
                    and p.type in reverse_type_map
                    and (
                        bool((p.config or {}).get("directoryUsersUrl"))
                        or (p.type == "Microsoft Entra ID" and bool((p.config or {}).get("tenantId")) and bool(p.encrypted_secret))
                        or (p.type not in {"Microsoft Entra ID", "Other OIDC", "SAML 2.0"} and bool(p.encrypted_secret or p.encrypted_api_token))
                    )
                ),
                None,
            )
            if api_idp:
                effective_source = reverse_type_map[api_idp.type]
            else:
                scim_idp = next((p for p in active_idps if p.protocol == "SCIM" or p.type == "SCIM 2.0"), None)
                if scim_idp:
                    raise HTTPException(
                        status_code=422,
                        detail=f"'{scim_idp.name}' uses SCIM 2.0 push provisioning — users and groups sync automatically from your identity provider to /api/v1/scim/v2 (no manual pull sync needed).",
                    )
                raise HTTPException(
                    status_code=422,
                    detail="No active directory sync provider is configured. Add an Active Directory/LDAP, Entra ID (Graph), Okta, Google Workspace, or SCIM 2.0 provider in Identity & Authentication.",
                )

    use_ldap = effective_source in {"active_directory", "ldap", "kerberos"}

    effective_scope = opts.scope
    do_groups = effective_scope in {"all", "groups"}
    do_users = effective_scope in {"all", "users"}

    if effective_source in type_match_map:
        target_type = type_match_map[effective_source]
        api_candidates = _authorized_provider_rows(
            select(IdentityProvider)
            .where(
                IdentityProvider.type == target_type,
                IdentityProvider.status == "Active",
                IdentityProvider.protocol != "SCIM",
            )
            .order_by(IdentityProvider.is_primary.desc(), IdentityProvider.updated_at.desc()),
            usage="sync",
        )
        idp = _pick_single_provider(api_candidates, target_type)
        if not idp:
            scim_candidates = _authorized_provider_rows(
                select(IdentityProvider).where(
                    IdentityProvider.type == target_type,
                    IdentityProvider.status == "Active",
                    IdentityProvider.protocol == "SCIM",
                ),
                usage="provisioning",
            )
            scim_only = scim_candidates[0] if scim_candidates else None
            if scim_only:
                raise HTTPException(
                    status_code=422,
                    detail=f"'{scim_only.name}' uses SCIM 2.0 push provisioning — users and groups sync automatically from your identity provider to /api/v1/scim/v2.",
                )
            raise HTTPException(status_code=404, detail=f"Configure an active '{target_type}' directory sync provider first.")
        secret = decrypt(idp.encrypted_secret) if idp.encrypted_secret else None
        api_token = decrypt(idp.encrypted_api_token) if idp.encrypted_api_token else None
        cfg = dict(idp.config or {})
        if cfg.get("_encryptedRefreshToken"):
            cfg["refreshToken"] = decrypt(cfg["_encryptedRefreshToken"])
        connector = build_directory_connector(target_type, cfg, secret, api_token)
        if not connector:
            raise HTTPException(status_code=422, detail=f"No directory sync connector for {target_type}")
        directory_data = connector.fetch_directory()
        sync_errors = list(directory_data.get("errors") or [])
        failed_groups = set(directory_data.get("failed_group_ids") or [])
        is_complete = bool(directory_data.get("complete", True)) and not sync_errors and not failed_groups and not opts.incremental
        now = datetime.now(timezone.utc)
        conn_tenant_id = str((getattr(connector, "cfg", None) or {}).get("tenantId") or "").strip() or None if effective_source == "entra_id" else None
        idp_id = str(getattr(idp, "id", "") or "").strip() or None
        api_conn_alias = _conn_key(effective_source, idp_id)
        with tenant_db(resolved, central) as db:
            if do_groups and do_users:
                group_count, _ = sync_selected_groups(db, directory_data["groups"], directory_data["memberships"], source_name=effective_source, failed_group_ids=failed_groups, tenant_id=conn_tenant_id, provider_id=idp_id)
            elif do_groups:
                group_count = _sync_groups_only(db, directory_data["groups"], source_name=effective_source, tenant_id=conn_tenant_id, provider_id=idp_id)
            else:
                group_count = 0
            user_count = 0
            seen_subjects: set[str] = set()
            if do_users:
                for source_user in directory_data.get("users") or []:
                    subject = source_user.get("id")
                    if not subject:
                        continue
                    if effective_source == "entra_id" and conn_tenant_id:
                        u_issuer = f"https://login.microsoftonline.com/{conn_tenant_id}/v2.0"
                        scoped_sub = f"{api_conn_alias}:{conn_tenant_id}:{subject}" if idp_id else f"entra:{conn_tenant_id}:{subject}"
                    else:
                        u_issuer = None
                        scoped_sub = f"{api_conn_alias}:{subject}" if idp_id else subject
                    seen_subjects.add(scoped_sub)
                    ad_guid = _directory_ad_guid(source_user, effective_source)
                    user = find_correlated_user(
                        db,
                        scoped_sub,
                        u_issuer,
                        ad_guid,
                        external_id=subject,
                        provider_alias=api_conn_alias,
                        tenant_id=conn_tenant_id,
                    )
                    is_new = user is None
                    if is_new:
                        user = User(subject=scoped_sub, name=source_user.get("name") or subject, description=source_user.get("email") or "", type="Human", external_source=effective_source)
                        db.add(user)
                    user.email = source_user.get("email")
                    user.external_source = effective_source
                    user.last_synced_at = now
                    if not getattr(user, "access_revoked", False):
                        user.deleted_in_source = False
                        if not (user.provisioned_at and user.status != "Active"):
                            user.status = "Active" if source_user.get("enabled", True) else "Paused"
                    db.flush()
                    link_verified_identity(db, user, issuer=u_issuer, subject=scoped_sub if u_issuer else None, provider_alias=api_conn_alias, external_id=subject, ad_guid=ad_guid, tenant_id=conn_tenant_id, allow_initial_link=is_new)
                    user_count += 1
            disabled = _reconcile_deleted_users(
                db,
                effective_source,
                seen_subjects,
                allow_empty=opts.allowEmptyReconcile,
                tenant_id=conn_tenant_id,
                provider_id=idp_id,
            ) if (do_users and opts.reconcileDeleted and is_complete and (seen_subjects or opts.allowEmptyReconcile)) else 0
            paused_groups = 0
            seen_group_ids = {g["id"] for g in directory_data.get("groups") or [] if g.get("id")}
            if conn_tenant_id:
                seen_group_ids.update(f"{conn_tenant_id}:{gid}" for gid in list(seen_group_ids) if not gid.startswith(f"{conn_tenant_id}:"))
            if do_groups and opts.reconcileDeleted and is_complete and (seen_group_ids or opts.allowEmptyReconcile):
                for grp in db.scalars(select(Group).where(Group.external_source == effective_source, Group.deleted_in_source.is_(False))).all():
                    grp_tenant = str((grp.config or {}).get("tenantId") or "").strip() or None
                    if conn_tenant_id and grp_tenant != conn_tenant_id:
                        continue
                    grp_prov = str((grp.config or {}).get("providerId") or "").strip() or None
                    if idp_id and grp_prov != idp_id:
                        continue
                    if grp.external_id not in seen_group_ids:
                        grp.status = "Paused"
                        grp.deleted_in_source = True
                        paused_groups += 1
            sync_status = "Success" if is_complete or (opts.incremental and not sync_errors and not failed_groups) else "Partial"
            record_sync(
                db,
                actor,
                resolved,
                group_count,
                user_count,
                f"directory:{effective_source}-sync" if effective_scope == "all" else f"directory:{effective_source}-{effective_scope}-sync",
                provider_alias=api_conn_alias,
                sync_mode="incremental" if opts.incremental else ("partial" if not is_complete else "full"),
                status=sync_status,
                errors=sync_errors,
                disabled=disabled,
                deleted=paused_groups,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        return {"status": sync_status, "source": effective_source, "scope": effective_scope, "groups": group_count, "users": user_count, "disabled": disabled, "deletedGroups": paused_groups, "imported": group_count + user_count, "complete": is_complete, "errors": sync_errors}

    if use_ldap:
        if effective_source == "active_directory":
            ldap_stmt = (
                select(IdentityProvider)
                .where(IdentityProvider.type.in_(["Active Directory", "AD / LDAP / LDAPS"]), IdentityProvider.status == "Active")
                .order_by(IdentityProvider.is_primary.desc(), IdentityProvider.updated_at.desc())
            )
        elif effective_source == "ldap":
            ldap_stmt = (
                select(IdentityProvider)
                .where(IdentityProvider.type.in_(["LDAP / LDAPS", "AD / LDAP / LDAPS"]), IdentityProvider.status == "Active")
                .order_by(IdentityProvider.is_primary.desc(), IdentityProvider.updated_at.desc())
            )
        else:
            ldap_stmt = (
                select(IdentityProvider)
                .where(IdentityProvider.protocol == "LDAP", IdentityProvider.status == "Active")
                .order_by(IdentityProvider.is_primary.desc(), IdentityProvider.updated_at.desc())
            )
        idp = _pick_single_provider(_authorized_provider_rows(ldap_stmt, usage="sync"), "AD/LDAP")
        cfg = dict(idp.config) if (idp and idp.config) else {}
        if not idp:
            raise HTTPException(
                status_code=422,
                detail="No active Active Directory / LDAP provider is authorized for this application. Link one in Identity & Authentication.",
            )
        idp_type = getattr(idp, "type", None) if idp else None
        if idp_type == "LDAP / LDAPS":
            cfg.setdefault("directoryFlavor", "ldap")
        elif idp_type == "Active Directory":
            cfg.setdefault("directoryFlavor", "active_directory")
        bind_pwd = decrypt(idp.encrypted_bind_password) if (idp and idp.encrypted_bind_password) else None
        effective_incremental = opts.incremental and cfg.get("groupScope") != "selected"
        ldap_idp_id = str(getattr(idp, "id", "") or getattr(idp, "alias", "") or "").strip()
        ldap_provider_alias = (
            f"ldap:{ldap_idp_id[:40]}:{resolved[:8]}:{effective_scope}"
            if ldap_idp_id
            else f"ldap:{resolved[:8]}:{effective_scope}"
        )
        with tenant_db(resolved, central) as db:
            last_cursor = None
            if effective_incremental:
                conn = db.scalar(select(DirectoryConnection).where(DirectoryConnection.provider_alias == ldap_provider_alias))
                if conn:
                    last_run = db.scalar(
                        select(SyncRun)
                        .where(SyncRun.connection_id == conn.id, SyncRun.status == "Success", SyncRun.cursor.is_not(None))
                        .order_by(SyncRun.created_at.desc())
                    )
                    last_cursor = last_run.cursor if last_run else None
        directory_data = LDAPConnector(config=cfg, bind_password=bind_pwd).fetch_directory(since_cursor=last_cursor)
        sync_errors = list(directory_data.get("errors") or [])
        failed_groups = set(directory_data.get("failed_group_ids") or [])
        is_complete = bool(directory_data.get("complete", True)) and not sync_errors and not failed_groups and not effective_incremental
        now = datetime.now(timezone.utc)
        ldap_idp_obj_id = str(getattr(idp, "id", "") or "").strip() or None
        ldap_conn_alias = _conn_key("ldap", ldap_idp_obj_id)
        with tenant_db(resolved, central) as db:
            if do_groups and do_users:
                group_count, user_count = sync_selected_groups(
                    db,
                    directory_data["groups"],
                    directory_data["memberships"],
                    source_name="ldap",
                    failed_group_ids=failed_groups,
                    preserve_missing_members=bool(effective_incremental and last_cursor),
                    provider_id=ldap_idp_obj_id,
                )
                seen_subjects = {
                    (f"{ldap_conn_alias}:{u['id']}" if ldap_idp_obj_id else u["id"])
                    for members in directory_data["memberships"].values() for u in members if u.get("id")
                }
            elif do_groups:
                group_count = _sync_groups_only(db, directory_data["groups"], source_name="ldap", provider_id=ldap_idp_obj_id)
                user_count = 0
                seen_subjects = set()
            else:
                group_count = 0
                user_count = 0
                seen_subjects = set()
            # Import directory users when syncing users-only or full scope.
            if do_users and (effective_scope == "users" or cfg.get("groupScope") != "selected"):
                for source_user in directory_data.get("users") or []:
                    subject = source_user.get("id")
                    if not subject:
                        continue
                    scoped_sub = f"{ldap_conn_alias}:{subject}" if ldap_idp_obj_id else subject
                    if scoped_sub in seen_subjects:
                        continue
                    seen_subjects.add(scoped_sub)
                    ad_guid = _directory_ad_guid(source_user, "ldap")
                    user = find_correlated_user(db, scoped_sub, None, ad_guid, external_id=subject, provider_alias=ldap_conn_alias)
                    is_new = user is None
                    if is_new:
                        user = User(subject=scoped_sub, name=source_user.get("name") or source_user.get("username") or subject, description=source_user.get("email") or "", type="Human", external_source="ldap")
                        db.add(user)
                    user.email = source_user.get("email")
                    user.external_source = "ldap"
                    user.last_synced_at = now
                    if not getattr(user, "access_revoked", False):
                        user.deleted_in_source = False
                        if not (user.provisioned_at and user.status != "Active"):
                            user.status = "Active" if source_user.get("enabled", True) else "Paused"
                    db.flush()
                    link_verified_identity(db, user, issuer=None, subject=scoped_sub, provider_alias=ldap_conn_alias, external_id=subject, ad_guid=ad_guid, allow_initial_link=is_new)
                    user_count += 1
            group_ids = {group["id"] for group in directory_data["groups"]}
            disabled = _reconcile_deleted_users(
                db,
                "ldap",
                seen_subjects,
                allow_empty=opts.allowEmptyReconcile,
                provider_id=ldap_idp_obj_id,
            ) if (do_users and opts.reconcileDeleted and is_complete and (seen_subjects or opts.allowEmptyReconcile)) else 0
            paused_groups = _pause_unselected_ldap_groups(
                db,
                group_ids,
                provider_id=ldap_idp_obj_id,
                allow_empty=opts.allowEmptyReconcile,
            ) if (do_groups and is_complete and (group_ids or opts.allowEmptyReconcile)) else 0
            sync_status = "Success" if is_complete or (effective_incremental and not sync_errors and not failed_groups) else "Partial"
            record_sync(
                db,
                actor,
                resolved,
                group_count,
                user_count,
                "directory:ldap-sync" if effective_scope == "all" else f"directory:ldap-{effective_scope}-sync",
                provider_alias=ldap_provider_alias,
                sync_mode="incremental" if effective_incremental else ("partial" if not is_complete else "full"),
                status=sync_status,
                errors=sync_errors,
                disabled=disabled,
                deleted=paused_groups,
                duration_ms=int((time.monotonic() - started) * 1000),
                cursor=directory_data.get("cursor"),
            )
        return {"status": sync_status, "source": "ldap", "scope": effective_scope, "groups": group_count, "users": user_count, "disabled": disabled, "deletedGroups": paused_groups, "imported": group_count + user_count, "complete": is_complete, "errors": sync_errors}

    # Keycloak sync: sync groups + members AND all realm users (even those not assigned to a group).
    with tenant_db(resolved, central) as db:
        selected_ids = [group.external_id for group in db.scalars(select(Group).where(Group.external_id.is_not(None), Group.external_source.in_(["keycloak", None]))).all()]
    client = KeycloakAdminClient()
    inventory = keycloak_groups(client)
    if not selected_ids:
        selected_ids = list(inventory.keys())
    sources = [inventory[gid] for gid in selected_ids if gid in inventory]
    deleted_groups = len(set(selected_ids) - set(inventory.keys()))
    memberships: dict[str, list[dict]] = {}
    failed_groups: set[str] = set()
    sync_errors: list[str] = []
    for src in sources:
        gid = src["id"]
        try:
            memberships[gid] = client.group_members(gid)
        except HTTPException as exc:
            failed_groups.add(gid)
            sync_errors.append(f"Group '{src.get('name', gid)}': {exc.detail}")
    all_realm_users = client.list_items("users")
    is_complete = not failed_groups and not sync_errors and not opts.incremental
    seen_subjects = {u["id"] for users_list in memberships.values() for u in users_list if u.get("id")}
    seen_subjects.update(u["id"] for u in all_realm_users if u.get("id"))
    now = datetime.now(timezone.utc)
    with tenant_db(resolved, central) as db:
        if do_groups and do_users:
            group_count, _ = sync_selected_groups(db, sources, memberships, source_name="keycloak", failed_group_ids=failed_groups)
        elif do_groups:
            group_count = _sync_groups_only(db, sources, source_name="keycloak")
        else:
            group_count = 0
        user_count = 0
        if do_users:
            for source_user in all_realm_users:
                subject = source_user.get("id")
                if not subject:
                    continue
                ad_guid = _directory_ad_guid(source_user, "keycloak")
                user = find_correlated_user(db, subject, get_settings().issuer, ad_guid)
                if not user:
                    name = (f"{source_user.get('firstName', '')} {source_user.get('lastName', '')}").strip() or source_user.get("username") or subject
                    user = User(subject=subject, name=name, description=source_user.get("email") or "", type="Human", external_source="keycloak")
                    db.add(user)
                user.email = source_user.get("email")
                user.external_source = "keycloak"
                user.last_synced_at = now
                user.deleted_in_source = False
                if not getattr(user, "access_revoked", False) and not (user.provisioned_at and user.status != "Active"):
                    user.status = "Active" if source_user.get("enabled", True) else "Paused"
                db.flush()
                link_verified_identity(db, user, issuer=get_settings().issuer, subject=subject, provider_alias="keycloak", external_id=subject, ad_guid=ad_guid)
                user_count += 1
        disabled = _reconcile_deleted_users(db, "keycloak", seen_subjects) if (do_users and opts.reconcileDeleted and is_complete and seen_subjects) else 0
        # Pause groups deleted in Keycloak so their members immediately lose group-derived roles.
        paused_kc_groups = 0
        missing_kc_ids = set(selected_ids) - set(inventory.keys())
        if do_groups and is_complete and missing_kc_ids:
            for grp in db.scalars(select(Group).where(Group.external_id.in_(missing_kc_ids), Group.deleted_in_source.is_(False))).all():
                grp.status = "Paused"
                grp.deleted_in_source = True
                paused_kc_groups += 1
        sync_status = "Success" if is_complete or (opts.incremental and not sync_errors) else "Partial"
        record_sync(
            db,
            actor,
            resolved,
            group_count,
            user_count,
            "directory:sync" if effective_scope == "all" else f"directory:{effective_scope}-sync",
            provider_alias="keycloak",
            sync_mode="incremental" if opts.incremental else ("partial" if not is_complete else "full"),
            status=sync_status,
            errors=sync_errors,
            disabled=disabled,
            deleted=paused_kc_groups if is_complete else 0,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    return {"status": sync_status, "source": "keycloak", "scope": effective_scope, "groups": group_count, "users": user_count, "disabled": disabled, "deletedGroups": paused_kc_groups if is_complete else 0, "imported": group_count + user_count, "complete": is_complete, "errors": sync_errors}


@router.post("/directory/sync-roles")
@router.post("/apps/{app_id}/directory/sync-roles")
def sync_keycloak_roles(app_id: str = "primary", central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin), request: Request = None):
    """Fetch Keycloak realm roles and client roles directly into the Roles catalog without overwriting existing roles."""
    if get_settings().is_on_premises:
        raise HTTPException(status_code=403, detail="Keycloak is disabled in on-premises mode")
    resolved = _resolve_directory_app_id(request, central, app_id, actor.subject)
    client = KeycloakAdminClient()
    realm_roles = client.list_realm_roles()
    clients = client.list_clients()
    skip_realm_names = {"offline_access", "uma_authorization"}
    skip_clients = {"realm-management", "account", "account-console", "admin-cli", "broker", "security-admin-console"}
    discovered: list[tuple[str, str, str]] = []
    for role in realm_roles:
        name = str(role.get("name") or "").strip()
        if not name or name.startswith("default-roles-") or name in skip_realm_names:
            continue
        discovered.append((name, str(role.get("id") or name), str(role.get("description") or "Synced from Keycloak realm role")))
    for kc_client in clients:
        cid = str(kc_client.get("id") or "")
        cname = str(kc_client.get("clientId") or cid)
        if not cid or cname in skip_clients:
            continue
        try:
            croles = client.list_client_roles(cid)
        except HTTPException:
            croles = []
        for role in croles:
            rname = str(role.get("name") or "").strip()
            if not rname:
                continue
            discovered.append((f"{cname}:{rname}", str(role.get("id") or f"{cname}:{rname}"), str(role.get("description") or f"Synced from Keycloak client {cname}")))

    created = skipped = 0
    with tenant_db(resolved, central) as db:
        for name, ext_id, desc in discovered:
            existing = db.scalar(select(Role).where(Role.name == name))
            if existing:
                skipped += 1
                continue
            db.add(Role(name=name[:180], description=desc, status="Active", type="Custom", external_source="keycloak", external_id=ext_id[:180]))
            created += 1
        db.add(AuditEvent(
            actor=actor.subject,
            action="directory:sync-roles",
            target=resolved,
            result="Changed",
            source="Keycloak Admin API",
            category="DirectorySync",
            metadata_json={"created": created, "skipped": skipped, "total": len(discovered)},
        ))
        db.commit()
        try:
            cache.invalidate_app(resolved)
        except Exception:
            pass
    return {"status": "Success", "created": created, "skipped": skipped, "total": len(discovered)}


@router.get("/directory/csv-template")
def download_csv_template(actor: Principal = Depends(require_admin)):
    """Download the production-grade CSV template for bulk user & group import."""
    return Response(
        content=CSV_TEMPLATE_BODY,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="nexyom_directory_import_template.csv"'},
    )


@router.post("/directory/import-csv")
@router.post("/apps/{app_id}/directory/import-csv")
def import_csv_directory(
    body: CsvImportRequest,
    app_id: str = "primary",
    central: Session = Depends(get_central_db),
    actor: Principal = Depends(require_admin),
    request: Request = None,
):
    """Bulk import users, groups, memberships, and optional custom role assignments from CSV."""
    started = time.monotonic()
    resolved = _resolve_directory_app_id(request, central, app_id, actor.subject)
    reader = csv.DictReader(io.StringIO(body.csvText.strip()))
    if not reader.fieldnames:
        raise HTTPException(status_code=422, detail="CSV file is missing a header row")
    headers = [h.strip().lower() for h in reader.fieldnames if h]
    if not any(col in headers for col in ("email", "username", "external_id")):
        raise HTTPException(status_code=422, detail="CSV header must include at least one of: external_id, username, email")

    parsed_rows: list[dict] = []
    errors: list[dict] = []
    for idx, raw in enumerate(reader, start=2):
        if idx > 50002:
            errors.append({"line": idx, "message": "Maximum 50,000 rows per import exceeded"})
            break
        row = {str(k).strip().lower(): str(v or "").strip() for k, v in raw.items() if k}
        ext_id = row.get("external_id") or row.get("username") or row.get("email") or ""
        email = row.get("email") or (row.get("username") if "@" in row.get("username", "") else "")
        if not ext_id:
            errors.append({"line": idx, "message": "Missing required identifier (external_id, username, or email)"})
            continue
        status_val = (row.get("status") or "Active").title()
        if status_val not in {"Active", "Paused"}:
            errors.append({"line": idx, "message": f"Invalid status '{row.get('status')}' (expected Active or Paused)"})
            continue
        raw_groups = row.get("groups") or ""
        groups = list(dict.fromkeys(g.strip() for g in raw_groups.replace("|", ";").split(";") if g.strip()))
        parsed_rows.append({
            "line": idx,
            "subject": ext_id,
            "email": email or None,
            "name": row.get("full_name") or row.get("name") or row.get("username") or email or ext_id,
            "status": status_val,
            "groups": groups,
            "role": row.get("role") or "",
            "ad_guid": normalize_ad_guid(row.get("ad_object_guid")) if row.get("ad_object_guid") else None,
        })

    if body.dryRun:
        with tenant_db(resolved, central) as db:
            existing_subjects = set(db.scalars(select(User.subject)).all())
            existing_groups = {g.lower() for g in db.scalars(select(Group.name)).all()}
            to_create = sum(1 for r in parsed_rows if r["subject"] not in existing_subjects)
            to_update = len(parsed_rows) - to_create
            new_groups = sorted({g for r in parsed_rows for g in r["groups"] if g.lower() not in existing_groups})
        return {
            "dryRun": True,
            "validRows": len(parsed_rows),
            "errorCount": len(errors),
            "errors": errors[:50],
            "usersToCreate": to_create,
            "usersToUpdate": to_update,
            "groupsToCreate": new_groups,
        }

    if errors:
        raise HTTPException(status_code=422, detail={"message": "CSV validation failed", "errors": errors[:50]})

    now = datetime.now(timezone.utc)
    created_users = updated_users = created_groups = 0
    seen_subjects: set[str] = set()
    with tenant_db(resolved, central) as db:
        default_role = db.get(Role, body.defaultRoleId) if body.defaultRoleId else None
        if body.defaultRoleId and (not default_role or default_role.type == "System" or default_role.status != "Active"):
            raise HTTPException(status_code=422, detail="Default role must be an active custom role")
        roles_by_name = {r.name.lower(): r for r in db.scalars(select(Role).where(Role.status == "Active")).all()}
        groups_by_name = {g.name.lower(): g for g in db.scalars(select(Group)).all()}

        for row_idx, r in enumerate(parsed_rows, start=1):
            seen_subjects.add(r["subject"])
            user = find_correlated_user(db, r["subject"], None, r["ad_guid"], external_id=r["subject"], provider_alias="csv")
            is_new = user is None
            if is_new:
                user = User(subject=r["subject"], name=r["name"], email=r["email"], description=r["email"] or "", type="Human", external_source="csv")
                db.add(user)
                created_users += 1
            else:
                user.name = r["name"]
                if r["email"]:
                    user.email = r["email"]
                user.external_source = "csv"
                updated_users += 1
            user.last_synced_at = now
            user.deleted_in_source = False
            if not getattr(user, "access_revoked", False):
                user.status = r["status"]
            db.flush()
            link_verified_identity(db, user, issuer=None, subject=None, provider_alias="csv", external_id=r["subject"], ad_guid=r["ad_guid"], allow_initial_link=is_new)

            for gname in r["groups"]:
                grp = groups_by_name.get(gname.lower())
                if not grp:
                    grp = Group(name=gname, external_id=f"csv:{gname.lower()}", description="Imported via CSV", type="Synced", status="Active", external_source="csv", last_synced_at=now)
                    db.add(grp)
                    db.flush()
                    groups_by_name[gname.lower()] = grp
                    created_groups += 1
                if not db.scalar(select(UserGroup).where(UserGroup.user_id == user.id, UserGroup.group_id == grp.id)):
                    db.add(UserGroup(user_id=user.id, group_id=grp.id))

            target_role = roles_by_name.get(r["role"].lower()) if r["role"] else default_role
            if target_role and target_role.type != "System":
                if not db.scalar(select(UserRole).where(UserRole.user_id == user.id, UserRole.role_id == target_role.id)):
                    db.add(UserRole(user_id=user.id, role_id=target_role.id, assigned_by=actor.subject))
            if row_idx % 500 == 0:
                db.flush()

        disabled = _reconcile_deleted_users(db, "csv", seen_subjects) if (body.reconcileDeleted and not errors and seen_subjects) else 0
        record_sync(
            db,
            actor,
            resolved,
            created_groups,
            created_users + updated_users,
            "directory:csv-import",
            provider_alias="csv",
            sync_mode="csv",
            created=created_users,
            updated=updated_users,
            disabled=disabled,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    return {
        "status": "Success",
        "source": "csv",
        "createdUsers": created_users,
        "updatedUsers": updated_users,
        "createdGroups": created_groups,
        "disabled": disabled,
        "imported": created_users + updated_users + created_groups,
    }
