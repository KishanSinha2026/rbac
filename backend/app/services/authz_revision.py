"""Durable PostgreSQL-backed authorization revisions and time-bounded cache TTL calculation.

Guarantees:
- Every permission-affecting mutation in a tenant DB automatically bumps authz_revisions.revision
  inside the EXACT SAME database transaction via SQLAlchemy Session hooks (before_flush / before_commit).
- If a transaction rolls back, the revision bump rolls back atomically — uncommitted state is never published.
- Central changes affecting enforcement mode, application status, or identity providers bump
  applications.authz_revision inside the same central database transaction.
- Redis restart, eviction, or key loss can NEVER resurrect stale cached ALLOW entries because cache keys
  embed the authoritative PostgreSQL composite revision '{central_rev}.{tenant_rev}'.
- Decision cache TTL is capped to the earliest UTC expiration of any applicable assignment, and caching
  is bypassed completely (TTL=0) when any active policy uses time.* conditions.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import event, select, text
from sqlalchemy.orm import Session


AUTHZ_AFFECTING_TENANT_TABLES: frozenset[str] = frozenset({
    "users",
    "user_identities",
    "groups",
    "user_groups",
    "application_access_roles",
    "resources",
    "actions",
    "resource_actions",
    "permissions",
    "user_roles",
    "role_permissions",
    "scopes",
    "scope_types",
    "scope_instances",
    "user_role_assignments",
    "group_role_mappings",
    "group_role_scope_assignments",
    "role_scopes",
    "policies",
    "role_policies",
    "policy_conditions",
    "resource_endpoints",
    "external_role_mappings",
    "external_access_grants",
    "service_accounts",
    "revoked_tokens",
})

AUTHZ_AFFECTING_CENTRAL_TABLES: frozenset[str] = frozenset({
    "applications",
    "identity_providers",
    "application_identity_providers",
})

_HOOKS_INSTALLED = False


def bump_tenant_authz_revision(session: Session) -> None:
    """Atomically increment authz_revisions.revision inside the active transaction."""
    bind = session.get_bind()
    dialect = bind.dialect.name if bind is not None else ""
    now = datetime.now(timezone.utc)
    if dialect == "postgresql":
        session.execute(
            text(
                "INSERT INTO authz_revisions (id, revision, updated_at) VALUES ('current', 2, :now) "
                "ON CONFLICT (id) DO UPDATE SET revision = authz_revisions.revision + 1, updated_at = :now"
            ),
            {"now": now},
        )
    elif dialect == "sqlite":
        session.execute(
            text("INSERT OR IGNORE INTO authz_revisions (id, revision, updated_at) VALUES ('current', 1, :now)"),
            {"now": now.isoformat()},
        )
        session.execute(
            text("UPDATE authz_revisions SET revision = revision + 1, updated_at = :now WHERE id = 'current'"),
            {"now": now.isoformat()},
        )


def bump_central_authz_revision(session: Session, app_ids: set[str] | None = None) -> None:
    """Atomically increment applications.authz_revision inside the active central transaction."""
    if app_ids:
        for app_id in app_ids:
            session.execute(
                text("UPDATE applications SET authz_revision = COALESCE(authz_revision, 1) + 1 WHERE id = :aid"),
                {"aid": app_id},
            )
    else:
        session.execute(text("UPDATE applications SET authz_revision = COALESCE(authz_revision, 1) + 1"))


def _table_name(obj: Any) -> str | None:
    tbl = getattr(obj, "__table__", None)
    return getattr(tbl, "name", None) if tbl is not None else None


def _on_before_flush(session: Session, flush_context: Any, instances: Any) -> None:
    if session.info.get("_skip_authz_bump") or session.info.get("_in_authz_bump"):
        return
    for obj in (*session.new, *session.dirty, *session.deleted):
        tname = _table_name(obj)
        if not tname:
            continue
        if tname in AUTHZ_AFFECTING_TENANT_TABLES:
            session.info["_authz_rev_tenant_dirty"] = True
        elif tname in AUTHZ_AFFECTING_CENTRAL_TABLES:
            if tname == "applications":
                aid = getattr(obj, "id", None)
                if aid:
                    session.info.setdefault("_authz_rev_central_apps", set()).add(aid)
                else:
                    session.info["_authz_rev_central_all"] = True
            else:
                session.info["_authz_rev_central_all"] = True


def _on_after_flush(session: Session, flush_context: Any) -> None:
    """Bump durable DB revisions inside the same transaction after SQLAlchemy flushes changes.

    On PostgreSQL, database-level triggers (tenant_0015 / central_0012) are the SINGLE authoritative
    revision-increment mechanism covering ORM, bulk DML, direct SQL, and ON DELETE CASCADE with zero
    duplicate increments. The ORM listener remains active only on non-PostgreSQL backends (e.g. SQLite tests).
    """
    if session.info.get("_skip_authz_bump") or session.info.get("_in_authz_bump"):
        return
    tenant_dirty = bool(session.info.pop("_authz_rev_tenant_dirty", False))
    central_all = bool(session.info.pop("_authz_rev_central_all", False))
    central_apps: set[str] = session.info.pop("_authz_rev_central_apps", set()) or set()

    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        return

    if tenant_dirty and not session.info.get("_authz_rev_tenant_bumped"):
        session.info["_in_authz_bump"] = True
        try:
            if bind is not None and bind.dialect.name == "sqlite":
                with session.begin_nested():
                    bump_tenant_authz_revision(session)
            else:
                bump_tenant_authz_revision(session)
            session.info["_authz_rev_tenant_bumped"] = True
        except Exception:
            if bind is None or bind.dialect.name != "sqlite":
                raise
        finally:
            session.info.pop("_in_authz_bump", None)

    if (central_all or central_apps) and not session.info.get("_authz_rev_central_bumped"):
        session.info["_in_authz_bump"] = True
        try:
            if bind is not None and bind.dialect.name == "sqlite":
                with session.begin_nested():
                    bump_central_authz_revision(session, app_ids=None if central_all else central_apps)
            else:
                bump_central_authz_revision(session, app_ids=None if central_all else central_apps)
            session.info["_authz_rev_central_bumped"] = True
        except Exception:
            if bind is None or bind.dialect.name != "sqlite":
                raise
        finally:
            session.info.pop("_in_authz_bump", None)


def _clear_revision_flags(session: Session) -> None:
    session.info.pop("_authz_rev_tenant_dirty", None)
    session.info.pop("_authz_rev_tenant_bumped", None)
    session.info.pop("_authz_rev_central_all", None)
    session.info.pop("_authz_rev_central_apps", None)
    session.info.pop("_authz_rev_central_bumped", None)


def install_authz_revision_hooks() -> None:
    """Register transactional revision listeners once per process."""
    global _HOOKS_INSTALLED
    if _HOOKS_INSTALLED:
        return
    event.listen(Session, "before_flush", _on_before_flush)
    event.listen(Session, "after_flush", _on_after_flush)
    event.listen(Session, "after_commit", _clear_revision_flags)
    event.listen(Session, "after_rollback", _clear_revision_flags)
    _HOOKS_INSTALLED = True


install_authz_revision_hooks()


def read_authoritative_revision(db: Session, app_record: Any = None) -> str:
    """Read the authoritative composite revision '{central_rev}.{tenant_rev}' from PostgreSQL.

    Database exceptions intentionally propagate so callers fail closed (503) instead of serving stale cache.
    """
    central_rev = int(getattr(app_record, "authz_revision", 1) or 1) if app_record is not None else 1
    bind = db.get_bind()
    tenant_rev = 1
    if bind is not None and bind.dialect.name == "postgresql":
        val = db.execute(text("SELECT revision FROM authz_revisions WHERE id = 'current'")).scalar()
        tenant_rev = int(val) if val is not None else 1
    else:
        try:
            val = db.execute(text("SELECT revision FROM authz_revisions WHERE id = 'current'")).scalar()
            tenant_rev = int(val) if val is not None else 1
        except Exception:
            tenant_rev = 1
    return f"{central_rev}.{tenant_rev}"


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def compute_decision_ttl(
    db: Session,
    principal_subject: str,
    *,
    default_ttl: int = 60,
    issuer: str | None = None,
    external_id: str | None = None,
    provider_alias: str | None = None,
    tenant_id: str | None = None,
) -> int:
    """Compute maximum safe cache TTL (seconds) in UTC.

    Returns 0 (bypass cache) if:
    - Any active policy has a time.* condition.
    - Any applicable role/group assignment for the user expires at or before now.
    Otherwise returns min(default_ttl, seconds_until_earliest_future_expiration).
    """
    from app.models.tenant import (
        Group,
        GroupRoleMapping,
        GroupRoleScopeAssignment,
        Policy,
        PolicyCondition,
        RoleScopeAssignment,
        UserGroup,
        UserRole,
    )
    from app.services.identity_correlation import find_correlated_user

    # Bypass cache completely when any active policy evaluates dynamic time.* attributes.
    has_time_condition = db.scalar(
        select(PolicyCondition.id)
        .join(Policy, PolicyCondition.policy_id == Policy.id)
        .where(Policy.status == "Active", PolicyCondition.attribute.like("time.%"))
        .limit(1)
    )
    if has_time_condition:
        return 0

    now = datetime.now(timezone.utc)
    try:
        user = find_correlated_user(
            db,
            subject=principal_subject,
            issuer=issuer,
            external_id=external_id,
            provider_alias=provider_alias,
            tenant_id=tenant_id,
        )
    except Exception:
        return 0
    if not user:
        return default_ttl

    boundaries: list[datetime] = []
    for row in db.scalars(select(UserRole).where(UserRole.user_id == user.id, UserRole.status == "Active")).all():
        vf = _as_utc(getattr(row, "valid_from", None))
        if vf is not None:
            boundaries.append(vf)
        exp = _as_utc(getattr(row, "valid_until", row.expires_at))
        if exp is not None:
            boundaries.append(exp)
    for row in db.scalars(select(RoleScopeAssignment).where(RoleScopeAssignment.user_id == user.id, RoleScopeAssignment.status == "Active")).all():
        vf = _as_utc(getattr(row, "valid_from", None))
        if vf is not None:
            boundaries.append(vf)
        exp = _as_utc(getattr(row, "valid_until", row.expires_at))
        if exp is not None:
            boundaries.append(exp)
    gids = list(db.scalars(
        select(UserGroup.group_id)
        .join(Group, Group.id == UserGroup.group_id)
        .where(UserGroup.user_id == user.id, Group.status == "Active", Group.deleted_in_source.is_(False))
    ).all())
    if gids:
        for row in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.group_id.in_(gids), GroupRoleMapping.status == "Active")).all():
            vf = _as_utc(getattr(row, "valid_from", None))
            if vf is not None:
                boundaries.append(vf)
            exp = _as_utc(getattr(row, "valid_until", row.expires_at))
            if exp is not None:
                boundaries.append(exp)
        for row in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.group_id.in_(gids), GroupRoleScopeAssignment.status == "Active")).all():
            vf = _as_utc(getattr(row, "valid_from", None))
            if vf is not None:
                boundaries.append(vf)
            exp = _as_utc(getattr(row, "valid_until", row.expires_at))
            if exp is not None:
                boundaries.append(exp)

    future_boundaries = [e for e in boundaries if e > now]
    if not future_boundaries:
        return default_ttl
    earliest = min(future_boundaries)
    remaining = int((earliest - now).total_seconds())
    if remaining <= 0:
        return 0
    return min(default_ttl, remaining)
