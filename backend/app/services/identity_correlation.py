"""Tenant-scoped identity correlation by verified provider-bound immutable identifiers.

Rules:
- Never correlate identities by email alone.
- OIDC identities correlate by verified (issuer, subject).
- Microsoft Entra ID identities correlate by verified (tenant_id, object_id) — never assuming sub == oid.
- SCIM external identifiers correlate strictly within their directory connection provider_alias.
- Ambiguous legacy identities or conflicting links fail closed (HTTP 409) and emit a Security AuditEvent.
- Disabled, revoked, or deleted users cannot acquire new identity links via automatic correlation.
"""
from datetime import datetime, timezone
import re
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.tenant import AuditEvent, User, UserIdentity


_ENTRA_ISS_RE = re.compile(r"https?://login\.microsoftonline\.com/([^/]+)(?:/|$)", re.IGNORECASE)


def normalize_ad_guid(value: object) -> str | None:
    try:
        return str(UUID(str(value))) if value else None
    except (ValueError, TypeError, AttributeError):
        return None


def extract_entra_tenant_id(issuer: str | None) -> str | None:
    """Extract Microsoft Entra tenant ID (tid) from a verified login.microsoftonline.com issuer URL."""
    if not issuer:
        return None
    m = _ENTRA_ISS_RE.match(issuer.strip())
    if not m:
        return None
    tid = m.group(1).strip()
    return tid if tid and tid.lower() not in {"common", "organizations", "consumers"} else None


def _audit_identity_event(
    db: Session,
    actor: str,
    action: str,
    target: str,
    result: str,
    detail: str,
    *,
    issuer: str | None = None,
    provider_alias: str | None = None,
    tenant_id: str | None = None,
) -> None:
    db.add(AuditEvent(
        actor=actor or "system",
        subject=target or actor,
        tenant_key=tenant_id,
        action=action,
        target=target or "identity",
        result=result,
        source="Identity Correlation",
        category="Security",
        metadata_json={
            "detail": detail,
            "issuer": issuer,
            "providerAlias": provider_alias,
            "tenantId": tenant_id,
        },
    ))


def _single_user_id(links: list[UserIdentity], db: Session, actor: str, reason: str, issuer: str | None, provider_alias: str | None, tenant_id: str | None) -> str | None:
    user_ids = {l.user_id for l in links}
    if len(user_ids) > 1:
        _audit_identity_event(db, actor, "identity:conflict", actor, "Denied", f"Ambiguous {reason}", issuer=issuer, provider_alias=provider_alias, tenant_id=tenant_id)
        raise HTTPException(status_code=409, detail=f"Ambiguous identity mapping ({reason}); administrator reconciliation required")
    return next(iter(user_ids)) if user_ids else None


def authorize_application_providers(
    central: Session | None,
    app_id: str | None,
    candidates: list,
    *,
    usage: str = "auth",
    require_active: bool = True,
) -> list:
    """Single source of truth for authorizing IdentityProvider rows against a target application.

    Enforces:
    - Explicit application binding via direct ownership (row.application_id == app_id) OR
      an explicit ApplicationIdentityProvider link in multi-application mode.
    - Active provider status when require_active=True.
    - Usage eligibility for provisioning (SCIM/supports_provisioning) vs sync/auth.
    - Fails closed with HTTP 503 if central DB association lookup fails.
    """
    from app.core.config import get_settings
    from app.models.central import ApplicationIdentityProvider

    if not candidates:
        return []
    settings = get_settings()
    is_single = bool(getattr(settings, "single_application_mode", False))

    linked_ids: set[str] = set()
    if app_id and central is not None and hasattr(central, "scalars"):
        try:
            linked_ids = set(central.scalars(
                select(ApplicationIdentityProvider.identity_provider_id).where(
                    ApplicationIdentityProvider.application_id == app_id,
                )
            ).all())
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Identity provider authorization unavailable") from exc

    authorized: list = []
    for row in candidates:
        if require_active and getattr(row, "status", None) != "Active":
            continue
        if usage == "provisioning":
            is_prov = (
                getattr(row, "protocol", None) == "SCIM"
                or getattr(row, "type", None) == "SCIM 2.0"
                or bool(getattr(row, "supports_provisioning", False))
            )
            if not is_prov:
                continue
        if app_id and not is_single:
            direct_app = getattr(row, "application_id", None)
            if not (direct_app == app_id or getattr(row, "id", None) in linked_ids):
                continue
        elif app_id and is_single:
            direct_app = getattr(row, "application_id", None)
            if direct_app is not None and direct_app != app_id and getattr(row, "id", None) not in linked_ids:
                continue
        authorized.append(row)
    return authorized


def resolve_entra_provider_alias(
    central: Session | None,
    tenant_id: str | None,
    *,
    issuer: str | None = None,
    app_id: str | None = None,
) -> str:
    """Resolve the exact server-side Entra provider_alias (`entra_id:<idp_id>`) from verified tenant/issuer.

    Fail-closed contract:
    - Database/infrastructure errors raise HTTP 503.
    - Disabled matching Entra connection raises HTTP 403.
    - Multiple matching active Entra connections for the same tenant raise HTTP 409.
    - In multi-application mode, requires direct ownership or explicit ApplicationIdentityProvider link (403 otherwise).
    - Returns legacy `"entra_id"` only when central is None (isolated unit tests) or in single-application
      mode when no matching Entra connection row is configured yet.
    """
    eff_tid = (tenant_id or extract_entra_tenant_id(issuer) or "").strip()
    if not eff_tid:
        raise HTTPException(status_code=403, detail="Verified Microsoft Entra tenant ID is required")
    if central is None:
        return "entra_id"
    from app.core.config import get_settings
    from app.models.central import IdentityProvider

    try:
        all_entra = list(central.scalars(
            select(IdentityProvider).where(IdentityProvider.type.ilike("%entra%"))
        ).all())
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Identity provider resolution unavailable") from exc

    tenant_matches: list[IdentityProvider] = []
    for row in all_entra:
        cfg = row.config or {}
        row_tid = str(cfg.get("tenantId") or "").strip() or (extract_entra_tenant_id(str(cfg.get("issuerUrl") or cfg.get("url") or "")) or "")
        if row_tid and row_tid.lower() == eff_tid.lower():
            tenant_matches.append(row)

    active_matches = [r for r in tenant_matches if r.status == "Active"]
    if not active_matches:
        if tenant_matches:
            raise HTTPException(status_code=403, detail="Microsoft Entra ID provider connection is disabled")
        if not getattr(get_settings(), "single_application_mode", False) and all_entra:
            raise HTTPException(status_code=403, detail="Microsoft Entra tenant is not registered for this deployment")
        return "entra_id"

    if app_id:
        scoped = authorize_application_providers(central, app_id, active_matches, usage="auth", require_active=True)
        if not scoped:
            raise HTTPException(status_code=403, detail="Microsoft Entra provider is not authorized for this application")
        active_matches = scoped

    if len(active_matches) > 1:
        raise HTTPException(status_code=409, detail="Ambiguous Microsoft Entra ID provider connections for tenant; administrator reconciliation required")
    return f"entra_id:{active_matches[0].id}"


def resolve_ldap_provider_alias(
    central: Session | None,
    *,
    app_id: str | None = None,
    idp_alias: str | None = None,
) -> str | None:
    """Resolve the server-side LDAP provider_alias (`ldap:<idp_id>`) for AD objectGUID correlation.

    Fail-closed contract:
    - Database/infrastructure errors raise HTTP 503.
    - Uses shared authorize_application_providers() for direct ownership or explicit link verification (403).
    - Disabled matching LDAP provider raises HTTP 403.
    - Mismatched supplied idp_alias raises HTTP 403.
    - Multiple active matching LDAP providers without unambiguous alias match raise HTTP 409.
    - Returns None when no LDAP provider is configured in central (so callers cannot match legacy rows).
    """
    if central is None:
        return None
    from app.models.central import IdentityProvider

    try:
        all_ldap = list(central.scalars(
            select(IdentityProvider).where(IdentityProvider.protocol == "LDAP")
        ).all())
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Directory provider resolution unavailable") from exc

    if not all_ldap:
        return None

    app_candidates = authorize_application_providers(central, app_id, all_ldap, usage="auth", require_active=False)
    if app_id and not app_candidates:
        raise HTTPException(status_code=403, detail="LDAP directory provider is not authorized for this application")

    active_matches = [r for r in app_candidates if r.status == "Active"]
    if not active_matches:
        raise HTTPException(status_code=403, detail="LDAP directory provider connection is disabled")

    clean_alias = str(idp_alias or "").strip().lower()
    if clean_alias:
        exact = [
            r for r in active_matches
            if str(getattr(r, "alias", "") or "").strip().lower() == clean_alias
            or str(getattr(r, "id", "") or "").strip().lower() == clean_alias
        ]
        if not exact:
            raise HTTPException(status_code=403, detail="Identity provider alias does not match an authorized active LDAP provider")
        active_matches = exact

    if len(active_matches) > 1:
        raise HTTPException(status_code=409, detail="Ambiguous LDAP directory provider connections; administrator reconciliation required")
    return f"ldap:{active_matches[0].id}"


def find_correlated_user(
    db: Session,
    subject: str,
    issuer: str | None = None,
    ad_guid: str | None = None,
    external_id: str | None = None,
    provider_alias: str | None = None,
    tenant_id: str | None = None,
) -> User | None:
    """Resolve an authenticated or directory user strictly by provider-bound immutable identifiers."""
    norm_issuer = issuer.strip().rstrip("/") if issuer else None
    norm_alias = provider_alias.strip() if provider_alias else None
    norm_tenant = tenant_id.strip() if tenant_id else extract_entra_tenant_id(norm_issuer)
    norm_ext = external_id.strip() if external_id else None

    subject_uid = None
    guid_uid = None
    ext_uid = None
    if norm_issuer and subject:
        sub_links = list(db.scalars(select(UserIdentity).where(UserIdentity.issuer == norm_issuer, UserIdentity.subject == subject)).all())
        subject_uid = _single_user_id(sub_links, db, subject, "issuer+subject", norm_issuer, norm_alias, norm_tenant)

    if ad_guid:
        if not norm_alias and not norm_tenant and not norm_issuer:
            _audit_identity_event(db, subject, "identity:conflict", subject, "Denied", "ad_object_guid lookup without authority", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
            raise HTTPException(status_code=409, detail="Directory authority is required for AD objectGUID correlation")
        guid_q = select(UserIdentity).where(UserIdentity.ad_object_guid == ad_guid)
        # Strict equality on provider_alias and tenant_id — never match legacy rows with NULL authority fields.
        guid_q = guid_q.where(UserIdentity.provider_alias == norm_alias) if norm_alias else guid_q.where(UserIdentity.provider_alias.is_(None))
        guid_q = guid_q.where(UserIdentity.tenant_id == norm_tenant) if norm_tenant else guid_q.where(UserIdentity.tenant_id.is_(None))
        if norm_issuer:
            # LDAP-synced directory rows legitimately store issuer=NULL under an explicit ldap[:<id>] authority.
            if norm_alias and (norm_alias == "ldap" or norm_alias.startswith("ldap:")):
                guid_q = guid_q.where((UserIdentity.issuer == norm_issuer) | (UserIdentity.issuer.is_(None)))
            else:
                guid_q = guid_q.where(UserIdentity.issuer == norm_issuer)
        else:
            guid_q = guid_q.where(UserIdentity.issuer.is_(None))
        guid_links = list(db.scalars(guid_q).all())
        guid_uid = _single_user_id(guid_links, db, subject, "ad_object_guid", norm_issuer, norm_alias, norm_tenant)

    if norm_ext and norm_alias:
        if norm_alias == "entra_id" and norm_tenant:
            # Match both legacy `entra_id` and connection-scoped `entra_id:<idp_id>` strictly within verified tenant_id.
            ext_q = select(UserIdentity).where(
                ((UserIdentity.provider_alias == "entra_id") | (UserIdentity.provider_alias.like("entra_id:%"))),
                UserIdentity.tenant_id == norm_tenant,
                UserIdentity.external_id == norm_ext,
            )
        else:
            ext_q = select(UserIdentity).where(
                UserIdentity.provider_alias == norm_alias,
                UserIdentity.external_id == norm_ext,
            )
            if norm_tenant:
                ext_q = ext_q.where(UserIdentity.tenant_id == norm_tenant)
            else:
                ext_q = ext_q.where(UserIdentity.tenant_id.is_(None))
        ext_links = list(db.scalars(ext_q).all())
        ext_uid = _single_user_id(ext_links, db, subject, "provider+tenant+external_id", norm_issuer, norm_alias, norm_tenant)
    elif norm_ext and not norm_alias:
        # Refuse unscoped external_id matching across providers.
        _audit_identity_event(db, subject, "identity:conflict", subject, "Denied", "external_id lookup without provider_alias", issuer=norm_issuer, tenant_id=norm_tenant)
        raise HTTPException(status_code=409, detail="Provider alias is required for external identifier correlation")

    if ad_guid and not guid_uid and not (subject_uid or ext_uid):
        # Fail closed if a legacy row with this GUID lacks all authority fields.
        legacy_q = select(UserIdentity).where(
            UserIdentity.ad_object_guid == ad_guid,
            UserIdentity.provider_alias.is_(None),
            UserIdentity.tenant_id.is_(None),
            UserIdentity.issuer.is_(None),
        )
        if db.scalars(legacy_q).first() is not None:
            _audit_identity_event(db, subject, "identity:conflict", subject, "Denied", "Ambiguous legacy AD objectGUID without authority binding", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
            raise HTTPException(status_code=409, detail="Ambiguous legacy AD objectGUID without authority binding; administrator reconciliation required")

    matched_ids = {uid for uid in (subject_uid, guid_uid, ext_uid) if uid}
    if len(matched_ids) > 1:
        _audit_identity_event(db, subject, "identity:conflict", subject, "Denied", "Conflicting verified identity links", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
        raise HTTPException(status_code=409, detail="Verified identity links conflict; administrator review required")

    if matched_ids:
        linked_uid = next(iter(matched_ids))
        direct_user = db.scalar(select(User).where(User.subject == subject)) if subject else None
        if direct_user and direct_user.id != linked_uid:
            # Allow a different user row with the same raw subject ONLY if it belongs to a different issuer/provider.
            # If the direct user belongs to the SAME issuer or has NO identity links, fail closed (conflict).
            same_or_unlinked = True
            direct_links = list(db.scalars(select(UserIdentity).where(UserIdentity.user_id == direct_user.id)).all())
            if direct_links:
                if norm_issuer and all(l.issuer and l.issuer != norm_issuer for l in direct_links):
                    same_or_unlinked = False
                elif norm_alias and norm_tenant and all((l.provider_alias != norm_alias or (l.tenant_id and l.tenant_id != norm_tenant)) for l in direct_links):
                    same_or_unlinked = False
            if same_or_unlinked:
                _audit_identity_event(db, subject, "identity:conflict", subject, "Denied", "Verified identity conflicts with existing subject", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
                raise HTTPException(status_code=409, detail="Verified identity conflicts with an existing subject; administrator review required")
        return db.get(User, linked_uid)

    # No UserIdentity link matched. Check for ambiguous legacy/cross-issuer bare-subject collisions.
    direct_user = db.scalar(select(User).where(User.subject == subject)) if subject else None
    if direct_user:
        direct_links = list(db.scalars(select(UserIdentity).where(UserIdentity.user_id == direct_user.id)).all())
        if norm_issuer:
            if direct_links:
                if any(l.issuer and l.issuer != norm_issuer for l in direct_links):
                    _audit_identity_event(db, subject, "identity:conflict", subject, "Denied", "Subject belongs to a different issuer", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
                    raise HTTPException(status_code=409, detail="Subject belongs to a different issuer")
                # Linked only to a directory source without an issuer (e.g. legacy Entra/AD/LDAP record lacking tid).
                if any(l.issuer is None for l in direct_links) and not (norm_ext and norm_alias):
                    _audit_identity_event(db, subject, "identity:conflict", subject, "Denied", "Ambiguous legacy directory user without issuer binding", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
                    raise HTTPException(status_code=409, detail="Ambiguous legacy identity mapping; administrator reconciliation required")
                return None
            # Unlinked legacy User row when issuer is provided: fail closed instead of silently claiming it!
            _audit_identity_event(db, subject, "identity:conflict", subject, "Denied", "Unlinked legacy user requires explicit reconciliation", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
            raise HTTPException(status_code=409, detail="Ambiguous legacy identity without issuer binding; administrator reconciliation required")
        if norm_alias:
            # Directory/SCIM sync: never silently reuse another provider's user sharing the same bare subject.
            if direct_links and any(l.provider_alias and l.provider_alias != norm_alias for l in direct_links):
                return None
            if direct_links and norm_tenant and any(l.tenant_id and l.tenant_id != norm_tenant for l in direct_links):
                return None
            return None
        return direct_user

    return None


def link_verified_identity(
    db: Session,
    user: User,
    *,
    issuer: str | None = None,
    subject: str | None = None,
    provider_alias: str | None = None,
    external_id: str | None = None,
    ad_guid: str | None = None,
    tenant_id: str | None = None,
    actor_subject: str = "system",
    allow_initial_link: bool = False,
) -> None:
    """Attach only verified provider-bound identifiers to an active, already-resolved user.

    Set allow_initial_link=True ONLY for a newly created user row provisioned in a paused/inactive state.
    """
    if not ((issuer and subject) or (provider_alias and external_id) or ad_guid):
        return
    norm_issuer = issuer.strip().rstrip("/") if issuer else None
    norm_alias = provider_alias.strip() if provider_alias else None
    norm_ext = external_id.strip() if external_id else None
    norm_tenant = tenant_id.strip() if tenant_id else extract_entra_tenant_id(norm_issuer)

    # Prevent revoked, disabled, or deleted identities from acquiring new identity links.
    if not allow_initial_link and (user.access_revoked or user.deleted_in_source or user.status != "Active"):
        # Allow idempotent no-op when the EXACT link already belongs to this user (e.g. directory re-sync of paused user).
        already_linked = False
        if norm_issuer and subject:
            ex = db.scalar(select(UserIdentity).where(UserIdentity.issuer == norm_issuer, UserIdentity.subject == subject, UserIdentity.user_id == user.id))
            if ex:
                already_linked = True
        if norm_alias and norm_ext:
            q = select(UserIdentity).where(UserIdentity.provider_alias == norm_alias, UserIdentity.external_id == norm_ext, UserIdentity.user_id == user.id)
            q = q.where(UserIdentity.tenant_id == norm_tenant) if norm_tenant else q.where(UserIdentity.tenant_id.is_(None))
            if db.scalar(q):
                already_linked = True
        if not already_linked:
            _audit_identity_event(db, actor_subject, "identity:link-denied", user.id, "Denied", "Cannot link identity to revoked/inactive/deleted user", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
            raise HTTPException(status_code=403, detail="Cannot link identity to a revoked, disabled, or deleted user")
        return

    now = datetime.now(timezone.utc)
    if norm_issuer and subject:
        link = db.scalar(select(UserIdentity).where(UserIdentity.issuer == norm_issuer, UserIdentity.subject == subject))
        if link and link.user_id != user.id:
            _audit_identity_event(db, actor_subject, "identity:link-conflict", user.id, "Denied", "Issuer+subject already linked to another user", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
            raise HTTPException(status_code=409, detail="Verified identity is already linked to another user")
        if not link:
            db.add(UserIdentity(user_id=user.id, issuer=norm_issuer, subject=subject, tenant_id=norm_tenant, verified_at=now))
            _audit_identity_event(db, actor_subject, "identity:linked", user.id, "Changed", "Linked issuer+subject", issuer=norm_issuer, tenant_id=norm_tenant)

    if norm_alias and norm_ext:
        q = select(UserIdentity).where(UserIdentity.provider_alias == norm_alias, UserIdentity.external_id == norm_ext)
        q = q.where(UserIdentity.tenant_id == norm_tenant) if norm_tenant else q.where(UserIdentity.tenant_id.is_(None))
        link = db.scalar(q)
        if link and link.user_id != user.id:
            _audit_identity_event(db, actor_subject, "identity:link-conflict", user.id, "Denied", "Provider+tenant+external_id already linked to another user", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
            raise HTTPException(status_code=409, detail="Verified identity is already linked to another user")
        if not link:
            db.add(UserIdentity(user_id=user.id, provider_alias=norm_alias, tenant_id=norm_tenant, external_id=norm_ext, verified_at=now))
            _audit_identity_event(db, actor_subject, "identity:linked", user.id, "Changed", "Linked provider+tenant+external_id", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)

    if ad_guid:
        guid_q = select(UserIdentity).where(UserIdentity.ad_object_guid == ad_guid)
        guid_q = guid_q.where(UserIdentity.provider_alias == norm_alias) if norm_alias else guid_q.where(UserIdentity.provider_alias.is_(None))
        guid_q = guid_q.where(UserIdentity.tenant_id == norm_tenant) if norm_tenant else guid_q.where(UserIdentity.tenant_id.is_(None))
        if not (norm_alias and (norm_alias == "ldap" or norm_alias.startswith("ldap:"))):
            guid_q = guid_q.where(UserIdentity.issuer == norm_issuer) if norm_issuer else guid_q.where(UserIdentity.issuer.is_(None))
        link = db.scalar(guid_q)
        if link:
            if link.user_id != user.id:
                _audit_identity_event(db, actor_subject, "identity:link-conflict", user.id, "Denied", "AD objectGUID already linked to another user in this authority", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
                raise HTTPException(status_code=409, detail="Verified identity is already linked to another user")
        else:
            db.add(UserIdentity(
                user_id=user.id,
                ad_object_guid=ad_guid,
                provider_alias=norm_alias,
                tenant_id=norm_tenant,
                issuer=norm_issuer,
                verified_at=now,
            ))
            _audit_identity_event(db, actor_subject, "identity:linked", user.id, "Changed", "Linked ad_object_guid", issuer=norm_issuer, provider_alias=norm_alias, tenant_id=norm_tenant)
