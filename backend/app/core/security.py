import base64
from dataclasses import dataclass, replace
from functools import lru_cache
import hashlib
import os
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import jwt
from jwt import PyJWKClient
from app.core.config import get_settings


bearer = HTTPBearer(auto_error=False)
ALLOWED_JWT_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384"]


@dataclass(frozen=True)
class Principal:
    subject: str
    email: str | None
    client_id: str | None
    platform_admin: bool
    claims: dict
    tenant_id: str | None = None


@lru_cache(maxsize=16)
def jwks_client_for(url: str) -> PyJWKClient:
    return PyJWKClient(url, cache_jwk_set=True, lifespan=300)


def jwks_client() -> PyJWKClient:
    from app.services.keycloak_config import resolve_keycloak_config
    kc = resolve_keycloak_config()
    return jwks_client_for(kc.jwks_url or get_settings().jwks_url)


def _trusted_oidc_sources() -> list[tuple[str, str, str]]:
    """Return list of (issuer, jwks_url, audience) for local Keycloak (DB-first) and configured enterprise OIDC IdPs."""
    from app.services.keycloak_config import resolve_keycloak_config
    settings = get_settings()
    sources: list[tuple[str, str, str]] = []
    if not settings.is_on_premises:
        kc = resolve_keycloak_config()
        if kc.is_configured:
            sources.append((kc.issuer, kc.jwks_url, kc.audience))
    if settings.entra_issuer and settings.entra_client_id:
        sources.append((settings.entra_issuer, f"{settings.entra_issuer}/discovery/v2.0/keys", settings.entra_client_id))
    if settings.okta_issuer and settings.okta_client_id:
        sources.append((settings.okta_issuer, f"{settings.okta_issuer}/v1/keys", settings.okta_client_id))
    if settings.oidc_issuer_url and settings.oidc_jwks_uri and settings.oidc_client_id:
        sources.append((settings.oidc_issuer_url.rstrip("/"), settings.oidc_jwks_uri, settings.oidc_client_id))
    if settings.google_client_id and settings.google_issuer_url:
        sources.append((settings.google_issuer_url.rstrip("/"), "https://www.googleapis.com/oauth2/v3/certs", settings.google_client_id))

    # Include dynamically registered active OIDC IdentityProviders from the central DB.
    try:
        from sqlalchemy import select
        from app.core.db import CentralSession
        from app.models.central import IdentityProvider

        with CentralSession() as db:
            rows = db.scalars(
                select(IdentityProvider).where(
                    IdentityProvider.protocol == "OIDC",
                    IdentityProvider.status == "Active",
                )
            ).all()
            if settings.is_on_premises:
                rows = [r for r in rows if str(r.type or "").strip().lower() != "keycloak"]
            for row in rows:
                cfg = row.config or {}
                issuer = str(cfg.get("issuerUrl") or cfg.get("url") or "").strip().rstrip("/")
                jwks_uri = str(cfg.get("jwksUri") or "").strip()
                client_id = str(cfg.get("clientId") or "").strip()
                if issuer and jwks_uri and client_id:
                    entry = (issuer, jwks_uri, client_id)
                    if entry not in sources:
                        sources.append(entry)
    except Exception:
        pass
    return sources


def _assert_idp_enabled(token_issuer: str, broker_alias: str | None = None) -> None:
    """Reject tokens issued by a disabled or deleted IdentityProvider using durable revocation state.

    Never depends on PlatformAuditLog history so deleted IdPs stay permanently blocked even after audit archival.
    """
    norm_iss = token_issuer.rstrip("/")
    alias = (broker_alias or "").strip()
    try:
        from sqlalchemy import select
        from app.core.db import CentralSession
        from app.models.central import IdentityProvider, RevokedIdentityProvider

        with CentralSession() as db:
            idps = db.scalars(select(IdentityProvider).where(IdentityProvider.protocol.in_(["OIDC", "SAML"]))).all()
            active_aliases: set[str] = set()
            active_issuers: set[str] = set()
            for row in idps:
                cfg = row.config or {}
                row_iss = str(cfg.get("issuerUrl") or cfg.get("url") or "").strip().rstrip("/")
                if row.status == "Active":
                    active_aliases.add(row.alias)
                    if row_iss:
                        active_issuers.add(row_iss)
                else:
                    if row_iss and row_iss == norm_iss:
                        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Identity provider is disabled")
                    if alias and row.alias == alias:
                        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Identity provider is disabled")

            # Durable revocation check (survives audit archival & retention).
            if alias and alias not in active_aliases:
                rev = db.scalar(select(RevokedIdentityProvider.id).where(RevokedIdentityProvider.alias == alias).limit(1))
                if rev:
                    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Identity provider has been deleted")
            if norm_iss and norm_iss not in active_issuers:
                rev_iss = db.scalar(select(RevokedIdentityProvider.id).where(RevokedIdentityProvider.issuer == norm_iss).limit(1))
                if rev_iss:
                    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Identity provider has been deleted")
    except HTTPException:
        raise
    except Exception as exc:
        from app.core.config import get_settings
        is_prod = str(get_settings().environment).strip().lower() == "production"
        if is_prod or "no such table" not in str(exc).lower():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Identity provider status verification unavailable",
            ) from exc
        # Offline SQLite unit tests without central DB tables skip DB lookup outside production.
        return


def decode_token(token: str) -> Principal:
    settings = get_settings()
    unverified_issuer = ""
    try:
        unverified_claims = jwt.decode(token, options={"verify_signature": False})
        unverified_issuer = str(unverified_claims.get("iss") or "").rstrip("/")
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed access token") from exc

    # Accept short-lived Nexyom-issued service-account and exchanged-access tokens (verified via HMAC, expiry, audience, app boundary, and revocation).
    if unverified_issuer == "nexyom-access":
        from app.services.delegated_tokens import verify_delegated_token
        from app.core.db import CentralSession
        from app.models.tenant import ServiceAccount
        from app.services.tenants import ensure_primary_application, resolve_app_id, tenant_db
        from sqlalchemy import select

        token_app_id = str(unverified_claims.get("application_id") or "").strip() or None
        verified = None
        try:
            with CentralSession() as central:
                if not token_app_id and not settings.single_application_mode:
                    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Delegated token missing application_id claim")
                app_id = resolve_app_id(token_app_id, central) if token_app_id else ensure_primary_application(central).id
                with tenant_db(app_id, central) as db:
                    verified = verify_delegated_token(
                        token,
                        db=db,
                        expected_audience=settings.keycloak_audience,
                        expected_application_id=app_id,
                    )
                    if not verified.get("active"):
                        reason = str(verified.get("reason") or "Invalid delegated token")
                        code = status.HTTP_403_FORBIDDEN if reason == "Application mismatch" else status.HTTP_401_UNAUTHORIZED
                        raise HTTPException(status_code=code, detail=reason)
                    tok_use = verified.get("token_use")
                    if tok_use == "service-account-token":
                        if verified.get("service_account") is not True:
                            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token is not a valid service account token")
                        sa = db.scalar(select(ServiceAccount).where(ServiceAccount.client_id == str(verified.get("sub") or "")))
                        if not sa or sa.status != "Active":
                            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Service account is inactive or removed")
                    elif tok_use == "exchanged-access-token":
                        if not verified.get("application_id"):
                            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Exchanged token missing application_id claim")
                        origin_iss = str(verified.get("origin_iss") or "").strip().rstrip("/") or None
                        origin_ext = str(verified.get("origin_external_id") or "").strip() or None
                        origin_tid = str(verified.get("origin_tenant_id") or "").strip() or None
                        origin_alias = str(verified.get("origin_provider_alias") or "").strip() or None
                        if origin_iss:
                            _assert_idp_enabled(origin_iss, origin_alias)
                        from app.models.tenant import User
                        from app.services.identity_correlation import find_correlated_user
                        orig_user = (
                            find_correlated_user(
                                db,
                                subject=str(verified["sub"]),
                                issuer=origin_iss,
                                external_id=origin_ext,
                                provider_alias=origin_alias,
                                tenant_id=origin_tid,
                            )
                            if (origin_iss or origin_ext)
                            else db.scalar(select(User).where(User.subject == str(verified["sub"])))
                        )
                        if orig_user is not None and (
                            orig_user.status != "Active"
                            or getattr(orig_user, "access_revoked", False)
                            or getattr(orig_user, "deleted_in_source", False)
                        ):
                            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Original identity is revoked, disabled, or deleted")
                    else:
                        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unsupported Nexyom token type")
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid delegated token") from exc
        claims = {k: v for k, v in verified.items() if k != "active"}
        tenant_id = claims.get("tenant_id")
        # Neither service-account nor exchanged tokens can ever become platform administrators.
        return Principal(
            subject=str(claims["sub"]),
            email=None,
            client_id=str(claims["sub"]) if claims.get("token_use") == "service-account-token" else str((claims.get("act") or {}).get("sub") or claims["sub"]),
            platform_admin=False,
            claims=claims,
            tenant_id=str(tenant_id) if tenant_id else None,
        )

    sources = _trusted_oidc_sources()
    selected = next((src for src in sources if src[0].rstrip("/") == unverified_issuer), None)
    from app.services.break_glass import BREAK_GLASS_ISSUER, verify_break_glass_token
    if unverified_issuer == BREAK_GLASS_ISSUER:
        claims = verify_break_glass_token(token)
        return Principal(
            subject=str(claims["sub"]),
            email=str(claims.get("email") or "").strip().lower() or None,
            client_id=str(claims.get("client_id") or "nexyom-break-glass-ui"),
            platform_admin=True,
            claims=claims,
        )

    from app.services.keycloak_config import resolve_keycloak_config
    kc = resolve_keycloak_config()
    if selected is None:
        if not unverified_issuer:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Access token missing required iss claim")
        # Reject tokens from disabled or deleted IdentityProviders instead of falling back to default Keycloak.
        if unverified_issuer != kc.issuer.rstrip("/"):
            _assert_idp_enabled(unverified_issuer, None)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Untrusted, disabled, or deleted identity provider")
        if settings.is_on_premises or not kc.is_configured:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Untrusted, disabled, or deleted identity provider")
        selected = (kc.issuer, kc.jwks_url, kc.audience)

    expected_issuer, target_jwks, expected_audience = selected
    try:
        key = jwks_client_for(target_jwks).get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            key,
            algorithms=ALLOWED_JWT_ALGORITHMS,
            audience=expected_audience,
            issuer=expected_issuer,
            options={"require": ["exp", "iat", "iss", "sub", "aud"]},
            leeway=30,
        )
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired access token") from exc

    broker_alias = str(claims.get("identity_provider") or "").strip() or None
    _assert_idp_enabled(str(claims.get("iss") or ""), broker_alias)

    realm_roles = claims.get("realm_access", {}).get("roles", []) or []
    client_roles = claims.get("resource_access", {}).get(kc.audience or settings.keycloak_audience, {}).get("roles", []) or []
    generic_roles = claims.get("roles", []) or []
    if isinstance(generic_roles, str):
        generic_roles = [generic_roles]
    token_groups = claims.get("groups", []) or []
    if isinstance(token_groups, str):
        token_groups = [token_groups]
    token_issuer = str(claims.get("iss") or "").rstrip("/")

    if settings.bootstrap_admin_issuer and settings.bootstrap_admin_group_id:
        # Strict mode: super admin MUST match both configured issuer AND immutable group ID.
        is_admin = (
            token_issuer == settings.bootstrap_admin_issuer.rstrip("/")
            and settings.bootstrap_admin_group_id in {str(g) for g in token_groups}
        )
    elif str(settings.environment).strip().lower() == "production":
        # Production fail-closed: NEVER fall back to spoofable role names.
        # Platform admins must be matched via bootstrap_admin_issuer+group_id or DB PlatformRoleAssignment.
        is_admin = False
    elif not settings.is_on_premises and kc.is_configured and token_issuer == kc.issuer.rstrip("/"):
        # Local/dev bootstrap compatibility ONLY for the configured local Keycloak issuer in local mode.
        is_admin = (
            settings.bootstrap_admin_role in realm_roles
            or settings.bootstrap_admin_role in client_roles
        )
    else:
        # External identity providers can NEVER claim platform admin via spoofed role names.
        is_admin = False
    tenant_id = (
        claims.get("tenant_id")
        or claims.get("org_id")
        or claims.get("tid")
        or claims.get("organization")
    )
    return Principal(
        subject=claims["sub"],
        email=claims.get("email"),
        client_id=claims.get("azp") or claims.get("client_id"),
        platform_admin=is_admin,
        claims=claims,
        tenant_id=str(tenant_id) if tenant_id else None,
    )


def current_principal(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
    if credentials is None:
        raise HTTPException(status_code=401, detail="Bearer token required")
    return decode_token(credentials.credentials)


def _is_assignment_active(row, now) -> bool:
    from datetime import timezone
    status_val = str(getattr(row, "status", "Active") or "Active")
    if status_val != "Active":
        return False
    if getattr(row, "revoked_at", None) is not None:
        return False
    vf = getattr(row, "valid_from", None)
    if vf is not None:
        if vf.tzinfo is None:
            vf = vf.replace(tzinfo=timezone.utc)
        if vf > now:
            return False
    exp = getattr(row, "valid_until", None)
    if exp is None:
        exp = getattr(row, "expires_at", None)
    if exp is not None:
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= now:
            return False
    return True


def _resolve_actor_user_in_tenant(db, principal: Principal):
    from fastapi import HTTPException
    from sqlalchemy import select
    from app.models.tenant import User, UserIdentity
    from app.services.identity_correlation import extract_entra_tenant_id, find_correlated_user, resolve_entra_provider_alias

    issuer = str(principal.claims.get("iss") or "").strip().rstrip("/") or None
    raw_oid = str(principal.claims.get("oid") or "").strip() or None
    is_entra = bool(issuer and "login.microsoftonline.com" in issuer.lower())
    entra_oid = raw_oid if is_entra else None
    entra_tid = (str(principal.claims.get("tid") or "").strip() or extract_entra_tenant_id(issuer)) if is_entra else None
    if issuer:
        resolved_alias = None
        if entra_oid and entra_tid:
            try:
                from app.core.db import CentralSession
                with CentralSession() as c_db:
                    resolved_alias = resolve_entra_provider_alias(
                        c_db,
                        entra_tid,
                        issuer=issuer,
                        app_id=str(principal.claims.get("application_id") or "").strip() or None,
                    )
            except HTTPException:
                return None
            except Exception:
                return None
        try:
            user = find_correlated_user(
                db,
                subject=principal.subject,
                issuer=issuer,
                external_id=entra_oid,
                provider_alias=resolved_alias,
                tenant_id=entra_tid or principal.tenant_id,
            )
        except HTTPException:
            return None
    else:
        user = db.scalar(select(User).where(User.subject == principal.subject))
    if not user or user.status != "Active" or getattr(user, "deleted_in_source", False) or getattr(user, "access_revoked", False):
        return None
    return user


def get_actor_authority(db, principal: Principal) -> dict:
    """Return the caller's effective administrative authority independent of scope hierarchy depth."""
    from datetime import datetime, timezone
    from sqlalchemy import select
    from app.models.tenant import (
        Group,
        GroupRoleMapping,
        GroupRoleScopeAssignment,
        Permission,
        Policy,
        Role,
        RolePermission,
        RolePolicy,
        RoleScopeAssignment,
        Scope,
        ScopeInstance,
        UserGroup,
        UserRole,
    )

    if principal.platform_admin:
        return {
            "isPlatformAdmin": True,
            "permissions": set(),
            "capabilities": set(),
            "roleIds": set(),
            "hasGlobalScope": True,
            "allowedScopeInstanceIds": None,
        }

    user = _resolve_actor_user_in_tenant(db, principal)
    if not user:
        return {
            "isPlatformAdmin": False,
            "permissions": set(),
            "capabilities": set(),
            "roleIds": set(),
            "hasGlobalScope": False,
            "allowedScopeInstanceIds": set(),
        }

    now = datetime.now(timezone.utc)
    # Exclude inactive, paused, and deleted-in-source groups from delegated authority.
    group_ids = set(
        db.scalars(
            select(UserGroup.group_id)
            .join(Group, Group.id == UserGroup.group_id)
            .where(
                UserGroup.user_id == user.id,
                Group.status == "Active",
                Group.deleted_in_source.is_(False),
            )
        )
    )
    role_ids: set[str] = set()
    global_role_ids: set[str] = set()
    scoped_role_instances: list[tuple[str, str]] = []
    for row in db.scalars(select(UserRole).where(UserRole.user_id == user.id)).all():
        if _is_assignment_active(row, now):
            role_ids.add(row.role_id)
            global_role_ids.add(row.role_id)
    for row in db.scalars(select(RoleScopeAssignment).where(RoleScopeAssignment.user_id == user.id)).all():
        if _is_assignment_active(row, now):
            role_ids.add(row.role_id)
            scoped_role_instances.append((row.role_id, row.scope_instance_id))
    if group_ids:
        for row in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.group_id.in_(group_ids))).all():
            if _is_assignment_active(row, now):
                role_ids.add(row.role_id)
                global_role_ids.add(row.role_id)
        for row in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.group_id.in_(group_ids))).all():
            if _is_assignment_active(row, now):
                role_ids.add(row.role_id)
                scoped_role_instances.append((row.role_id, row.scope_instance_id))

    if not role_ids:
        return {
            "isPlatformAdmin": False,
            "permissions": set(),
            "capabilities": set(),
            "roleIds": set(),
            "hasGlobalScope": False,
            "allowedScopeInstanceIds": set(),
        }

    active_role_ids = set(db.scalars(select(Role.id).where(Role.id.in_(role_ids), Role.status == "Active")).all())
    if not active_role_ids:
        return {
            "isPlatformAdmin": False,
            "permissions": set(),
            "capabilities": set(),
            "roleIds": set(),
            "hasGlobalScope": False,
            "allowedScopeInstanceIds": set(),
        }

    # Compute global/scoped authority strictly from ACTIVE roles so inactive global grants never leak scope.
    has_global_scope = bool(global_role_ids & active_role_ids)
    root_scope_instance_ids = {sid for rid, sid in scoped_role_instances if rid in active_role_ids}

    # Expand scope instances downward through inheriting child instances (cycle-safe).
    all_instances = db.scalars(select(ScopeInstance)).all()
    scopes_by_id = {s.id: s for s in db.scalars(select(Scope)).all()}
    children_by_parent: dict[str, list[ScopeInstance]] = {}
    for inst in all_instances:
        if inst.parent_id:
            children_by_parent.setdefault(inst.parent_id, []).append(inst)

    def _expand_subtree(root_id: str) -> set[str]:
        expanded = {root_id}
        stack = [root_id]
        while stack:
            cur_id = stack.pop()
            for child in children_by_parent.get(cur_id, []):
                if child.id in expanded or not child.inherit_from_parent:
                    continue
                child_scope = scopes_by_id.get(child.scope_id)
                if child_scope and not child_scope.inherit_permissions:
                    continue
                expanded.add(child.id)
                stack.append(child.id)
        return expanded

    role_perm_ids_map: dict[str, set[str]] = {}
    all_perm_ids: set[str] = set()
    for rp in db.scalars(select(RolePermission).where(RolePermission.role_id.in_(active_role_ids))).all():
        role_perm_ids_map.setdefault(rp.role_id, set()).add(rp.permission_id)
        all_perm_ids.add(rp.permission_id)
    perm_name_by_id = (
        {p.id: p.name for p in db.scalars(select(Permission).where(Permission.id.in_(all_perm_ids), Permission.status == "Active")).all()}
        if all_perm_ids else {}
    )

    role_pol_ids_map: dict[str, set[str]] = {}
    all_pol_ids: set[str] = set()
    for rp in db.scalars(select(RolePolicy).where(RolePolicy.role_id.in_(active_role_ids))).all():
        role_pol_ids_map.setdefault(rp.role_id, set()).add(rp.policy_id)
        all_pol_ids.add(rp.policy_id)
    pol_by_id = (
        {pol.id: pol for pol in db.scalars(select(Policy).where(Policy.id.in_(all_pol_ids), Policy.status == "Active")).all()}
        if all_pol_ids else {}
    )

    def _role_bundle(rid: str) -> tuple[set[str], set[str], set[str]]:
        r_perms = {perm_name_by_id[pid] for pid in role_perm_ids_map.get(rid, set()) if pid in perm_name_by_id}
        allow_caps: set[str] = set()
        deny_caps: set[str] = set()
        for pol_id in role_pol_ids_map.get(rid, set()):
            pol = pol_by_id.get(pol_id)
            if not pol:
                continue
            for cap in (pol.oauth_scopes or []):
                if pol.effect == "Deny":
                    deny_caps.add(str(cap))
                elif pol.effect == "Allow":
                    allow_caps.add(str(cap))
        return r_perms, allow_caps, deny_caps

    # Compute per-grant authority contexts so rights from different scopes are NEVER combined across orgs.
    grants: list[dict] = []
    for rid in (global_role_ids & active_role_ids):
        r_perms, allow_caps, deny_caps = _role_bundle(rid)
        grants.append({
            "roleId": rid,
            "isGlobal": True,
            "rootScopeInstanceId": None,
            "scopeInstanceIds": None,
            "permissions": r_perms,
            "allowCapabilities": allow_caps,
            "denyCapabilities": deny_caps,
        })
    expanded_cache: dict[str, set[str]] = {}
    for rid, sid in scoped_role_instances:
        if rid not in active_role_ids:
            continue
        if sid not in expanded_cache:
            expanded_cache[sid] = _expand_subtree(sid)
        r_perms, allow_caps, deny_caps = _role_bundle(rid)
        grants.append({
            "roleId": rid,
            "isGlobal": False,
            "rootScopeInstanceId": sid,
            "scopeInstanceIds": expanded_cache[sid],
            "permissions": r_perms,
            "allowCapabilities": allow_caps,
            "denyCapabilities": deny_caps,
        })

    # Compute global/scoped authority strictly from ACTIVE roles so inactive global grants never leak scope.
    has_global_scope = bool(global_role_ids & active_role_ids)
    allowed_scope_ids: set[str] | None = None
    if not has_global_scope:
        allowed_scope_ids = set()
        for g in grants:
            if g["scopeInstanceIds"]:
                allowed_scope_ids.update(g["scopeInstanceIds"])

    perms = set().union(*(g["permissions"] for g in grants)) if grants else set()
    capabilities = set().union(*(g["allowCapabilities"] for g in grants)) if grants else set()
    denied_caps = set().union(*(g["denyCapabilities"] for g in grants)) if grants else set()
    # Explicit Deny overrides Allow.
    capabilities -= denied_caps
    return {
        "isPlatformAdmin": False,
        "permissions": perms,
        "capabilities": capabilities,
        "roleIds": active_role_ids,
        "hasGlobalScope": has_global_scope,
        "allowedScopeInstanceIds": allowed_scope_ids,
        "grants": grants,
    }


def get_actor_authority_for_scope(db, principal: Principal, target_scope_instance_id: str | None) -> dict:
    """Compute effective permissions & capabilities strictly from active grants covering target_scope_instance_id.

    Global grants cover every target (including global/None). A scoped grant covers only its own
    instance and inheriting descendants. Rights granted in org A are never merged into org B or global.
    """
    auth = get_actor_authority(db, principal)
    if auth["isPlatformAdmin"]:
        return {
            "isPlatformAdmin": True,
            "coversTarget": True,
            "permissions": set(),
            "capabilities": set(),
            "roleIds": set(),
        }
    grants = auth.get("grants") or []
    matching: list[dict] = []
    for g in grants:
        if g["isGlobal"]:
            matching.append(g)
        elif target_scope_instance_id is not None and g["scopeInstanceIds"] and target_scope_instance_id in g["scopeInstanceIds"]:
            matching.append(g)
    if not matching:
        return {
            "isPlatformAdmin": False,
            "coversTarget": False,
            "permissions": set(),
            "capabilities": set(),
            "roleIds": set(),
            "grants": [],
        }
    perms = set().union(*(g["permissions"] for g in matching))
    allow_caps = set().union(*(g["allowCapabilities"] for g in matching))
    deny_caps = set().union(*(g["denyCapabilities"] for g in matching))
    return {
        "isPlatformAdmin": False,
        "coversTarget": True,
        "permissions": perms,
        "capabilities": allow_caps - deny_caps,
        "roleIds": {g["roleId"] for g in matching},
        "grants": matching,
        "deniedCapabilities": deny_caps,
    }


def assert_actor_authority(
    db,
    principal: Principal,
    *,
    required_capabilities: set[str] | tuple[str, ...] | list[str] | str | None = None,
    required_permissions: set[str] | tuple[str, ...] | list[str] | None = None,
    target_scope_instance_id: str | None = None,
    target_role=None,
    operation: str = "modify",
    require_all_capabilities: bool = False,
) -> dict:
    """Single shared boundary check evaluating capability, permissions, role, and target scope
    TOGETHER against the same authorized assignment (grant) — preventing cross-org and cross-role
    privilege combination."""
    if principal.platform_admin:
        return {"isPlatformAdmin": True, "coversTarget": True, "permissions": set(), "capabilities": set(), "roleIds": set(), "grants": []}

    auth = get_actor_authority_for_scope(db, principal, target_scope_instance_id)
    if not auth["coversTarget"]:
        if target_scope_instance_id is None:
            raise HTTPException(status_code=403, detail=f"Delegated administrator cannot {operation} global assignments or definitions")
        raise HTTPException(status_code=403, detail=f"Cannot {operation} outside your authorized scope boundary")

    req_caps = (
        {required_capabilities}
        if isinstance(required_capabilities, str)
        else ({c for c in required_capabilities if c} if required_capabilities else set())
    )
    req_perms = {str(p) for p in required_permissions if p} if required_permissions else set()

    role_perms: set[str] = set()
    role_caps: set[str] = set()
    if target_role is not None:
        from sqlalchemy import select
        from app.models.tenant import Permission, Policy, RolePermission, RolePolicy

        if str(getattr(target_role, "type", "") or "").strip().lower() in {"system", "built-in"}:
            raise HTTPException(status_code=403, detail="System roles cannot be modified or assigned by delegated administrators")
        perm_ids = set(db.scalars(select(RolePermission.permission_id).where(RolePermission.role_id == target_role.id)).all())
        role_perms = set(db.scalars(select(Permission.name).where(Permission.id.in_(perm_ids), Permission.status == "Active")).all()) if perm_ids else set()
        linked_pol_ids = set(db.scalars(select(RolePolicy.policy_id).where(RolePolicy.role_id == target_role.id)).all())
        if linked_pol_ids:
            for pol in db.scalars(select(Policy).where(Policy.id.in_(linked_pol_ids), Policy.status == "Active", Policy.effect == "Allow")).all():
                role_caps.update(str(c) for c in (pol.oauth_scopes or []))

    needed_perms = req_perms | role_perms
    denied_caps = auth.get("deniedCapabilities") or set()
    grants = auth.get("grants") or []

    # Deny-overrides on requested capabilities in this scope
    if req_caps and require_all_capabilities and (req_caps & denied_caps):
        raise HTTPException(
            status_code=403,
            detail=f"Denied delegated capability {', '.join(sorted(req_caps & denied_caps))} within the target scope",
        )

    def _grant_satisfies(g: dict) -> bool:
        eff_caps = g["allowCapabilities"] - denied_caps
        if req_caps:
            ok_caps = req_caps.issubset(eff_caps) if require_all_capabilities else bool(eff_caps & req_caps)
            if not ok_caps:
                return False
        if needed_perms and not needed_perms.issubset(g["permissions"]):
            return False
        if role_caps and not role_caps.issubset(eff_caps):
            return False
        return True

    if not any(_grant_satisfies(g) for g in grants):
        if req_caps and not (auth["capabilities"] & req_caps if not require_all_capabilities else req_caps.issubset(auth["capabilities"])):
            raise HTTPException(
                status_code=403,
                detail=f"Requires delegated capability {', '.join(sorted(req_caps))} within the target scope",
            )
        if needed_perms:
            raise HTTPException(
                status_code=403,
                detail=f"Cannot {operation} with permissions exceeding a single authorized assignment in the target scope",
            )
        if role_caps:
            raise HTTPException(
                status_code=403,
                detail=f"Cannot {operation} a role with administrative capabilities exceeding your own in the target scope",
            )
        raise HTTPException(status_code=403, detail=f"Not authorized to {operation} within the target scope")
    return auth


def assert_actor_can_manage_user(
    db,
    principal: Principal,
    target_user_id: str,
    *,
    required_capability: str = "users:revoke",
    operation: str = "revoke",
) -> None:
    """Verify actor holds required_capability covering EVERY scope where target_user has active assignments."""
    if principal.platform_admin:
        return
    from datetime import datetime, timezone
    from sqlalchemy import select
    from app.models.tenant import Group, GroupRoleMapping, GroupRoleScopeAssignment, RoleScopeAssignment, UserGroup, UserRole

    now = datetime.now(timezone.utc)
    has_global_grant = any(_is_assignment_active(r, now) for r in db.scalars(select(UserRole).where(UserRole.user_id == target_user_id)).all())
    scoped_ids: set[str] = {
        r.scope_instance_id
        for r in db.scalars(select(RoleScopeAssignment).where(RoleScopeAssignment.user_id == target_user_id)).all()
        if _is_assignment_active(r, now) and r.scope_instance_id
    }
    gids = set(
        db.scalars(
            select(UserGroup.group_id)
            .join(Group, Group.id == UserGroup.group_id)
            .where(UserGroup.user_id == target_user_id, Group.status == "Active", Group.deleted_in_source.is_(False))
        )
    )
    if gids:
        if any(_is_assignment_active(r, now) for r in db.scalars(select(GroupRoleMapping).where(GroupRoleMapping.group_id.in_(gids))).all()):
            has_global_grant = True
        scoped_ids.update(
            r.scope_instance_id
            for r in db.scalars(select(GroupRoleScopeAssignment).where(GroupRoleScopeAssignment.group_id.in_(gids))).all()
            if _is_assignment_active(r, now) and r.scope_instance_id
        )
    if has_global_grant or not scoped_ids:
        assert_actor_authority(db, principal, required_capabilities=required_capability, target_scope_instance_id=None, operation=operation)
        return
    for sid in scoped_ids:
        assert_actor_authority(db, principal, required_capabilities=required_capability, target_scope_instance_id=sid, operation=operation)


def extract_verified_oauth_scopes(claims: dict | None) -> set[str]:
    """Extract OAuth scopes strictly from verified JWT claims (scope / scp)."""
    if not claims:
        return set()
    scopes: set[str] = set()
    for key in ("scope", "scp"):
        raw = claims.get(key)
        if not raw:
            continue
        if isinstance(raw, str):
            scopes.update(s.strip() for s in raw.replace(",", " ").split() if s.strip())
        elif isinstance(raw, (list, tuple, set)):
            scopes.update(str(s).strip() for s in raw if str(s).strip())
    return scopes


def _is_platform_admin_in_db(subject: str, issuer: str | None = None) -> bool:
    from sqlalchemy import select
    from app.core.db import CentralSession
    from app.models.central import PlatformRole, PlatformRoleAssignment, PlatformUser

    norm_subject = str(subject or "").strip()
    norm_issuer = str(issuer or "").strip().rstrip("/")
    if not norm_subject or not norm_issuer or norm_issuer == "nexyom-access":
        # Provider-bound check: NEVER grant platform admin from subject alone or internal delegated tokens.
        return False

    with CentralSession() as db:
        permitted = db.scalar(
            select(PlatformRoleAssignment.id)
            .join(PlatformUser, PlatformRoleAssignment.user_id == PlatformUser.id)
            .join(PlatformRole, PlatformRoleAssignment.role_id == PlatformRole.id)
            .where(
                PlatformUser.subject == norm_subject,
                PlatformUser.issuer == norm_issuer,
                PlatformUser.active.is_(True),
                PlatformRole.name == get_settings().bootstrap_admin_role,
                PlatformRole.status == "Active",
            )
        )
    return bool(permitted)


def require_admin(principal: Principal = Depends(current_principal)) -> Principal:
    if principal.claims.get("iss") == "nexyom-access" or principal.claims.get("token_use") in {"service-account-token", "exchanged-access-token"}:
        raise HTTPException(status_code=403, detail="Internal delegated tokens cannot acquire platform administrator privileges")
    if not principal.platform_admin:
        if not _is_platform_admin_in_db(principal.subject, principal.claims.get("iss")):
            raise HTTPException(status_code=403, detail="Platform administrator role required")
        return replace(principal, platform_admin=True)
    return principal


def extract_verified_identity(principal: Principal, central=None, app_id: str | None = None) -> tuple[str | None, str | None, str | None, str | None]:
    """Return canonical (verified_issuer, verified_external_id, verified_tenant_id, verified_provider_alias).

    For internally signed exchanged-access tokens, unwraps the preserved original identity claims
    so every decision/cache/effective-permission path resolves the exact same directory/OIDC user record.
    """
    from app.services.identity_correlation import extract_entra_tenant_id, resolve_entra_provider_alias

    claims = principal.claims or {}
    if claims.get("iss") == "nexyom-access" and claims.get("token_use") == "exchanged-access-token":
        origin_iss = str(claims.get("origin_iss") or "").strip().rstrip("/") or None
        is_entra = bool(origin_iss and "login.microsoftonline.com" in origin_iss.lower())
        origin_ext = str(claims.get("origin_external_id") or "").strip() or None
        origin_tid = (
            str(claims.get("origin_tenant_id") or claims.get("tenant_id") or "").strip()
            or (extract_entra_tenant_id(origin_iss) if is_entra else None)
            or principal.tenant_id
        )
        origin_alias = str(claims.get("origin_provider_alias") or "").strip() or None
        if not origin_alias and is_entra and origin_ext and central is not None:
            origin_alias = resolve_entra_provider_alias(central, origin_tid, issuer=origin_iss, app_id=app_id)
        return origin_iss, origin_ext, origin_tid, origin_alias

    verified_issuer = str(claims.get("iss") or "").strip().rstrip("/") or None
    is_entra = bool(verified_issuer and "login.microsoftonline.com" in verified_issuer.lower())
    verified_oid = str(claims.get("oid") or "").strip() or None if is_entra else None
    verified_tid = (
        str(claims.get("tid") or "").strip() or extract_entra_tenant_id(verified_issuer)
    ) if is_entra else principal.tenant_id
    verified_alias = None
    if verified_oid and central is not None:
        verified_alias = resolve_entra_provider_alias(central, verified_tid, issuer=verified_issuer, app_id=app_id)
    return verified_issuer, verified_oid, verified_tid, verified_alias


def _token_audiences(principal: Principal) -> set[str]:
    raw_aud = principal.claims.get("aud")
    if isinstance(raw_aud, str):
        return {raw_aud.strip()} if raw_aud.strip() else set()
    if isinstance(raw_aud, (list, tuple, set)):
        return {str(a).strip() for a in raw_aud if str(a).strip()}
    return set()


def _matches_app_oidc_binding(app, principal: Principal, *, require_binding: bool = True) -> bool:
    """Verify issuer, audience, and clientId claims against trusted server-side application auth_config."""
    cfg = getattr(app, "auth_config", None) or {}
    app_iss = str(cfg.get("jwtIssuer") or "").strip().rstrip("/")
    app_aud = str(cfg.get("jwtAudience") or "").strip()
    app_client = str(cfg.get("clientId") or "").strip()
    token_iss = str(principal.claims.get("iss") or "").strip().rstrip("/")
    token_auds = _token_audiences(principal)
    token_client = str(principal.client_id or principal.claims.get("azp") or principal.claims.get("client_id") or "").strip()

    if require_binding and (not app_iss or not app_aud or not app_client or not token_iss or not token_auds or not token_client):
        return False
    if app_iss and token_iss != app_iss:
        return False
    if app_aud and app_aud not in token_auds:
        return False
    if app_client and token_client != app_client:
        return False
    return True


def _resolve_token_bound_app_id(principal: Principal, central=None) -> str | None:
    """Resolve the single application bound to a token via application_id claim OR strict issuer+audience+clientId."""
    token_app = str(principal.claims.get("application_id") or "").strip()
    if token_app:
        return token_app
    token_client = str(principal.client_id or principal.claims.get("azp") or principal.claims.get("client_id") or "").strip()
    token_iss = str(principal.claims.get("iss") or "").strip().rstrip("/")
    # Never accept client_id alone as proof of application identity.
    if not token_client or not token_iss:
        return None
    from sqlalchemy import select
    from app.models.central import Application

    def _lookup(db) -> str | None:
        apps = db.scalars(select(Application).where(Application.status.in_(["Active", "Draft"]))).all()
        matches = [app.id for app in apps if _matches_app_oidc_binding(app, principal, require_binding=True)]
        # Reject ambiguous mappings (0 or >1 matching apps).
        if len(matches) == 1:
            return matches[0]
        return None

    if central is not None:
        return _lookup(central)
    try:
        from app.core.db import CentralSession
        with CentralSession() as db:
            return _lookup(db)
    except Exception:
        return None


def enforce_capability(
    request,
    principal: Principal,
    capabilities: tuple[str, ...] | set[str],
    *,
    explicit_app_id: str | None = None,
    central=None,
) -> Principal:
    """Authorize platform admins OR delegated roles holding at least one specified capability
    strictly within the REQUEST's target application workspace (never silently falling back to primary)."""
    required = {c for c in capabilities if c}
    if principal.platform_admin:
        return principal
    if _is_platform_admin_in_db(principal.subject, principal.claims.get("iss")):
        return replace(principal, platform_admin=True)
    from app.services.tenants import resolve_request_app_id, tenant_db

    path_app = explicit_app_id
    if not path_app and request is not None and getattr(request, "path_params", None):
        path_app = request.path_params.get("app_id") or request.path_params.get("appId")

    def _check(c_db):
        target_app = resolve_request_app_id(
            request,
            c_db,
            explicit_app_id=str(path_app).strip() if path_app else None,
            actor_subject=principal.subject,
            allow_primary_fallback=get_settings().single_application_mode,
        )
        require_tenant_access(target_app, principal, central=c_db)
        with tenant_db(target_app, c_db) as db:
            return get_actor_authority(db, principal)

    if central is not None:
        auth = _check(central)
    else:
        from app.core.db import CentralSession
        with CentralSession() as c_db:
            auth = _check(c_db)
    if not (auth["capabilities"] & required):
        raise HTTPException(
            status_code=403,
            detail=f"Requires platform admin or delegated capability: {', '.join(sorted(required))}",
        )
    return principal


def require_capability(*capabilities: str):
    """FastAPI dependency wrapper around enforce_capability."""
    from fastapi import Request

    def _dependency(request: Request, principal: Principal = Depends(current_principal)) -> Principal:
        return enforce_capability(request, principal, capabilities)

    return _dependency


def require_tenant_access(app_id: str, principal: Principal, central=None) -> None:
    if principal.platform_admin:
        return
    token_app = str(principal.claims.get("application_id") or "").strip()
    # Internally signed Nexyom tokens follow the internal verification contract (never external OIDC binding).
    if principal.claims.get("iss") == "nexyom-access":
        tok_use = principal.claims.get("token_use")
        if tok_use not in {"service-account-token", "exchanged-access-token"}:
            raise HTTPException(status_code=403, detail="Unsupported internal token type")
        if not token_app or token_app != app_id:
            raise HTTPException(status_code=403, detail="Application boundary violation")
        if tok_use == "exchanged-access-token":
            origin_iss = str(principal.claims.get("origin_iss") or "").strip().rstrip("/")
            if origin_iss:
                from app.models.central import Application
                def _verify_origin(c_db) -> None:
                    app_row = c_db.get(Application, app_id) if hasattr(c_db, "get") else None
                    if not app_row:
                        raise HTTPException(status_code=403, detail="Application not found for token binding verification")
                    # Ensure original identity's issuer matches app's configured issuer when app configures one.
                    cfg = getattr(app_row, "auth_config", None) or {}
                    app_iss = str(cfg.get("jwtIssuer") or "").strip().rstrip("/")
                    if app_iss and origin_iss != app_iss:
                        raise HTTPException(status_code=403, detail="Exchanged token origin issuer does not match application binding")
                if central is not None and hasattr(central, "get"):
                    _verify_origin(central)
                elif central is None:
                    try:
                        from app.core.db import CentralSession
                        with CentralSession() as c_db:
                            _verify_origin(c_db)
                    except HTTPException:
                        raise
                    except Exception as exc:
                        raise HTTPException(status_code=403, detail="Unable to verify exchanged token origin binding") from exc
        return

    if token_app:
        if token_app != app_id:
            raise HTTPException(status_code=403, detail="Application boundary violation")
        # Never bypass server-side OIDC issuer/audience/client binding when central session is absent.
        from app.models.central import Application

        def _verify_with_session(c_db) -> None:
            app_row = c_db.get(Application, app_id) if hasattr(c_db, "get") else None
            if not app_row:
                raise HTTPException(status_code=403, detail="Application not found for token binding verification")
            if not _matches_app_oidc_binding(app_row, principal, require_binding=True):
                raise HTTPException(status_code=403, detail="Token issuer, audience, or client does not match application binding")

        if central is not None:
            _verify_with_session(central)
            return
        try:
            from app.core.db import CentralSession
            with CentralSession() as c_db:
                _verify_with_session(c_db)
            return
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=403, detail="Unable to verify application token binding") from exc
    if get_settings().single_application_mode and app_id in {"default", "primary", "global"}:
        return
    # Standard OIDC providers without proprietary application_id claim: verify strict server-side issuer+audience+clientId binding.
    bound_app = _resolve_token_bound_app_id(principal, central=central)
    if bound_app and bound_app == app_id:
        return
    raise HTTPException(status_code=403, detail="Application boundary violation")


_AES256_PREFIX = "v2:aes256gcm:"


def cipher() -> Fernet:
    settings = get_settings()
    if not settings.fernet_key or (
        settings.environment == "production" and settings.fernet_key == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    ):
        raise RuntimeError("A unique FERNET_KEY is required")
    return Fernet(settings.fernet_key.encode())


def _aes256_key() -> bytes:
    settings = get_settings()
    if not settings.fernet_key or (
        settings.environment == "production" and settings.fernet_key == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    ):
        raise RuntimeError("A unique FERNET_KEY is required")
    return hashlib.sha256(f"nexyom-aes256gcm-v2:{settings.fernet_key}".encode("utf-8")).digest()


def encrypt(value: str) -> str:
    """Encrypt secrets with AES-256-GCM authenticated encryption (reversible for outbound auth)."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(_aes256_key()).encrypt(nonce, value.encode("utf-8"), None)
    return _AES256_PREFIX + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt(value: str) -> str:
    """Decrypt AES-256-GCM ciphertexts, staying backward-compatible with legacy Fernet values."""
    if value.startswith(_AES256_PREFIX):
        try:
            raw = base64.urlsafe_b64decode(value[len(_AES256_PREFIX):].encode("ascii"))
            nonce, ciphertext = raw[:12], raw[12:]
            return AESGCM(_aes256_key()).decrypt(nonce, ciphertext, None).decode("utf-8")
        except Exception as exc:
            raise RuntimeError("Encrypted configuration could not be decrypted") from exc
    try:
        return cipher().decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("Encrypted configuration could not be decrypted") from exc
