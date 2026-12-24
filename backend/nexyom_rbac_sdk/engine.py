"""Self-contained Embedded RBAC Engine running directly against the host app's database."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fnmatch
import re
import threading
import time
from typing import Any

from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from nexyom_rbac_sdk.config import RBACConfig
from nexyom_rbac_sdk.models import (
    Action,
    AuditEvent,
    AuthorizationDecision,
    ExternalAccessGrant,
    Group,
    GroupRoleMapping,
    GroupRoleScopeAssignment,
    Permission,
    Policy,
    RBAC_SCHEMA,
    RBACBase,
    Resource,
    ResourceAction,
    ResourceEndpoint,
    ResourceScopeAction,
    Role,
    RolePermission,
    RolePolicy,
    RoleScope,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    ScopeType,
    User,
    UserGroup,
    UserRole,
)
from nexyom_rbac_sdk.security import JWTVerifier


_AUTH_PATH_RE = re.compile(r"/(?:auth|authentication)(?:/|$)", re.IGNORECASE)
_SAFE_SCHEMA_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,62}$")


@dataclass
class DecisionResult:
    decision: str  # "ALLOW" | "DENY"
    reason: str
    matched_policy: str
    policy_id: str | None = None
    cache_hit: bool = False
    trace: list[str] | None = None


def normalize_path(raw: str) -> str:
    cleaned = str(raw or "/").strip().split("?", 1)[0].split("#", 1)[0]
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    cleaned = re.sub(r"/{2,}", "/", cleaned)
    if len(cleaned) > 1 and cleaned.endswith("/"):
        cleaned = cleaned.rstrip("/")
    return cleaned[:500]


def infer_resource(path: str) -> str | None:
    cleaned = normalize_path(path)
    if _AUTH_PATH_RE.search(cleaned) or cleaned in {"/", "/health", "/health/live", "/health/ready", "/api/health"}:
        return None
    segments = [s for s in cleaned.split("/") if s and not s.startswith("{")]
    while segments and re.match(r"^(api|v\d+)$", segments[0], re.IGNORECASE):
        segments.pop(0)
    return segments[0].lower() if segments else None


def compute_depths(rows: list) -> dict[str, int]:
    """Compute 1-indexed hierarchy depth (root=1, child=2, grandchild=3, ...) with cycle protection."""
    by_id = {r.id: r for r in rows}
    memo: dict[str, int] = {}

    def depth(node_id: str, seen: set[str]) -> int:
        if node_id in memo:
            return memo[node_id]
        if node_id in seen:
            return 1
        node = by_id.get(node_id)
        if not node or not node.parent_id or node.parent_id not in by_id:
            memo[node_id] = 1
            return 1
        d = 1 + depth(node.parent_id, seen | {node_id})
        memo[node_id] = d
        return d

    for row in rows:
        depth(row.id, set())
    return memo


def is_system_locked(kind: str | None) -> bool:
    return str(kind or "").strip().lower() in {"system", "built-in"}


class _VersionedTTLCache:
    """Thread-safe in-process TTL cache with atomic version bump invalidation (no Redis required)."""

    def __init__(self, ttl_seconds: int = 30):
        self.ttl = max(0, ttl_seconds)
        self._lock = threading.Lock()
        self._version = 1
        self._data: dict[tuple, tuple[float, DecisionResult]] = {}

    def get(self, key: tuple) -> DecisionResult | None:
        if self.ttl <= 0:
            return None
        with self._lock:
            entry = self._data.get((self._version, *key))
            if not entry:
                return None
            expires_at, val = entry
            if time.monotonic() >= expires_at:
                self._data.pop((self._version, *key), None)
                return None
            return DecisionResult(
                decision=val.decision,
                reason=val.reason,
                matched_policy=val.matched_policy,
                policy_id=val.policy_id,
                cache_hit=True,
                trace=val.trace,
            )

    def set(self, key: tuple, value: DecisionResult) -> None:
        if self.ttl <= 0:
            return
        with self._lock:
            self._data[(self._version, *key)] = (time.monotonic() + self.ttl, value)

    def invalidate(self) -> None:
        with self._lock:
            self._version += 1
            self._data.clear()


class EmbeddedRBAC:
    """Drop-in, self-contained RBAC engine running directly inside any FastAPI app."""

    def __init__(self, config: RBACConfig):
        self.config = config
        if not _SAFE_SCHEMA_RE.match(config.schema):
            raise ValueError(f"Invalid PostgreSQL schema name: {config.schema!r}")
        self.is_sqlite = config.database_url.startswith("sqlite")
        exec_opts = {"schema_translate_map": {RBAC_SCHEMA: None if self.is_sqlite else config.schema}}
        connect_args = {"check_same_thread": False} if self.is_sqlite else {}
        self.engine = create_engine(config.database_url, pool_pre_ping=True, connect_args=connect_args, execution_options=exec_opts)
        self.SessionLocal = sessionmaker(self.engine, expire_on_commit=False)
        self.verifier = JWTVerifier(config)
        self.cache = _VersionedTTLCache(ttl_seconds=config.cache_ttl_seconds)

    def init_db(self) -> None:
        """Create the dedicated `rbac` schema (on PostgreSQL) and all RBAC tables safely."""
        with self.engine.begin() as conn:
            if not self.is_sqlite:
                conn.execute(text(f'CREATE SCHEMA IF NOT EXISTS "{self.config.schema}"'))
            RBACBase.metadata.create_all(bind=conn, checkfirst=True)

    @contextmanager
    def session(self):
        db = self.SessionLocal()
        try:
            yield db
        finally:
            db.close()

    def invalidate_cache(self) -> None:
        self.cache.invalidate()

    def attach(self, app: FastAPI, *, include_admin_api: bool = True, enable_middleware: bool = True, scope_resolver=None) -> None:
        """One-call integration attaching schema init, route discovery, middleware, and headless Admin API."""
        if self.config.auto_create_schema:
            self.init_db()
        if include_admin_api:
            from nexyom_rbac_sdk.router import create_rbac_router
            app.include_router(create_rbac_router(self, host_app=app), prefix=self.config.api_prefix)
        if enable_middleware:
            from nexyom_rbac_sdk.middleware import create_rbac_middleware
            app.add_middleware(create_rbac_middleware(self, scope_resolver=scope_resolver))
        if self.config.auto_discover_routes:
            self.discover_from_fastapi(app)

    def _ensure_link_and_permission(self, db: Session, resource_name: str, action_name: str) -> str:
        res = db.scalar(select(Resource).where(Resource.name == resource_name))
        if not res:
            res = Resource(name=resource_name, description=f"Auto-discovered resource: {resource_name}", status="Active")
            db.add(res)
            db.flush()
        act = db.scalar(select(Action).where(Action.name == action_name))
        if not act:
            act = Action(name=action_name, description=f"HTTP {action_name} action", status="Active")
            db.add(act)
            db.flush()
        link = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == res.id, ResourceAction.action_id == act.id))
        if not link:
            link = ResourceAction(resource_id=res.id, action_id=act.id)
            db.add(link)
            db.flush()
        perm_name = f"{resource_name}:{action_name}"
        if not db.scalar(select(Permission).where(Permission.name == perm_name)):
            db.add(Permission(name=perm_name, resource_action_id=link.id, description=f"Allows {action_name} on {resource_name}", status="Active"))
            db.flush()
        return link.id

    def discover_from_fastapi(self, app: FastAPI) -> dict[str, int]:
        """Inspect host FastAPI routes directly and auto-map GET=read, POST/PUT/PATCH/DELETE=write."""
        admin_prefix = self.config.api_prefix.rstrip("/")
        discovered = created = mapped = 0
        with self.session() as db:
            for route in app.routes:
                if not isinstance(route, APIRoute):
                    continue
                path = normalize_path(route.path)
                if path.startswith(admin_prefix) or path in self.config.exempt_paths:
                    continue
                if _AUTH_PATH_RE.search(path):
                    continue
                res_name = infer_resource(path)
                if not res_name:
                    continue
                for method in (route.methods or ()):
                    verb = method.upper()
                    if verb not in self.config.method_action_map:
                        continue
                    discovered += 1
                    act_name = self.config.method_action_map[verb]
                    link_id = self._ensure_link_and_permission(db, res_name, act_name)
                    mapped += 1
                    existing = db.scalar(select(ResourceEndpoint).where(ResourceEndpoint.method == verb, ResourceEndpoint.path == path))
                    if not existing:
                        db.add(ResourceEndpoint(
                            method=verb,
                            path=path,
                            operation=(route.summary or route.name or f"{verb} {path}")[:180],
                            resource_action_id=link_id,
                            source="fastapi-auto",
                        ))
                        created += 1
                    elif not existing.resource_action_id:
                        existing.resource_action_id = link_id
            db.commit()
        self.invalidate_cache()
        return {"discovered": discovered, "created": created, "mapped": mapped}

    def _scope_ancestors(self, db: Session, scope_value: str) -> tuple[set[str], ScopeInstance | None]:
        if not scope_value:
            return set(), None
        inst = db.scalar(select(ScopeInstance).where(ScopeInstance.value == scope_value))
        if not inst:
            return set(), None
        ids = {inst.id}
        curr = inst
        visited = {inst.id}
        while curr.parent_id and curr.inherit_from_parent and curr.parent_id not in visited:
            visited.add(curr.parent_id)
            sc = db.get(Scope, curr.scope_id)
            if sc and not sc.inherit_permissions:
                break
            parent = db.get(ScopeInstance, curr.parent_id)
            if not parent:
                break
            ids.add(parent.id)
            curr = parent
        return ids, inst

    def evaluate(
        self,
        db: Session,
        principal: str,
        resource_name: str,
        action_name: str,
        scope: str = "",
        context: dict[str, Any] | None = None,
    ) -> DecisionResult:
        """Default-deny RBAC/ABAC evaluation with hierarchy inheritance, M2M role-policies, and Deny-overrides."""
        ctx = context or {}
        cache_key = (principal, resource_name, action_name, scope)
        if not ctx:
            cached = self.cache.get(cache_key)
            if cached:
                return cached

        trace = [f"Principal: {principal}", f"Request: {resource_name}:{action_name}", f"Scope: {scope or 'global'}"]
        user = db.scalar(select(User).where((User.subject == principal) | (User.email == principal) | (User.id == principal)))
        if not user or user.status != "Active" or user.access_revoked:
            return DecisionResult("DENY", "User not found, inactive, or revoked", "Default deny", trace=trace + ["User denied"])

        resource = db.scalar(select(Resource).where(Resource.name == resource_name, Resource.status == "Active"))
        action = db.scalar(select(Action).where(Action.name == action_name, Action.status == "Active"))
        if not resource or not action:
            return DecisionResult("DENY", "Resource or action is not active", "Default deny", trace=trace + ["Resource/action missing"])

        link = db.scalar(select(ResourceAction).where(ResourceAction.resource_id == resource.id, ResourceAction.action_id == action.id))
        if not link:
            return DecisionResult("DENY", "Action is not defined for this resource", "Default deny", trace=trace + ["No resource-action pair"])

        ancestors, scope_inst = self._scope_ancestors(db, scope)

        # Scope-level permission restrictions
        restricted_scopes = set(db.scalars(select(ResourceScopeAction.scope_id).where(ResourceScopeAction.resource_action_id == link.id)).all())
        if restricted_scopes:
            ok_scope = db.scalar(select(Scope.id).where(Scope.id.in_(restricted_scopes), Scope.name == scope))
            ok_inst = db.scalar(select(ScopeInstance.id).where(ScopeInstance.scope_id.in_(restricted_scopes), ScopeInstance.value == scope))
            if not ok_scope and not ok_inst:
                return DecisionResult("DENY", "Action is not permitted in this scope", "Scope boundary", trace=trace + ["Scope boundary mismatch"])

        group_ids = set(db.scalars(select(UserGroup.group_id).where(UserGroup.user_id == user.id)).all())
        direct_roles = set(db.scalars(select(UserRole.role_id).where(UserRole.user_id == user.id)).all())
        scoped_user_roles = set(db.scalars(select(RoleScopeAssignment.role_id).where(RoleScopeAssignment.user_id == user.id)).all())
        global_group_roles = set(db.scalars(select(GroupRoleMapping.role_id).where(GroupRoleMapping.group_id.in_(group_ids))).all()) if group_ids else set()
        scoped_group_roles = set(db.scalars(select(GroupRoleScopeAssignment.role_id).where(GroupRoleScopeAssignment.group_id.in_(group_ids))).all()) if group_ids else set()

        all_role_ids = direct_roles | scoped_user_roles | global_group_roles | scoped_group_roles
        active_role_ids = set(db.scalars(select(Role.id).where(Role.id.in_(all_role_ids), Role.status == "Active")).all()) if all_role_ids else set()

        # Policies (M2M role_policies + legacy role_id)
        rp_map: dict[str, set[str]] = {}
        for rp in db.scalars(select(RolePolicy)).all():
            rp_map.setdefault(rp.policy_id, set()).add(rp.role_id)

        provided_oauth_scopes = ctx.get("oauth_scopes") or []
        if isinstance(provided_oauth_scopes, str):
            provided_oauth_scopes = provided_oauth_scopes.replace(",", " ").split()
        provided_scope_set = {str(s).strip() for s in provided_oauth_scopes if str(s).strip()}

        matched_denies: list[Policy] = []
        matched_allows: list[Policy] = []
        for pol in db.scalars(select(Policy).where(Policy.status == "Active").order_by(Policy.priority.asc(), Policy.id.asc())).all():
            if pol.resource_id and pol.resource_id != resource.id:
                continue
            if pol.action_id and pol.action_id != action.id:
                continue
            if pol.subject_id and pol.subject_id not in {user.subject, user.id, user.email or ""}:
                continue
            target_roles = set(rp_map.get(pol.id, set()))
            if pol.role_id:
                target_roles.add(pol.role_id)
            if target_roles and not (target_roles & active_role_ids):
                continue
            if pol.group_id and pol.group_id not in group_ids:
                continue
            if pol.scope_instance_id and pol.scope_instance_id not in ancestors:
                continue
            if pol.scope_id and scope_inst and scope_inst.scope_id != pol.scope_id:
                continue
            if pol.oauth_scopes and not set(pol.oauth_scopes).issubset(provided_scope_set):
                continue
            if pol.unconditional:
                if pol.effect == "Deny":
                    matched_denies.append(pol)
                else:
                    matched_allows.append(pol)

        if matched_denies:
            top = matched_denies[0]
            res = DecisionResult("DENY", f"Denied by policy {top.name}", top.name, top.id, trace=trace + [f"DENY policy: {top.name}"])
            if not ctx:
                self.cache.set(cache_key, res)
            return res

        perm_ids = set(db.scalars(select(Permission.id).where(Permission.resource_action_id == link.id, Permission.status == "Active")).all())
        granted_roles = set(
            db.scalars(
                select(RolePermission.role_id)
                .join(Role, Role.id == RolePermission.role_id)
                .where(RolePermission.permission_id.in_(perm_ids), Role.status == "Active")
            ).all()
        ) if perm_ids else set()

        if granted_roles:
            rs_rows = db.scalars(select(RoleScope).where(RoleScope.role_id.in_(granted_roles))).all()
            if rs_rows:
                rs_map: dict[str, set[str]] = {}
                for rs in rs_rows:
                    rs_map.setdefault(rs.role_id, set()).add(rs.scope_id)
                req_sids: set[str] = set()
                if scope_inst:
                    req_sids.add(scope_inst.scope_id)
                if scope:
                    ds = db.scalar(select(Scope.id).where((Scope.name == scope) | (Scope.id == scope)))
                    if ds:
                        req_sids.add(ds)
                granted_roles = {rid for rid in granted_roles if not rs_map.get(rid) or (rs_map[rid] & req_sids)}

        has_grant = bool((direct_roles | global_group_roles) & granted_roles)
        if not has_grant and ancestors:
            su = scoped_user_roles & granted_roles
            sg = scoped_group_roles & granted_roles
            if su and db.scalar(select(RoleScopeAssignment.id).where(RoleScopeAssignment.user_id == user.id, RoleScopeAssignment.role_id.in_(su), RoleScopeAssignment.scope_instance_id.in_(ancestors))):
                has_grant = True
            elif sg and group_ids and db.scalar(select(GroupRoleScopeAssignment.id).where(GroupRoleScopeAssignment.group_id.in_(group_ids), GroupRoleScopeAssignment.role_id.in_(sg), GroupRoleScopeAssignment.scope_instance_id.in_(ancestors))):
                has_grant = True

        if has_grant:
            top_allow = matched_allows[0] if matched_allows else None
            res = DecisionResult("ALLOW", "Allowed by active role grant", top_allow.name if top_allow else "Role permission grant", top_allow.id if top_allow else None, trace=trace + ["Grant matched"])
        else:
            standalone = next((p for p in matched_allows if p.allow_without_role), None)
            if standalone:
                res = DecisionResult("ALLOW", f"Allowed by policy {standalone.name}", standalone.name, standalone.id, trace=trace + [f"Standalone ALLOW: {standalone.name}"])
            else:
                res = DecisionResult("DENY", "No assigned role grants this permission", "Default deny", trace=trace + ["Default deny"])

        if not ctx:
            self.cache.set(cache_key, res)
        return res

    def resolve_endpoint(self, db: Session, method: str, raw_path: str) -> tuple[Resource | None, Action | None]:
        verb = method.upper()
        path = normalize_path(raw_path)
        ep = db.scalar(select(ResourceEndpoint).where(ResourceEndpoint.method == verb, ResourceEndpoint.path == path))
        if not ep:
            req_segs = [s for s in path.split("/") if s]
            best_score = -1
            for row in db.scalars(select(ResourceEndpoint).where(ResourceEndpoint.method == verb)).all():
                tpl_segs = [s for s in normalize_path(row.path).split("/") if s]
                if len(tpl_segs) != len(req_segs):
                    continue
                score = 0
                ok = True
                for t, r in zip(tpl_segs, req_segs):
                    if t.startswith("{") and t.endswith("}"):
                        score += 1
                    elif t == r:
                        score += 3
                    else:
                        ok = False
                        break
                if ok and score > best_score:
                    best_score = score
                    ep = row
        if not ep or not ep.resource_action_id:
            return None, None
        link = db.get(ResourceAction, ep.resource_action_id)
        if not link:
            return None, None
        return db.get(Resource, link.resource_id), db.get(Action, link.action_id)

    def check_and_audit_endpoint(
        self,
        principal: str,
        method: str,
        path: str,
        scope: str = "",
        actor: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> DecisionResult:
        started = time.monotonic()
        with self.session() as db:
            res, act = self.resolve_endpoint(db, method, path)
            if not res or not act:
                result = DecisionResult("DENY", f"Endpoint {method.upper()} {path} is not mapped", "Default deny")
                rname, aname = "unmapped", method.upper()
            else:
                result = self.evaluate(db, principal, res.name, act.name, scope=scope, context=context)
                rname, aname = res.name, act.name
            duration_ms = int((time.monotonic() - started) * 1000)
            db.add(AuthorizationDecision(
                actor=actor or principal, subject=principal, resource=rname, action=aname, scope=scope,
                method=method.upper(), path=path, decision=result.decision, reason=result.reason,
                policy_id=result.policy_id, duration_ms=duration_ms, cache_hit=result.cache_hit,
            ))
            db.add(AuditEvent(
                actor=actor or principal, subject=principal, policy_id=result.policy_id,
                action=f"{rname}:{aname}", target=f"{method.upper()} {path}",
                result="Allowed" if result.decision == "ALLOW" else "Denied",
            ))
            db.commit()
            return result

    def evaluate_external_grant(self, db: Session, subject: str, connector: str, scope_key: str, resource: str = "*") -> DecisionResult:
        now = datetime.now(timezone.utc)
        user = db.scalar(select(User).where((User.subject == subject) | (User.id == subject)))
        if not user or user.status != "Active" or user.access_revoked:
            return DecisionResult("DENY", "User inactive or revoked", "Default deny")
        gids = set(db.scalars(select(UserGroup.group_id).where(UserGroup.user_id == user.id)).all())
        rids = set(db.scalars(select(UserRole.role_id).where(UserRole.user_id == user.id)).all())
        rids |= set(db.scalars(select(RoleScopeAssignment.role_id).where(RoleScopeAssignment.user_id == user.id)).all())
        if gids:
            rids |= set(db.scalars(select(GroupRoleMapping.role_id).where(GroupRoleMapping.group_id.in_(gids))).all())
            rids |= set(db.scalars(select(GroupRoleScopeAssignment.role_id).where(GroupRoleScopeAssignment.group_id.in_(gids))).all())
        refs = [("user", {user.id, user.subject}), ("group", gids), ("role", rids)]
        denies, allows = [], []
        for g in db.scalars(select(ExternalAccessGrant).where(ExternalAccessGrant.connector == connector.lower(), ExternalAccessGrant.status == "Active")).all():
            if g.expires_at and (g.expires_at if g.expires_at.tzinfo else g.expires_at.replace(tzinfo=timezone.utc)) <= now:
                continue
            if g.scope_key != "*" and g.scope_key != scope_key:
                continue
            if not fnmatch.fnmatchcase(resource, g.resource_boundary or "*"):
                continue
            if any(g.principal_type == pt and g.principal_id in pids for pt, pids in refs):
                (denies if g.effect == "Deny" else allows).append(g)
        if denies:
            return DecisionResult("DENY", f"Denied by external grant {denies[0].id}", denies[0].id)
        if allows:
            return DecisionResult("ALLOW", f"Allowed by external grant {allows[0].id}", allows[0].id)
        return DecisionResult("DENY", f"No grant for {connector}:{scope_key} on {resource}", "Default deny")
