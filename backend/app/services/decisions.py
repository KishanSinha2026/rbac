from datetime import datetime, timezone
import re
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.schemas import DecisionRequest, DecisionResponse
from app.core.naming import to_snake_case
from app.models.tenant import (
    Action,
    Group,
    GroupRoleMapping,
    GroupRoleScopeAssignment,
    Permission,
    Policy,
    PolicyCondition,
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
    UserIdentity,
    UserGroup,
    UserRole,
)
from app.services.apisix import normalize_path


TRUSTED_ROOT_KEYS = {"user", "resource", "time", "roles", "groups", "scope", "action", "trusted"}
RESERVED_REQUEST_KEYS = {"scope", "time", "user", "resource", "roles", "groups", "trusted", "action"}


def resolve(value: str, context: dict) -> object:
    if value in {"true", "false"}:
        return value == "true"
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [part.strip().strip("\"'") for part in inner.split(",")]
    try:
        return float(value)
    except ValueError:
        pass
    if any(value.startswith(f"{prefix}.") for prefix in ("user", "resource", "request", "client", "time", "trusted")):
        current: object = context
        for segment in value.split("."):
            if not isinstance(current, dict):
                return None
            current = current.get(segment)
        return current
    if value in {"roles", "groups", "scope", "action"}:
        return context.get(value)
    return value.strip("\"'")


def condition_matches(condition: PolicyCondition, context: dict) -> bool:
    actual = resolve(condition.attribute, context)
    expected = resolve(condition.expected_value, context)
    op = condition.operator
    try:
        if op == "eq":
            return actual == expected
        if op == "ne":
            return actual != expected
        if op == "gt":
            return actual > expected  # type: ignore[operator]
        if op == "gte":
            return actual >= expected  # type: ignore[operator]
        if op == "lt":
            return actual < expected  # type: ignore[operator]
        if op == "lte":
            return actual <= expected  # type: ignore[operator]
        if op == "in":
            if isinstance(expected, (list, set, tuple)):
                return actual in expected
            if isinstance(expected, str):
                return str(actual) in [x.strip() for x in expected.split(",")]
            return False
        if op == "not_in":
            if isinstance(expected, (list, set, tuple)):
                return actual not in expected
            if isinstance(expected, str):
                return str(actual) not in [x.strip() for x in expected.split(",")]
            return False
        if op == "contains":
            if isinstance(actual, (list, set, tuple)):
                return expected in actual
            return str(expected) in str(actual or "")
        if op == "starts_with":
            return str(actual or "").startswith(str(expected))
        if op == "exists":
            want = bool(expected) if isinstance(expected, bool) else str(expected).lower() == "true"
            return (actual is not None and actual != "") is want
        return False
    except (TypeError, ValueError):
        return False


def _build_trusted_context(
    user: User,
    resource: Resource,
    action: Action,
    scope_value: str,
    user_role_names: list[str],
    user_group_names: list[str],
    untrusted_client_context: dict,
) -> dict:
    """Build evaluation context where client-provided attributes can NEVER override trusted security attributes."""
    now = datetime.now(timezone.utc)
    server_time = {
        "hour": now.hour,
        "minute": now.minute,
        "weekday": now.strftime("%A"),
        "iso": now.isoformat(),
    }
    safe_request_extras = {
        k: v for k, v in (untrusted_client_context or {}).items()
        if str(k).lower() not in RESERVED_REQUEST_KEYS
    }
    trusted_attrs = {
        "user": {
            "id": user.id,
            "subject": user.subject,
            "email": user.email,
            "name": user.name,
            "type": user.type,
            **(user.config or {}),
        },
        "resource": {
            "id": resource.id,
            "name": resource.name,
            "type": resource.type,
            **(resource.config or {}),
        },
        "time": server_time,
        "roles": user_role_names,
        "groups": user_group_names,
        "scope": scope_value,
        "action": action.name,
    }
    return {
        **trusted_attrs,
        "trusted": trusted_attrs,
        "client": dict(untrusted_client_context or {}),
        "request": {
            **safe_request_extras,
            # Server-authoritative fields placed last so client context can NEVER overwrite them.
            "scope": scope_value,
            "action": action.name,
            "time": server_time,
        },
    }


def _scope_type_ancestors(session: Session, scope_ids: set[str]) -> set[str]:
    """Expand scope IDs upward through inheriting ScopeType parent links (higher authority flows down)."""
    if not scope_ids:
        return set()
    expanded: set[str] = set(scope_ids)
    all_scopes = session.scalars(select(Scope)).all()
    scopes_by_id = {s.id: s for s in all_scopes}
    scopes_by_type: dict[str, list[Scope]] = {}
    for s in all_scopes:
        if s.scope_type_id:
            scopes_by_type.setdefault(s.scope_type_id, []).append(s)
    types_by_id = {st.id: st for st in session.scalars(select(ScopeType)).all()}

    for sid in list(scope_ids):
        scope = scopes_by_id.get(sid)
        if not scope or not scope.inherit_permissions or not scope.scope_type_id:
            continue
        current_type = types_by_id.get(scope.scope_type_id)
        visited: set[str] = {current_type.id} if current_type else set()
        while current_type and current_type.parent_id and current_type.inherit_permissions:
            if current_type.parent_id in visited:
                break
            visited.add(current_type.parent_id)
            parent_type = types_by_id.get(current_type.parent_id)
            if not parent_type:
                break
            for parent_scope in scopes_by_type.get(parent_type.id, []):
                expanded.add(parent_scope.id)
            current_type = parent_type
    return expanded


def _resolve_resource(session: Session, raw_name: str) -> Resource | None:
    """Resolve resource canonically in snake_case, preferring exact match then singleton normalized match."""
    canonical = to_snake_case(raw_name)
    exact = session.scalar(select(Resource).where(Resource.name == canonical, Resource.status == "Active"))
    if exact:
        return exact
    for row in session.scalars(select(Resource).where(Resource.status == "Active")).all():
        if row.name == raw_name or to_snake_case(row.name) == canonical:
            return row
    return None


def _resolve_action(session: Session, raw_name: str) -> Action | None:
    """Resolve action canonically in snake_case, preferring exact match then singleton normalized match."""
    canonical = to_snake_case(raw_name)
    exact = session.scalar(select(Action).where(Action.name == canonical, Action.status == "Active"))
    if exact:
        return exact
    for row in session.scalars(select(Action).where(Action.status == "Active")).all():
        if row.name == raw_name or to_snake_case(row.name) == canonical:
            return row
    return None


def _scope_instance_ancestors(session: Session, scope_value: str) -> tuple[set[str], ScopeInstance | None]:
    """Return matching scope instance IDs plus inheriting ancestor instance IDs with cycle protection."""
    if not scope_value:
        return set(), None
    instance = session.scalar(select(ScopeInstance).where(ScopeInstance.value == scope_value))
    if not instance:
        return set(), None
    allowed_ids: set[str] = {instance.id}
    current = instance
    visited: set[str] = {instance.id}
    while current.parent_id and current.inherit_from_parent:
        if current.parent_id in visited:
            break
        visited.add(current.parent_id)
        scope = session.get(Scope, current.scope_id)
        if scope and not scope.inherit_permissions:
            break
        parent = session.get(ScopeInstance, current.parent_id)
        if not parent:
            break
        allowed_ids.add(parent.id)
        current = parent
    return allowed_ids, instance


def resolve_endpoint_action(session: Session, method: str, raw_path: str) -> tuple[Resource | None, Action | None, ResourceEndpoint | None]:
    """Resolve an HTTP method + path to a registered Resource + Action using exact then template specificity matching."""
    verb = str(method or "").upper()
    path = normalize_path(raw_path)

    # 1. Exact match (fastest and highest specificity)
    exact = session.scalar(
        select(ResourceEndpoint).where(
            ResourceEndpoint.method == verb,
            ResourceEndpoint.path == path,
            ResourceEndpoint.sync_status == "Active",
        )
    )
    candidate = exact

    # 2. Parameterized template matching (static segments beat {param} segments)
    if not candidate:
        req_segments = [s for s in path.split("/") if s]
        best_score = -1
        rows = session.scalars(
            select(ResourceEndpoint).where(
                ResourceEndpoint.method == verb,
                ResourceEndpoint.sync_status == "Active",
            )
        ).all()
        for row in rows:
            tpl_segments = [s for s in normalize_path(row.path).split("/") if s]
            if len(tpl_segments) != len(req_segments):
                # Support trailing wildcard segment
                if tpl_segments and tpl_segments[-1] == "{wildcard}" and len(req_segments) >= len(tpl_segments):
                    prefix = tpl_segments[:-1]
                    if all(t.startswith("{") or t == r for t, r in zip(prefix, req_segments)):
                        score = sum(2 for t in prefix if not t.startswith("{"))
                        if score > best_score:
                            best_score = score
                            candidate = row
                continue
            matched = True
            score = 0
            for tpl_seg, req_seg in zip(tpl_segments, req_segments):
                if tpl_seg.startswith("{") and tpl_seg.endswith("}"):
                    score += 1
                elif tpl_seg == req_seg:
                    score += 3
                else:
                    matched = False
                    break
            if matched and score > best_score:
                best_score = score
                candidate = row

    if not candidate or not candidate.resource_action_id:
        return None, None, candidate
    link = session.get(ResourceAction, candidate.resource_action_id)
    if not link:
        return None, None, candidate
    return session.get(Resource, link.resource_id), session.get(Action, link.action_id), candidate


def _policy_targets_match(
    policy: Policy,
    user: User,
    user_role_ids: set[str],
    user_group_ids: set[str],
    scope_value: str,
    scope_instance: ScopeInstance | None,
    ancestor_instance_ids: set[str],
    resource: Resource,
    action: Action,
    linked_role_ids: set[str] | None = None,
    context: dict | None = None,
) -> bool:
    if policy.resource_id and policy.resource_id != resource.id:
        return False
    if policy.action_id and policy.action_id != action.id:
        return False
    if policy.subject_id and policy.subject_id not in {user.subject, user.id, user.email or ""}:
        return False
    target_roles = set(linked_role_ids or set())
    if policy.role_id:
        target_roles.add(policy.role_id)
    if target_roles and not (target_roles & user_role_ids):
        return False
    if policy.group_id and policy.group_id not in user_group_ids:
        return False
    tenant_key = getattr(policy, "tenant_key", None)
    if tenant_key:
        req_tenant = str((context or {}).get("client", {}).get("tenant_key") or (context or {}).get("client", {}).get("tenant_id") or "")
        if req_tenant and req_tenant != tenant_key:
            return False
        if not req_tenant and scope_value != tenant_key:
            return False
    policy_oauth_scopes = getattr(policy, "oauth_scopes", None) or []
    if policy_oauth_scopes:
        client_ctx = (context or {}).get("client", {})
        raw_scopes = client_ctx.get("oauth_scopes") or client_ctx.get("token_scopes") or client_ctx.get("scope") or []
        if isinstance(raw_scopes, str):
            provided_scopes = {s.strip() for s in raw_scopes.replace(",", " ").split() if s.strip()}
        else:
            provided_scopes = {str(s).strip() for s in raw_scopes if str(s).strip()}
        if not set(policy_oauth_scopes).issubset(provided_scopes):
            return False
    if policy.scope_instance_id:
        if policy.scope_instance_id not in ancestor_instance_ids:
            return False
    if policy.scope_id:
        target_scope = Scope(id=policy.scope_id)
        if scope_instance and scope_instance.scope_id != target_scope.id and scope_value:
            return False
        if not scope_instance and not scope_value:
            return False
    return True


def evaluate(session: Session, request: DecisionRequest, return_policy_id: bool = False, verified_issuer: str | None = None):
    """Evaluate authorization request with default-deny, hierarchical scope inheritance,
    trusted attribute isolation, deterministic priority, unconditional Deny, and deny-overrides."""
    trace = [
        f"Application: {request.appId}",
        f"Principal: {request.principal}",
        f"Action: {request.resource}:{request.action}",
    ]
    if request.scope:
        trace.append(f"Scope: {request.scope}")

    user = None
    if verified_issuer:
        user = session.scalar(
            select(User).join(UserIdentity, UserIdentity.user_id == User.id).where(
                UserIdentity.issuer == verified_issuer.rstrip("/"), UserIdentity.subject == request.principal
            )
        )
    if not user:
        direct_user = session.scalar(select(User).where(User.subject == request.principal))
        if direct_user and verified_issuer:
            different_issuer = session.scalar(select(UserIdentity.id).where(
                UserIdentity.user_id == direct_user.id, UserIdentity.issuer.is_not(None),
                UserIdentity.issuer != verified_issuer.rstrip("/"),
            ))
            user = None if different_issuer else direct_user
        else:
            user = direct_user
    if not user and not verified_issuer:
        # Preserve legacy administrator simulation by email or display name; never use it to merge identities.
        user = session.scalar(select(User).where((User.email == request.principal) | (User.name == request.principal)))
    if not user or user.status != "Active" or getattr(user, "deleted_in_source", False) or getattr(user, "access_revoked", False):
        reason = (
            "User access has been revoked"
            if user and getattr(user, "access_revoked", False)
            else "Principal not found, inactive, or removed from directory"
        )
        resp = DecisionResponse(
            decision="DENY",
            reason=reason,
            matchedPolicy="Default deny",
            trace=trace + [reason],
        )
        return (resp, None) if return_policy_id else resp

    resource = _resolve_resource(session, request.resource)
    action = _resolve_action(session, request.action)
    if not resource or not action:
        resp = DecisionResponse(
            decision="DENY",
            reason="Resource or action is not active",
            matchedPolicy="Default deny",
            trace=trace + ["Resource/action unavailable"],
        )
        return (resp, None) if return_policy_id else resp

    link = session.scalar(
        select(ResourceAction).where(ResourceAction.resource_id == resource.id, ResourceAction.action_id == action.id)
    )
    if not link:
        resp = DecisionResponse(
            decision="DENY",
            reason="Action is not defined for this resource",
            matchedPolicy="Default deny",
            trace=trace + ["No resource-action mapping"],
        )
        return (resp, None) if return_policy_id else resp

    # Resolve scope hierarchy ancestors (with cycle protection)
    ancestor_instance_ids, scope_instance = _scope_instance_ancestors(session, request.scope)

    # Check resource-level scope restrictions (higher authority ancestor scopes flow down to child scopes)
    restricted_scope_ids = set(
        session.scalars(select(ResourceScopeAction.scope_id).where(ResourceScopeAction.resource_action_id == link.id))
    )
    if restricted_scope_ids:
        req_scope_ids: set[str] = set()
        if scope_instance:
            req_scope_ids.add(scope_instance.scope_id)
        if request.scope:
            direct_scope = session.scalar(select(Scope.id).where((Scope.name == request.scope) | (Scope.id == request.scope)))
            if direct_scope:
                req_scope_ids.add(direct_scope)
        effective_scope_ids = _scope_type_ancestors(session, req_scope_ids)
        if not (effective_scope_ids & restricted_scope_ids):
            resp = DecisionResponse(
                decision="DENY",
                reason="Resource action is unavailable in this scope",
                matchedPolicy="Scope boundary",
                trace=trace + ["Resource scope mismatch"],
            )
            return (resp, None) if return_policy_id else resp

    # Gather user groups & roles (global + scoped + group-derived global + group-derived scoped)
    user_group_ids = set(session.scalars(select(UserGroup.group_id).where(UserGroup.user_id == user.id)))
    global_direct_roles = set(session.scalars(select(UserRole.role_id).where(UserRole.user_id == user.id)))
    scoped_user_roles = set(session.scalars(select(RoleScopeAssignment.role_id).where(RoleScopeAssignment.user_id == user.id)))
    global_group_roles = (
        set(session.scalars(select(GroupRoleMapping.role_id).where(GroupRoleMapping.group_id.in_(user_group_ids))))
        if user_group_ids else set()
    )
    scoped_group_roles = (
        set(session.scalars(select(GroupRoleScopeAssignment.role_id).where(GroupRoleScopeAssignment.group_id.in_(user_group_ids))))
        if user_group_ids else set()
    )

    all_role_ids = global_direct_roles | scoped_user_roles | global_group_roles | scoped_group_roles
    active_roles = (
        session.scalars(select(Role).where(Role.id.in_(all_role_ids), Role.status == "Active")).all()
        if all_role_ids else []
    )
    active_role_ids = {r.id for r in active_roles}
    active_role_names = sorted(r.name for r in active_roles)
    active_group_names = (
        sorted(session.scalars(select(Group.name).where(Group.id.in_(user_group_ids))).all())
        if user_group_ids else []
    )

    # Build tamper-proof trusted context
    context = _build_trusted_context(
        user=user,
        resource=resource,
        action=action,
        scope_value=request.scope,
        user_role_names=active_role_names,
        user_group_names=active_group_names,
        untrusted_client_context=request.context,
    )

    # Evaluate ALL active policies deterministically (priority ASC, id ASC)
    policies = session.scalars(
        select(Policy)
        .where(Policy.status == "Active")
        .order_by(Policy.priority.asc(), Policy.id.asc())
    ).all()
    role_policy_map: dict[str, set[str]] = {}
    for rp in session.scalars(select(RolePolicy)).all():
        role_policy_map.setdefault(rp.policy_id, set()).add(rp.role_id)

    matched_deny: list[Policy] = []
    matched_allow: list[Policy] = []
    for policy in policies:
        if not _policy_targets_match(
            policy,
            user,
            active_role_ids,
            user_group_ids,
            request.scope,
            scope_instance,
            ancestor_instance_ids,
            resource,
            action,
            linked_role_ids=role_policy_map.get(policy.id),
            context=context,
        ):
            continue
        conditions = session.scalars(select(PolicyCondition).where(PolicyCondition.policy_id == policy.id)).all()
        if policy.unconditional and not conditions:
            matched = True
        elif conditions:
            matched = all(condition_matches(item, context) for item in conditions)
        elif policy.effect == "Deny" and policy.unconditional:
            matched = True
        else:
            # Non-unconditional policy without conditions never blindly matches.
            matched = False
        if matched:
            if policy.effect == "Deny":
                matched_deny.append(policy)
                trace.append(f"Matched DENY policy (p={policy.priority}): {policy.name}")
            else:
                matched_allow.append(policy)
                trace.append(f"Matched ALLOW policy (p={policy.priority}): {policy.name}")

    # DENY-OVERRIDES: Any matching active Deny policy immediately denies regardless of priority or role grant.
    if matched_deny:
        top_deny = matched_deny[0]
        trace.append(f"Deny-overrides enforced by: {top_deny.name}")
        resp = DecisionResponse(
            decision="DENY",
            reason=f"Denied by policy {top_deny.name}",
            matchedPolicy=top_deny.name,
            trace=trace,
        )
        return (resp, top_deny.id) if return_policy_id else resp

    # Check RBAC role/group permission grant (write implies read on the same resource)
    grant_link_ids = [link.id]
    if to_snake_case(action.name) == "read":
        write_action = _resolve_action(session, "write")
        if write_action and write_action.id != action.id:
            write_link = session.scalar(
                select(ResourceAction).where(
                    ResourceAction.resource_id == resource.id,
                    ResourceAction.action_id == write_action.id,
                )
            )
            if write_link:
                grant_link_ids.append(write_link.id)

    permission_ids = set(
        session.scalars(
            select(Permission.id).where(
                Permission.resource_action_id.in_(grant_link_ids),
                Permission.status == "Active",
            )
        )
    )
    direct_perm_ids = set(
        session.scalars(select(Permission.id).where(Permission.resource_action_id == link.id, Permission.status == "Active"))
    )
    granted_roles = (
        set(
            session.scalars(
                select(RolePermission.role_id)
                .join(Role, Role.id == RolePermission.role_id)
                .where(RolePermission.permission_id.in_(permission_ids), Role.status == "Active")
            )
        )
        if permission_ids else set()
    )
    if granted_roles and len(grant_link_ids) > 1:
        direct_roles = (
            set(
                session.scalars(
                    select(RolePermission.role_id)
                    .join(Role, Role.id == RolePermission.role_id)
                    .where(RolePermission.permission_id.in_(direct_perm_ids), Role.status == "Active")
                )
            )
            if direct_perm_ids else set()
        )
        if granted_roles - direct_roles:
            trace.append("Write access implies read access on this resource")

    # Apply optional scope-wise role toggles (role_scopes): roles with no rows stay unrestricted.
    if granted_roles:
        role_scope_rows = session.scalars(select(RoleScope).where(RoleScope.role_id.in_(granted_roles))).all()
        if role_scope_rows:
            role_scope_map: dict[str, set[str]] = {}
            for rs in role_scope_rows:
                role_scope_map.setdefault(rs.role_id, set()).add(rs.scope_id)
            req_scope_ids: set[str] = set()
            if scope_instance:
                req_scope_ids.add(scope_instance.scope_id)
            if request.scope:
                direct_scope = session.scalar(select(Scope.id).where((Scope.name == request.scope) | (Scope.id == request.scope)))
                if direct_scope:
                    req_scope_ids.add(direct_scope)
            # Higher-authority ancestor scopes flow down to child scopes.
            req_scope_ids = _scope_type_ancestors(session, req_scope_ids)
            filtered_roles: set[str] = set()
            for rid in granted_roles:
                allowed = role_scope_map.get(rid)
                if not allowed or (allowed & req_scope_ids):
                    filtered_roles.add(rid)
                else:
                    trace.append(f"Role {rid[:8]} excluded by scope-wise toggle")
            granted_roles = filtered_roles

    matching_global_roles = (global_direct_roles | global_group_roles) & granted_roles
    matching_scoped_user_roles = scoped_user_roles & granted_roles
    matching_scoped_group_roles = scoped_group_roles & granted_roles

    has_valid_grant = bool(matching_global_roles)
    if not has_valid_grant and (matching_scoped_user_roles or matching_scoped_group_roles):
        if ancestor_instance_ids:
            valid_user_scope = (
                session.scalar(
                    select(RoleScopeAssignment.id).where(
                        RoleScopeAssignment.user_id == user.id,
                        RoleScopeAssignment.role_id.in_(matching_scoped_user_roles),
                        RoleScopeAssignment.scope_instance_id.in_(ancestor_instance_ids),
                    )
                )
                if matching_scoped_user_roles else None
            )
            valid_group_scope = (
                session.scalar(
                    select(GroupRoleScopeAssignment.id).where(
                        GroupRoleScopeAssignment.group_id.in_(user_group_ids),
                        GroupRoleScopeAssignment.role_id.in_(matching_scoped_group_roles),
                        GroupRoleScopeAssignment.scope_instance_id.in_(ancestor_instance_ids),
                    )
                )
                if (matching_scoped_group_roles and user_group_ids) else None
            )
            if valid_user_scope or valid_group_scope:
                has_valid_grant = True
                if scope_instance and len(ancestor_instance_ids) > 1:
                    trace.append("Scope permission inherited from ancestor instance")
        if not has_valid_grant:
            resp = DecisionResponse(
                decision="DENY",
                reason="Role grant does not cover this scope",
                matchedPolicy="Scope boundary",
                trace=trace + ["Scope mismatch"],
            )
            return (resp, None) if return_policy_id else resp

    if not has_valid_grant:
        # Standalone explicit Allow policy only grants access when explicitly marked allow_without_role=True
        standalone_allow = next((p for p in matched_allow if p.allow_without_role), None)
        if standalone_allow:
            trace.append(f"Granted by standalone ALLOW policy: {standalone_allow.name}")
            resp = DecisionResponse(
                decision="ALLOW",
                reason=f"Allowed by policy {standalone_allow.name}",
                matchedPolicy=standalone_allow.name,
                trace=trace,
            )
            return (resp, standalone_allow.id) if return_policy_id else resp
        resp = DecisionResponse(
            decision="DENY",
            reason="No assigned role grants this permission",
            matchedPolicy="Default deny",
            trace=trace + ["No role permission grant"],
        )
        return (resp, None) if return_policy_id else resp

    if matched_allow:
        top_allow = matched_allow[0]
        trace.append(f"Role grant confirmed by policy: {top_allow.name}")
        resp = DecisionResponse(
            decision="ALLOW",
            reason=f"Active role grant confirmed by policy {top_allow.name}",
            matchedPolicy=top_allow.name,
            trace=trace,
        )
        return (resp, top_allow.id) if return_policy_id else resp

    trace.append("Role permission granted")
    resp = DecisionResponse(
        decision="ALLOW",
        reason="Active role grants this resource action in the requested scope",
        matchedPolicy="Role permission grant",
        trace=trace,
    )
    return (resp, None) if return_policy_id else resp
