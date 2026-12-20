from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models.tenant import Action, GroupRoleMapping, Permission, Policy, PolicyCondition, Resource, ResourceAction, ResourceScopeAction, Role, RolePermission, RoleScopeAssignment, Scope, ScopeInstance, User, UserGroup, UserRole
from app.api.schemas import DecisionRequest, DecisionResponse


def resolve(value: str, context: dict) -> object:
    if value in {"true", "false"}:
        return value == "true"
    try:
        return float(value)
    except ValueError:
        pass
    if value.startswith("user.") or value.startswith("resource.") or value.startswith("request."):
        current: object = context
        for segment in value.split("."):
            if not isinstance(current, dict):
                return None
            current = current.get(segment)
        return current
    return value.strip('"\'')


def condition_matches(condition: PolicyCondition, context: dict) -> bool:
    actual = resolve(condition.attribute, context)
    expected = resolve(condition.expected_value, context)
    try:
        return {"eq": lambda: actual == expected, "ne": lambda: actual != expected, "gt": lambda: actual > expected, "gte": lambda: actual >= expected, "lt": lambda: actual < expected, "lte": lambda: actual <= expected, "in": lambda: actual in expected}.get(condition.operator, lambda: False)()
    except (TypeError, ValueError):
        return False


def evaluate(session: Session, request: DecisionRequest) -> DecisionResponse:
    trace = [f"Application: {request.appId}", f"Principal: {request.principal}", f"Action: {request.resource}:{request.action}"]
    user = session.scalar(select(User).where((User.subject == request.principal) | (User.email == request.principal) | (User.name == request.principal)))
    if not user or user.status != "Active":
        return DecisionResponse(decision="DENY", reason="Principal not found or inactive", matchedPolicy="Default deny", trace=trace + ["No active identity"])
    resource = session.scalar(select(Resource).where(Resource.name == request.resource, Resource.status == "Active"))
    action = session.scalar(select(Action).where(Action.name == request.action, Action.status == "Active"))
    if not resource or not action:
        return DecisionResponse(decision="DENY", reason="Resource or action is not active", matchedPolicy="Default deny", trace=trace + ["Resource/action unavailable"])
    link = session.scalar(select(ResourceAction).where(ResourceAction.resource_id == resource.id, ResourceAction.action_id == action.id))
    if not link:
        return DecisionResponse(decision="DENY", reason="Action is not defined for this resource", matchedPolicy="Default deny", trace=trace + ["No resource-action mapping"])
    restricted_scope_ids = set(session.scalars(select(ResourceScopeAction.scope_id).where(ResourceScopeAction.resource_action_id == link.id)))
    if restricted_scope_ids:
        matched_scope = session.scalar(select(Scope.id).where(Scope.id.in_(restricted_scope_ids), Scope.name == request.scope))
        matched_instance = session.scalar(select(ScopeInstance.id).where(ScopeInstance.scope_id.in_(restricted_scope_ids), ScopeInstance.value == request.scope))
        if not matched_scope and not matched_instance:
            return DecisionResponse(decision="DENY", reason="Resource action is unavailable in this scope", matchedPolicy="Scope boundary", trace=trace + ["Resource scope mismatch"])
    direct_roles = set(session.scalars(select(UserRole.role_id).where(UserRole.user_id == user.id)))
    direct_roles.update(session.scalars(select(RoleScopeAssignment.role_id).where(RoleScopeAssignment.user_id == user.id)))
    group_roles = set(session.scalars(select(GroupRoleMapping.role_id).join(UserGroup, GroupRoleMapping.group_id == UserGroup.group_id).where(UserGroup.user_id == user.id)))
    role_ids = direct_roles | group_roles
    permission_ids = set(session.scalars(select(Permission.id).where(Permission.resource_action_id == link.id, Permission.status == "Active")))
    granted_roles = set(session.scalars(select(RolePermission.role_id).join(Role, Role.id == RolePermission.role_id).where(RolePermission.permission_id.in_(permission_ids), Role.status == "Active"))) if permission_ids else set()
    matching_roles = role_ids & granted_roles
    if not matching_roles:
        return DecisionResponse(decision="DENY", reason="No assigned role grants this permission", matchedPolicy="Default deny", trace=trace + ["No role permission grant"])
    scoped_roles = set(session.scalars(select(RoleScopeAssignment.role_id).where(RoleScopeAssignment.user_id == user.id, RoleScopeAssignment.role_id.in_(matching_roles))))
    if scoped_roles:
        matching_scope_roles = set(session.scalars(select(RoleScopeAssignment.role_id).join(ScopeInstance, RoleScopeAssignment.scope_instance_id == ScopeInstance.id).where(RoleScopeAssignment.user_id == user.id, RoleScopeAssignment.role_id.in_(scoped_roles), ScopeInstance.value == request.scope)))
        if not (matching_roles - scoped_roles or matching_scope_roles):
            return DecisionResponse(decision="DENY", reason="Role grant does not cover this scope", matchedPolicy="Scope boundary", trace=trace + ["Scope mismatch"])
    context = {"user": {"id": user.id, "email": user.email, **user.config}, "resource": {"id": resource.id, **resource.config}, "request": {"scope": request.scope, "time": {"hour": datetime.now(timezone.utc).hour}, **request.context}}
    policies = session.scalars(select(Policy).where(Policy.status == "Active", (Policy.resource_id.is_(None)) | (Policy.resource_id == resource.id), (Policy.action_id.is_(None)) | (Policy.action_id == action.id)).order_by(Policy.priority.asc())).all()
    for policy in policies:
        conditions = session.scalars(select(PolicyCondition).where(PolicyCondition.policy_id == policy.id)).all()
        if conditions and all(condition_matches(item, context) for item in conditions):
            trace.append(f"Matched policy: {policy.name}")
            if policy.effect == "Deny":
                return DecisionResponse(decision="DENY", reason=f"Denied by policy {policy.name}", matchedPolicy=policy.name, trace=trace)
    trace.append("Role permission granted")
    return DecisionResponse(decision="ALLOW", reason="Active role grants this resource action in the requested scope", matchedPolicy="Role permission grant", trace=trace)
