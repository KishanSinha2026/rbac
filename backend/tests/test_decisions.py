from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.models import tenant as t
from app.services.decisions import evaluate


def prepared_session():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    TenantBase.metadata.create_all(engine)
    session = Session(engine)
    user = t.User(name="Avery", subject="kc-avery", description="avery@example.com", status="Active", type="Human")
    role = t.Role(name="Invoice Editor", description="Edit invoices", status="Active", type="Custom")
    resource = t.Resource(name="Invoices", description="Invoices", status="Active", type="API resource")
    action = t.Action(name="read", description="Read", status="Active", type="Action")
    session.add_all([user, role, resource, action])
    session.flush()
    link = t.ResourceAction(resource_id=resource.id, action_id=action.id)
    session.add(link)
    session.flush()
    permission = t.Permission(name="invoices:read", description="Read invoices", status="Active", type="Resource action", resource_action_id=link.id)
    session.add(permission)
    session.flush()
    session.add_all([t.UserRole(user_id=user.id, role_id=role.id, assigned_by="admin"), t.RolePermission(role_id=role.id, permission_id=permission.id)])
    session.commit()
    return session, user, role, resource


def test_deny_by_default_and_allow_with_grant():
    session, user, role, resource = prepared_session()
    allowed = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="read"))
    denied = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="delete"))
    assert allowed.decision == "ALLOW"
    assert denied.decision == "DENY"


def test_explicit_policy_deny_overrides_role_grant():
    session, user, role, resource = prepared_session()
    policy = t.Policy(name="Region boundary", description="Only EU", status="Active", type="Conditional", effect="Deny", resource_id=resource.id)
    session.add(policy)
    session.flush()
    session.add(t.PolicyCondition(policy_id=policy.id, attribute="request.region", operator="eq", expected_value="US"))
    session.commit()
    result = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="read", context={"region": "US"}))
    assert result.decision == "DENY"
    assert result.matchedPolicy == "Region boundary"


def test_scope_boundary_blocks_unassigned_instance():
    session, user, role, resource = prepared_session()
    scope = t.Scope(name="Project", description="Project scope", status="Active", type="Built-in")
    session.add(scope)
    session.flush()
    instance = t.ScopeInstance(scope_id=scope.id, value="project-a")
    session.add(instance)
    session.flush()
    session.add(t.RoleScopeAssignment(user_id=user.id, role_id=role.id, scope_instance_id=instance.id))
    session.query(t.UserRole).delete()
    session.commit()
    denied = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="read", scope="project-b"))
    allowed = evaluate(session, DecisionRequest(appId="app-1", principal=user.subject, resource="Invoices", action="read", scope="project-a"))
    assert denied.decision == "DENY"
    assert allowed.decision == "ALLOW"
