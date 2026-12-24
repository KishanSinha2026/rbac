import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.core.naming import normalize_permission_name, to_snake_case
from app.models.tenant import (
    Action,
    Permission,
    Resource,
    ResourceAction,
    ResourceScopeAction,
    Role,
    RolePermission,
    RoleScope,
    Scope,
    ScopeType,
    User,
    UserRole,
)
from app.services.catalog import _ensure_singleton_permission, _ensure_singleton_resource
from app.services.decisions import evaluate


def test_snake_case_normalization_and_singleton_enforcement():
    assert to_snake_case("Managers") == "managers"
    assert to_snake_case("Project Records") == "project_records"
    assert to_snake_case("project-records") == "project_records"
    assert to_snake_case("projectRecords") == "project_records"
    assert normalize_permission_name("Managers:Read") == "managers:read"
    assert normalize_permission_name("Project Records:Write") == "project_records:write"

    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)

    res = Resource(name="managers", description="Managers", status="Active", type="API resource")
    perm = Permission(name="managers:read", description="Read managers", status="Active", type="Resource action")
    db.add_all([res, perm])
    db.flush()

    # Duplicate differing only by case/separator is rejected as singleton conflict
    with pytest.raises(HTTPException) as exc_res:
        _ensure_singleton_resource(db, "Managers")
    assert exc_res.value.status_code == 409

    with pytest.raises(HTTPException) as exc_perm:
        _ensure_singleton_permission(db, "Managers:READ")
    assert exc_perm.value.status_code == 409

    # Updating the same record to canonical snake_case is allowed
    assert _ensure_singleton_resource(db, "Managers", exclude_id=res.id) == "managers"
    assert _ensure_singleton_permission(db, "Managers:Read", exclude_id=perm.id) == "managers:read"


def test_decision_resolves_singleton_snake_case_and_higher_authority_flows_down():
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)

    # Hierarchy: Project (#1, top) -> Organization (#2, child) -> Platform (#3, leaf)
    t_project = ScopeType(resolver_key="project", name="Project", hierarchy_order=1, inherit_permissions=True)
    db.add(t_project)
    db.flush()
    t_org = ScopeType(resolver_key="organization", name="Organization", hierarchy_order=2, parent_id=t_project.id, inherit_permissions=True)
    db.add(t_org)
    db.flush()
    t_plat = ScopeType(resolver_key="platform", name="Platform", hierarchy_order=3, parent_id=t_org.id, inherit_permissions=True)
    db.add(t_plat)
    db.flush()

    s_project = Scope(name="Project", scope_type_id=t_project.id, inherit_permissions=True, status="Active", type="Custom")
    s_org = Scope(name="Organization", scope_type_id=t_org.id, inherit_permissions=True, status="Active", type="Custom")
    s_plat = Scope(name="Platform", scope_type_id=t_plat.id, inherit_permissions=True, status="Active", type="Custom")
    s_isolated = Scope(name="Isolated", inherit_permissions=True, status="Active", type="Custom")

    user = User(subject="u1", name="User One", status="Active", type="Human")
    role = Role(name="reader", status="Active", type="Custom")
    res = Resource(name="managers", status="Active", type="API resource")
    act = Action(name="read", status="Active", type="Action")
    db.add_all([s_project, s_org, s_plat, s_isolated, user, role, res, act])
    db.flush()

    link = ResourceAction(resource_id=res.id, action_id=act.id)
    db.add(link)
    db.flush()
    perm = Permission(name="managers:read", status="Active", type="Resource action", resource_action_id=link.id)
    db.add(perm)
    db.flush()

    db.add(RolePermission(role_id=role.id, permission_id=perm.id))
    db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by="admin"))
    # Toggle higher authority (Project) on BOTH role_scopes and resource_scope_actions
    db.add(RoleScope(role_id=role.id, scope_id=s_project.id))
    db.add(ResourceScopeAction(resource_action_id=link.id, scope_id=s_project.id))
    db.commit()

    # Case-variant request still resolves to singleton snake_case `managers:read`
    assert evaluate(db, DecisionRequest(appId="app-1", principal="u1", resource="Managers", action="READ", scope="Project")).decision == "ALLOW"
    # Higher authority flows down to inheriting child scopes (#2 Organization and #3 Platform)
    assert evaluate(db, DecisionRequest(appId="app-1", principal="u1", resource="managers", action="read", scope="Organization")).decision == "ALLOW"
    assert evaluate(db, DecisionRequest(appId="app-1", principal="u1", resource="managers", action="read", scope="Platform")).decision == "ALLOW"
    # Unrelated / isolated scope and empty scope remain DENIED
    assert evaluate(db, DecisionRequest(appId="app-1", principal="u1", resource="managers", action="read", scope="Isolated")).decision == "DENY"
    assert evaluate(db, DecisionRequest(appId="app-1", principal="u1", resource="managers", action="read", scope="")).decision == "DENY"


def test_write_permission_implies_read_but_not_vice_versa():
    from app.models.tenant import Policy

    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)

    writer = User(subject="writer", name="Writer", status="Active", type="Human")
    reader = User(subject="reader", name="Reader", status="Active", type="Human")
    res = Resource(name="managers", status="Active", type="API resource")
    act_read = Action(name="read", status="Active", type="Action")
    act_write = Action(name="write", status="Active", type="Action")
    role_w = Role(name="manager_writer", status="Active", type="Custom")
    role_r = Role(name="manager_reader", status="Active", type="Custom")
    db.add_all([writer, reader, res, act_read, act_write, role_w, role_r])
    db.flush()

    link_r = ResourceAction(resource_id=res.id, action_id=act_read.id)
    link_w = ResourceAction(resource_id=res.id, action_id=act_write.id)
    db.add_all([link_r, link_w])
    db.flush()

    perm_r = Permission(name="managers:read", status="Active", type="Resource action", resource_action_id=link_r.id)
    perm_w = Permission(name="managers:write", status="Active", type="Resource action", resource_action_id=link_w.id)
    db.add_all([perm_r, perm_w])
    db.flush()

    db.add_all([
        RolePermission(role_id=role_w.id, permission_id=perm_w.id),
        RolePermission(role_id=role_r.id, permission_id=perm_r.id),
        UserRole(user_id=writer.id, role_id=role_w.id, assigned_by="admin"),
        UserRole(user_id=reader.id, role_id=role_r.id, assigned_by="admin"),
    ])
    db.commit()

    # Write implies read
    assert evaluate(db, DecisionRequest(appId="app-1", principal="writer", resource="managers", action="write")).decision == "ALLOW"
    read_via_write = evaluate(db, DecisionRequest(appId="app-1", principal="writer", resource="managers", action="read"))
    assert read_via_write.decision == "ALLOW"
    assert any("implies read" in t.lower() for t in read_via_write.trace)

    # Read does NOT imply write
    assert evaluate(db, DecisionRequest(appId="app-1", principal="reader", resource="managers", action="read")).decision == "ALLOW"
    assert evaluate(db, DecisionRequest(appId="app-1", principal="reader", resource="managers", action="write")).decision == "DENY"

    # Explicit Deny policy on read still overrides write-implies-read
    db.add(Policy(
        name="Block manager reads",
        effect="Deny",
        priority=10,
        unconditional=True,
        status="Active",
        type="Unconditional",
        resource_id=res.id,
        action_id=act_read.id,
    ))
    db.commit()
    assert evaluate(db, DecisionRequest(appId="app-1", principal="writer", resource="managers", action="read")).decision == "DENY"


def test_policy_singleton_snake_case_and_delegated_naming():
    from app.api.rbac import _extract_delegated_capability, _policy_name_for_capability
    from app.models.tenant import Policy
    from app.services.catalog import _ensure_singleton_policy

    assert _policy_name_for_capability("users:revoke") == "users_revoke"
    assert _policy_name_for_capability("users:invite") == "users_invite"
    assert _policy_name_for_capability("roles:custom_create") == "roles_custom_create"

    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)

    p = Policy(name="users_revoke", description="Revoke users", status="Active", type="Delegated", oauth_scopes=["users:revoke"])
    db.add(p)
    db.flush()

    assert _extract_delegated_capability(p) == "users:revoke"
    with pytest.raises(HTTPException) as exc:
        _ensure_singleton_policy(db, "Users Revoke")
    assert exc.value.status_code == 409
    assert _ensure_singleton_policy(db, "users:revoke", exclude_id=p.id) == "users_revoke"


