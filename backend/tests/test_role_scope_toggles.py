from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.models.tenant import (
    Action,
    Permission,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    RoleScope,
    Scope,
    User,
    UserRole,
)
from app.services.decisions import evaluate as evaluate_decision


def _seed_env():
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)

    user = User(subject="alice", name="Alice", status="Active", type="Human")
    res = Resource(name="orders", description="Orders", status="Active", type="API resource")
    act = Action(name="read", description="Read", status="Active", type="Standard")
    role = Role(name="OrderReader", description="Reads orders", status="Active", type="Custom")
    org_scope = Scope(name="Organization", description="Org scope", status="Active", type="Custom")
    billing_scope = Scope(name="Billing", description="Billing scope", status="Active", type="Custom")
    db.add_all([user, res, act, role, org_scope, billing_scope])
    db.flush()

    link = ResourceAction(resource_id=res.id, action_id=act.id)
    db.add(link)
    db.flush()
    perm = Permission(name="orders:read", description="Read orders", resource_action_id=link.id, status="Active", type="Resource action")
    db.add(perm)
    db.flush()

    db.add(RolePermission(role_id=role.id, permission_id=perm.id))
    db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by="admin"))
    db.commit()
    return db, role, org_scope, billing_scope


def test_role_scope_toggles_preserve_default_and_enforce_restrictions():
    db, role, org_scope, billing_scope = _seed_env()

    # 1. No role_scopes rows -> existing unrestricted flow preserved
    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="Organization")).decision == "ALLOW"
    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="Billing")).decision == "ALLOW"

    # 2. Restrict OrderReader to ONLY Organization via role_scopes toggle
    db.add(RoleScope(role_id=role.id, scope_id=org_scope.id))
    db.commit()

    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="Organization")).decision == "ALLOW"
    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="Billing")).decision == "DENY"
    assert evaluate_decision(db, DecisionRequest(appId="app-1", principal="alice", resource="orders", action="read", scope="")).decision == "DENY"
