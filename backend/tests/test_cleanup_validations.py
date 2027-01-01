"""Targeted verification tests for legacy cleanup, dynamic actions, dynamic Alembic head, and prod config guard."""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api import rbac
from app.core.config import Settings
from app.core.db import TenantBase
from app.models import tenant as t
from app.services import catalog, tenants


def test_dead_scope_tier_symbols_removed():
    assert not hasattr(rbac, "_ROLE_SETTINGS_CATALOG")
    assert not hasattr(rbac, "_TIER_RANK")
    assert not hasattr(rbac, "_level_to_tier")


def test_dynamic_permission_accepts_custom_action_and_rejects_unsupported():
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)

    res = t.Resource(name="invoices", status="Active", type="API resource")
    act_custom = t.Action(name="export", status="Active", type="Action")
    act_other = t.Action(name="purge", status="Active", type="Action")
    db.add_all([res, act_custom, act_other])
    db.flush()
    db.add(t.ResourceAction(resource_id=res.id, action_id=act_custom.id))
    db.flush()

    # Supported custom action succeeds
    perm_ok = t.Permission(name="invoices:export", detail="export", config={"mapping": "invoices"}, status="Active", type="Resource action")
    db.add(perm_ok)
    db.flush()
    catalog._sync_permission(db, perm_ok)
    assert perm_ok.name == "invoices:export"

    # Unsupported resource-action combination is rejected (422)
    perm_bad = t.Permission(name="invoices:purge", detail="purge", config={"mapping": "invoices"}, status="Active", type="Resource action")
    db.add(perm_bad)
    db.flush()
    with pytest.raises(HTTPException) as exc:
        catalog._sync_permission(db, perm_bad)
    assert exc.value.status_code == 422


def test_resolve_tenant_migration_head_and_error_guards(monkeypatch):
    head = tenants.resolve_tenant_migration_head()
    assert head == "tenant_0012"

    monkeypatch.setattr(tenants.ScriptDirectory, "from_config", lambda _cfg: SimpleNamespace(get_heads=lambda: []))
    with pytest.raises(RuntimeError, match="No tenant Alembic migration head"):
        tenants.resolve_tenant_migration_head()

    monkeypatch.setattr(tenants.ScriptDirectory, "from_config", lambda _cfg: SimpleNamespace(get_heads=lambda: ["h1", "h2"]))
    with pytest.raises(RuntimeError, match="Multiple tenant Alembic migration heads"):
        tenants.resolve_tenant_migration_head()


def test_production_config_rejects_dev_defaults_and_accepts_prod_values():
    with pytest.raises(ValidationError, match="Invalid production configuration"):
        Settings(environment="production", _env_file=None)

    ok = Settings(
        environment="production",
        _env_file=None,
        central_database_url="postgresql+psycopg://app:strong-secret@rds.internal:5432/nexyom",
        tenant_database_password="strong-secret-password",
        redis_url="rediss://redis.internal:6379/0",
        fernet_key="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
        keycloak_url="https://auth.example.com",
        keycloak_issuer_url="https://auth.example.com",
        cors_origins="https://rbac.example.com",
    )
    assert ok.environment == "production"
