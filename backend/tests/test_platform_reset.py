from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api import operations
from app.api.operations import PlatformResetRequest
from app.core.config import get_settings
from app.core.security import Principal, require_admin
from app.main import app
from app.models.central import Application, ApplicationDatabase
from app.services import platform_reset


APP_ID = "12345678-1234-1234-1234-123456789abc"
DB_NAME = "nexyom_app_12345678123412341234123456789abc"


class FakeCentral:
    def __init__(self, database_name=DB_NAME):
        self.applications = [SimpleNamespace(id=APP_ID)]
        self.databases = [SimpleNamespace(application_id=APP_ID, database_name=database_name)]
        self.executed = []
        self.added = []
        self.committed = False
        self.rolled_back = False

    def add(self, obj):
        self.added.append(obj)

    def execute(self, statement):
        self.executed.append(str(statement))

    def scalars(self, statement):
        text_sql = str(statement)
        if "pg_tables" in text_sql:
            return SimpleNamespace(all=lambda: [])
        entity = statement.column_descriptions[0]["entity"]
        rows = self.applications if entity is Application else self.databases if entity is ApplicationDatabase else []
        return SimpleNamespace(all=lambda: rows)

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True


class FakeAdminEngine:
    def __init__(self):
        self.statements = []
        self.disposed = False

    def connect(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def execute(self, statement):
        self.statements.append(str(statement))

    def dispose(self):
        self.disposed = True


def test_platform_reset_requires_authentication():
    assert TestClient(app).post("/api/v1/platform/reset", json={"confirmation": "FORMAT ALL DATA"}).status_code == 401


def test_platform_reset_rejects_database_only_admin():
    app.dependency_overrides[require_admin] = lambda: Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})
    try:
        response = TestClient(app).post("/api/v1/platform/reset", json={"confirmation": "FORMAT ALL DATA"})
    finally:
        app.dependency_overrides.pop(require_admin, None)
    assert response.status_code == 403


def test_platform_reset_accepts_keycloak_bootstrap_admin(monkeypatch):
    role = get_settings().bootstrap_admin_role
    actor = Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={"realm_access": {"roles": [role]}})
    app.dependency_overrides[require_admin] = lambda: actor
    monkeypatch.setattr(operations, "reset_platform_data", lambda central, subject: {"applicationsRemoved": 1, "tenantDatabasesRemoved": 1, "actor": subject})
    try:
        response = TestClient(app).post("/api/v1/platform/reset", json={"confirmation": "FORMAT ALL DATA"})
    finally:
        app.dependency_overrides.pop(require_admin, None)
    assert response.status_code == 200
    assert response.json()["actor"] == "admin"


def test_platform_reset_requires_exact_confirmation_phrase():
    with pytest.raises(ValidationError):
        PlatformResetRequest(confirmation="format all data")


def test_platform_reset_never_drops_unified_central_database(monkeypatch):
    central = FakeCentral(database_name="nexyom_platform")
    monkeypatch.setattr(platform_reset.cache, "invalidate_app", lambda app_id: None)
    monkeypatch.setattr(platform_reset, "create_engine", lambda *args, **kwargs: pytest.fail("must not drop unified central DB"))

    result = platform_reset.reset_platform_data(central, "admin-subject")
    assert result == {"applicationsRemoved": 1, "tenantDatabasesRemoved": 0}
    assert central.committed and not central.rolled_back


def test_platform_reset_drops_legacy_database_then_clears_tables(monkeypatch):
    central = FakeCentral()
    engine = FakeAdminEngine()
    invalidated = []
    monkeypatch.setattr(platform_reset.cache, "invalidate_app", invalidated.append)
    monkeypatch.setattr(platform_reset, "create_engine", lambda *args, **kwargs: engine)
    monkeypatch.setattr("app.services.audit_archive.archive_tenant_audit_events", lambda *args, **kwargs: {"archived": 0})
    from contextlib import nullcontext
    monkeypatch.setattr("app.services.tenants.tenant_session_factory", lambda url: (lambda: nullcontext(SimpleNamespace())))

    result = platform_reset.reset_platform_data(central, "admin-subject")
    assert result == {"applicationsRemoved": 1, "tenantDatabasesRemoved": 1}
    assert invalidated == [APP_ID]
    assert engine.statements == [f'DROP DATABASE IF EXISTS "{DB_NAME}" WITH (FORCE)']
    assert engine.disposed and central.committed and not central.rolled_back


def test_platform_reset_rejects_unexpected_database_name_before_drop(monkeypatch):
    central = FakeCentral(database_name="postgres")
    monkeypatch.setattr(platform_reset, "create_engine", lambda *args, **kwargs: pytest.fail("must not connect"))
    with pytest.raises(HTTPException) as error:
        platform_reset.reset_platform_data(central, "admin-subject")
    assert error.value.status_code == 409
    assert central.rolled_back and not central.committed


def test_platform_reset_stops_before_drop_if_cache_unavailable(monkeypatch):
    central = FakeCentral()
    monkeypatch.setattr(platform_reset.cache, "invalidate_app", lambda app_id: (_ for _ in ()).throw(RuntimeError("Redis down")))
    monkeypatch.setattr(platform_reset, "create_engine", lambda *args, **kwargs: pytest.fail("must not connect"))
    with pytest.raises(HTTPException) as error:
        platform_reset.reset_platform_data(central, "admin-subject")
    assert error.value.status_code == 503
    assert central.rolled_back and not central.committed
