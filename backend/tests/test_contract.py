from fastapi.testclient import TestClient
from app.main import app
from app.core.db import CentralBase, TenantBase


def test_requested_tables_are_in_separate_metadata():
    assert {"applications", "application_databases", "platform_users", "identity_providers", "platform_audit_logs"}.issubset(CentralBase.metadata.tables)
    assert {"users", "groups", "application_access_roles", "permissions", "role_permissions", "user_role_assignments", "external_role_mappings", "resources", "actions", "policies", "authorization_decisions"}.issubset(TenantBase.metadata.tables)
    assert "users" not in CentralBase.metadata.tables
    assert "applications" not in TenantBase.metadata.tables


def test_versioned_contract_and_protected_routes():
    paths = app.openapi()["paths"]
    assert "/api/v1/records/{kind}" in paths
    assert "/api/v1/decisions" in paths
    assert "/api/v1/endpoints/import" in paths
    client = TestClient(app)
    assert client.get("/health/live").status_code == 200
    assert client.get("/api/v1/records/applications").status_code == 401
