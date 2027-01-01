import os
from uuid import uuid4
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.core.security import Principal, current_principal, require_admin


pytestmark = pytest.mark.skipif(os.getenv("NEXYOM_INTEGRATION") != "1", reason="Requires PostgreSQL and Redis")


def test_application_provisioning_and_decision_flow():
    actor = Principal(subject="integration-admin", email="admin@example.com", client_id="test", platform_admin=True, claims={})
    app.dependency_overrides[require_admin] = lambda: actor
    app.dependency_overrides[current_principal] = lambda: actor
    try:
        client = TestClient(app)
        name = f"Integration {uuid4().hex[:8]}"
        app_cfg = {
            "environment": "Development",
            "backendBaseUrl": "http://localhost:9000",
            "backendFramework": "FastAPI",
            "integrationMethod": "Middleware",
            "healthCheckEndpoint": "/health/live",
        }
        created = client.post("/api/v1/records/applications", json={"name": name, "description": "Tenant isolation integration test", "status": "Active", "type": "Internal", "config": app_cfg})
        assert created.status_code == 201, created.text
        app_id = created.json()["id"]
        resource = client.post("/api/v1/records/resources", json={"name": "Invoices", "description": "Invoice records", "status": "Active", "type": "API resource", "appId": app_id, "tags": ["read", "approve"]})
        assert resource.status_code == 201, resource.text
        role = client.post("/api/v1/records/roles", json={"name": "Invoice Reader", "description": "Read invoice records", "status": "Active", "type": "Custom", "appId": app_id, "tags": ["invoices:read"]})
        assert role.status_code == 201, role.text
        user = client.post("/api/v1/records/users", json={"name": "Casey Reader", "description": "casey@example.com", "status": "Active", "type": "Human", "appId": app_id, "owner": "Invoice Reader"})
        assert user.status_code == 201, user.text
        decision = client.post("/api/v1/decisions", json={"appId": app_id, "principal": "casey@example.com", "resource": "Invoices", "action": "read", "scope": ""})
        assert decision.status_code == 200, decision.text
        assert decision.json()["decision"] == "ALLOW"
        denied = client.post("/api/v1/decisions", json={"appId": app_id, "principal": "casey@example.com", "resource": "Invoices", "action": "approve", "scope": ""})
        assert denied.status_code == 200, denied.text
        assert denied.json()["decision"] == "DENY"
        other_app = client.post("/api/v1/records/applications", json={"name": f"Other {uuid4().hex[:8]}", "description": "Isolation check", "status": "Active", "type": "Internal", "config": app_cfg})
        assert other_app.status_code == 201, other_app.text
        isolated = client.get("/api/v1/records/users", params={"appId": other_app.json()["id"]})
        assert isolated.status_code == 200
        assert isolated.json() == []
    finally:
        app.dependency_overrides.clear()
