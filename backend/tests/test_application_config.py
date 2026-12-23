import pytest
import httpx
from types import SimpleNamespace
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import Session
from app.api.schemas import ApplicationIntegrationConfig, RecordWrite
from app.core.security import Principal
from app.services import catalog
from app.main import app


def valid_config(**overrides):
    return {"url":"", "clientId":"", "environment":"Development", "backendBaseUrl":"http://localhost:8001", "backendFramework":"FastAPI", "integrationMethod":"Middleware", "healthCheckEndpoint":"/health/ready", **overrides}


def test_application_integration_fields_are_normalized_and_optional_values_remain_optional():
    config = ApplicationIntegrationConfig.model_validate(valid_config(backendBaseUrl="http://localhost:8001/", backendFramework=" FastAPI "))
    assert config.backendBaseUrl == "http://localhost:8001"
    assert config.backendFramework == "FastAPI"
    assert config.url == ""
    assert config.healthCheckEndpoint == "/health/ready"


def test_production_requires_https_and_health_check_is_relative():
    with pytest.raises(ValidationError):
        ApplicationIntegrationConfig.model_validate(valid_config(environment="Production"))
    with pytest.raises(ValidationError):
        ApplicationIntegrationConfig.model_validate(valid_config(healthCheckEndpoint="http://internal/health"))
    assert ApplicationIntegrationConfig.model_validate(valid_config(environment="Production", backendBaseUrl="https://api.example.com")).environment == "Production"


def test_invalid_application_config_is_rejected_before_database_provisioning(monkeypatch):
    provisioned = []
    monkeypatch.setattr(catalog, "provision_database", lambda *args: provisioned.append(True))
    actor = Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})
    body = RecordWrite(name="Example App", description="Example application", status="Active", type="Internal", config={"environment":"Development"})
    with pytest.raises(HTTPException) as exc:
        catalog.create_record("applications", body, Session(), actor)
    assert exc.value.status_code == 422
    assert not provisioned


@pytest.mark.parametrize("status,success", [(200, True), (404, False), (503, False), (302, False)])
def test_application_connection_check_reports_health_status(monkeypatch, status, success):
    app = SimpleNamespace(config=valid_config(backendBaseUrl="http://example.test", healthCheckEndpoint="/health"))
    central = SimpleNamespace(get=lambda model, id: app)
    real_client = httpx.Client
    checked = []
    transport = httpx.MockTransport(lambda request: (checked.append(str(request.url)), httpx.Response(status))[1])
    monkeypatch.setattr(catalog.httpx, "Client", lambda **kwargs: real_client(transport=transport, **kwargs))

    result = catalog.check_application_connection("app-id", central)

    assert result["success"] is success
    assert result["statusCode"] == status
    assert checked == ["http://example.test/health"]


def test_application_connection_check_reports_missing_and_unreachable_backend(monkeypatch):
    app = SimpleNamespace(config=valid_config(healthCheckEndpoint=""))
    central = SimpleNamespace(get=lambda model, id: app)
    assert catalog.check_application_connection("app-id", central)["success"] is False

    app.config = valid_config(backendBaseUrl="http://example.test", healthCheckEndpoint="/health")
    real_client = httpx.Client
    transport = httpx.MockTransport(lambda request: (_ for _ in ()).throw(httpx.ConnectError("unreachable")))
    monkeypatch.setattr(catalog.httpx, "Client", lambda **kwargs: real_client(transport=transport, **kwargs))
    result = catalog.check_application_connection("app-id", central)
    assert result["success"] is False
    assert result["statusCode"] is None


def test_application_connection_check_rejects_cross_origin_health_path():
    app = SimpleNamespace(config=valid_config(healthCheckEndpoint="//other.test/health"))
    central = SimpleNamespace(get=lambda model, id: app)
    result = catalog.check_application_connection("app-id", central)
    assert result["success"] is False
    assert result["statusCode"] is None


def test_application_connection_check_requires_authentication():
    response = TestClient(app).post("/api/v1/records/applications/app-id/connection-check")
    assert response.status_code == 401
