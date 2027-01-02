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


# --- Consolidated from test_application_credentials_security.py ---

"""Focused security checks for application credentials and Vault access."""
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api import application as application_api
from app.core.db import get_central_db
from app.core.security import Principal, current_principal, require_admin
from app.main import app
from app.services import vault_client


@pytest.fixture
def credentials_client(monkeypatch):
    record = SimpleNamespace(
        id="primary", auth_method="None", encrypted_credentials=None,
        vault_enabled=False, vault_config={}, encrypted_vault_secret=None,
        access_key_prefix=None, access_key_hash=None, access_key_created_at=None,
    )
    database = SimpleNamespace(add=lambda _: None, commit=lambda: None)
    monkeypatch.setattr(application_api, "resolve_target_application", lambda *args, **kwargs: record)
    app.dependency_overrides[get_central_db] = lambda: database
    app.dependency_overrides[require_admin] = lambda: Principal(
        subject="admin", email=None, client_id=None, platform_admin=True, claims={}
    )
    try:
        yield TestClient(app), record
    finally:
        app.dependency_overrides.pop(get_central_db, None)
        app.dependency_overrides.pop(require_admin, None)


def test_credential_routes_require_authentication():
    client = TestClient(app)
    for method, path in (
        ("get", "/api/v1/application/credentials"),
        ("put", "/api/v1/application/credentials"),
        ("post", "/api/v1/application/vault/test"),
        ("post", "/api/v1/application/access-key/rotate"),
        ("delete", "/api/v1/application/access-key"),
    ):
        assert getattr(client, method)(path).status_code == 401


def test_non_admin_cannot_read_or_change_credentials(monkeypatch):
    class EmptyCentralSession:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def scalar(self, *_):
            return None

    monkeypatch.setattr("app.core.db.CentralSession", EmptyCentralSession)
    app.dependency_overrides[current_principal] = lambda: Principal(
        subject="non-admin", email=None, client_id=None, platform_admin=False, claims={}
    )
    try:
        client = TestClient(app)
        assert client.get("/api/v1/application/credentials").status_code == 403
        assert client.put("/api/v1/application/credentials", json={}).status_code == 403
        assert client.post("/api/v1/application/vault/test").status_code == 403
        assert client.post("/api/v1/application/access-key/rotate").status_code == 403
    finally:
        app.dependency_overrides.pop(current_principal, None)


def test_secrets_are_encrypted_and_never_serialized(credentials_client):
    client, record = credentials_client
    secret = "test-api-secret-unique-value"
    vault_token = "test-vault-token-unique-value"
    response = client.put("/api/v1/application/credentials", json={
        "authMethod": "API Key", "secretKey": secret,
        "vaultToken": vault_token, "vaultUrl": "https://vault.example.test",
    })
    assert response.status_code == 200, response.text
    assert secret not in record.encrypted_credentials
    assert vault_token not in record.encrypted_vault_secret
    assert vault_client.decrypt_dict(record.encrypted_credentials)["secretKey"] == secret
    assert vault_client.decrypt_dict(record.encrypted_vault_secret)["token"] == vault_token
    assert response.json()["hasSecretKey"] is True
    assert response.json()["hasVaultToken"] is True
    assert secret not in response.text and vault_token not in response.text
    summary = client.get("/api/v1/application/credentials")
    assert summary.status_code == 200
    assert secret not in summary.text and vault_token not in summary.text

    retained = client.put("/api/v1/application/credentials", json={
        "authMethod": "API Key", "secretKey": "", "vaultToken": "",
    })
    assert retained.status_code == 200
    assert vault_client.decrypt_dict(record.encrypted_credentials)["secretKey"] == secret
    assert vault_client.decrypt_dict(record.encrypted_vault_secret)["token"] == vault_token


def test_access_key_is_one_time_and_rotation_invalidates_old_key(credentials_client):
    client, record = credentials_client
    first = client.post("/api/v1/application/access-key/rotate")
    assert first.status_code == 200
    first_key = first.json()["accessKey"]
    assert first_key not in str(record.__dict__)
    assert vault_client.verify_access_key(first_key, record.access_key_hash)
    assert first_key not in client.get("/api/v1/application/credentials").text

    second = client.post("/api/v1/application/access-key/rotate")
    assert second.status_code == 200
    assert not vault_client.verify_access_key(first_key, record.access_key_hash)
    assert vault_client.verify_access_key(second.json()["accessKey"], record.access_key_hash)
    assert client.delete("/api/v1/application/access-key").status_code == 200
    assert not vault_client.verify_access_key(second.json()["accessKey"], record.access_key_hash)


def test_vault_reads_only_configured_path_without_exposing_secret(monkeypatch):
    secret = "vault-secret-unique-value"
    requests = []
    transport = httpx.MockTransport(lambda request: (
        requests.append(request),
        httpx.Response(200, json={"data": {"data": {"api_key": secret}}}),
    )[1])
    real_client = httpx.Client
    monkeypatch.setattr(vault_client.httpx, "Client", lambda **kwargs: real_client(transport=transport, **kwargs))
    config = {"url": "https://vault.example.test", "mount": "secret", "secretPath": "apps/demo", "authMethod": "Token"}
    result = vault_client.VaultClient(config, {"token": "test-token"}).test_connection()
    assert result["success"] is True
    assert secret not in str(result)
    assert [str(request.url) for request in requests] == ["https://vault.example.test/v1/secret/data/apps/demo"]
    assert requests[0].headers["X-Vault-Token"] == "test-token"
