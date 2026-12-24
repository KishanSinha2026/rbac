from contextlib import contextmanager
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api import discovery
from app.core.db import TenantBase, get_central_db
from app.core.security import Principal, require_admin
from app.main import app
from app.models.tenant import Action, Resource, ResourceAction, ResourceEndpoint


def _setup_db():
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    return Session(engine, expire_on_commit=False)


class _FakeResp:
    def __init__(self, status_code: int, payload: dict, content: bytes = b"{}"):
        self.status_code = status_code
        self._payload = payload
        self.content = content

    def json(self):
        return self._payload


class _FakeClient:
    def __init__(self, response: _FakeResp):
        self.response = response

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url, headers=None):
        return self.response


def test_import_openapi_url_auto_maps_verbs_and_blocks_metadata(monkeypatch):
    db = _setup_db()
    invalidations: list[str] = []

    @contextmanager
    def scoped_db(app_id, central):
        yield db

    monkeypatch.setattr(discovery, "resolve_app_id", lambda app_id, central: "app-direct")
    monkeypatch.setattr(discovery, "tenant_db", scoped_db)
    monkeypatch.setattr(discovery.cache, "invalidate_app", invalidations.append)

    sample_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Orders API"},
        "paths": {
            "/api/orders": {
                "get": {"summary": "List orders"},
                "post": {"summary": "Create order"},
            }
        },
    }
    monkeypatch.setattr(discovery.httpx, "Client", lambda **kwargs: _FakeClient(_FakeResp(200, sample_spec)))

    actor = Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})
    app.dependency_overrides[require_admin] = lambda: actor
    app.dependency_overrides[get_central_db] = lambda: db
    try:
        client = TestClient(app)
        resp = client.post(
            "/api/v1/endpoints/import-url",
            json={"appId": "primary", "url": "https://api.example.com/openapi.json"},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["imported"] == 2
        assert invalidations == ["app-direct"]

        eps = db.scalars(select(ResourceEndpoint)).all()
        assert len(eps) == 2
        actions_by_method = {}
        for ep in eps:
            link = db.get(ResourceAction, ep.resource_action_id)
            assert link is not None
            assert db.get(Resource, link.resource_id).name == "orders"
            actions_by_method[ep.method] = db.get(Action, link.action_id).name
        assert actions_by_method == {"GET": "read", "POST": "write"}

        blocked = client.post(
            "/api/v1/endpoints/import-url",
            json={"appId": "primary", "url": "http://169.254.169.254/latest/meta-data"},
        )
        assert blocked.status_code == 422

        invalid = client.post(
            "/api/v1/endpoints/import-url",
            json={"appId": "primary", "url": "ftp://api.example.com/openapi.json"},
        )
        assert invalid.status_code == 422
    finally:
        app.dependency_overrides.clear()


def test_import_openapi_url_rejects_non_admin():
    db = _setup_db()

    def deny():
        raise HTTPException(status_code=403, detail="Admin required")

    app.dependency_overrides[require_admin] = deny
    app.dependency_overrides[get_central_db] = lambda: db
    try:
        client = TestClient(app)
        resp = client.post(
            "/api/v1/endpoints/import-url",
            json={"appId": "primary", "url": "https://api.example.com/openapi.json"},
        )
        assert resp.status_code == 403
    finally:
        app.dependency_overrides.clear()
