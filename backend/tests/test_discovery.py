

# --- Consolidated from test_discovery_import_url.py ---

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
    def __init__(self, status_code: int, payload: dict, content: bytes | None = None):
        import json as _json
        self.status_code = status_code
        self._payload = payload
        self.headers = {}
        self.content = content if content is not None else _json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def iter_bytes(self):
        yield self.content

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

    def stream(self, method, url, headers=None, **kwargs):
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
    monkeypatch.setattr("app.services.scope_resolution.socket.getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))])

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


# --- Consolidated from test_bulk_mapping.py ---

from contextlib import contextmanager
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from app.api import discovery
from app.core.db import TenantBase, get_central_db
from app.core.security import Principal, require_admin
from app.main import app
from app.models.tenant import Action, AuditEvent, Resource, ResourceAction, ResourceEndpoint


def test_authentication_paths_are_excluded_without_excluding_business_routes():
    assert discovery.is_authentication_endpoint("/api/auth/login")
    assert discovery.is_authentication_endpoint("/api/auth/me")
    assert discovery.is_authentication_endpoint("/api/auth/signup")
    assert not discovery.is_authentication_endpoint("/api/health")
    assert not discovery.is_authentication_endpoint("/api/managers")


def test_bulk_mapping_is_atomic_and_application_scoped(monkeypatch):
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)
    resource = Resource(name="Orders", description="Order data", status="Active", type="API resource")
    action = Action(name="read", description="Read", status="Active", type="Action")
    db.add_all([resource, action])
    db.flush()
    link = ResourceAction(resource_id=resource.id, action_id=action.id)
    db.add(link)
    db.flush()
    first = ResourceEndpoint(method="GET", path="/orders", operation="List orders")
    second = ResourceEndpoint(method="GET", path="/orders/{id}", operation="Get order")
    third = ResourceEndpoint(method="GET", path="/orders/search", operation="Search orders")
    auth = ResourceEndpoint(method="POST", path="/api/auth/login", operation="Login", resource_action_id=link.id)
    db.add_all([first, second, third, auth])
    db.commit()
    invalidations: list[str] = []

    @contextmanager
    def scoped_db(app_id, central):
        assert app_id == "app-a"
        yield db

    monkeypatch.setattr(discovery, "tenant_db", scoped_db)
    monkeypatch.setattr(discovery, "resolve_app_id", lambda app_id, central: app_id)
    monkeypatch.setattr("app.services.tenants.resolve_request_app_id", lambda *a, **kw: kw.get("explicit_app_id") or "app-a")
    monkeypatch.setattr("app.core.security.require_tenant_access", lambda *a, **kw: None)
    monkeypatch.setattr(discovery.cache, "invalidate_app", invalidations.append)
    actor = Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})
    app.dependency_overrides[require_admin] = lambda: actor
    app.dependency_overrides[get_central_db] = lambda: db
    try:
        client = TestClient(app)
        response = client.post("/api/v1/endpoints/bulk-map", json={"appId":"app-a", "ids":[first.id, second.id], "resource":"Orders", "action":"read"})
        assert response.status_code == 200, response.text
        assert response.json()["mapped"] == 2
        assert db.get(ResourceEndpoint, first.id).resource_action_id == link.id
        assert db.get(ResourceEndpoint, second.id).resource_action_id == link.id
        assert invalidations == ["app-a"]
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == "endpoint:bulk-map")) is not None

        listed = client.get("/api/v1/endpoints", params={"appId":"app-a"})
        assert listed.status_code == 200
        login = next(item for item in listed.json() if item["id"] == auth.id)
        assert login["status"] == "Excluded"
        assert not login["resource"] and not login["action"]

        missing = client.post("/api/v1/endpoints/bulk-map", json={"appId":"app-a", "ids":[third.id, "other-app-endpoint"], "resource":"Orders", "action":"read"})
        assert missing.status_code == 404
        assert db.get(ResourceEndpoint, third.id).resource_action_id is None
        assert invalidations == ["app-a"]

        excluded = client.post("/api/v1/endpoints/bulk-map", json={"appId":"app-a", "ids":[third.id, auth.id], "resource":"Orders", "action":"read"})
        assert excluded.status_code == 422
        assert db.get(ResourceEndpoint, third.id).resource_action_id is None
        assert client.patch(f"/api/v1/endpoints/{auth.id}", params={"appId":"app-a"}, json={"resource":"Orders", "action":"read"}).status_code == 422

        duplicates = client.post("/api/v1/endpoints/bulk-map", json={"appId":"app-a", "ids":[third.id, third.id], "resource":"Orders", "action":"read"})
        assert duplicates.status_code == 422
        assert db.get(ResourceEndpoint, third.id).resource_action_id is None
    finally:
        app.dependency_overrides.clear()
        db.close()


def test_endpoints_pagination_over_400_and_url_streaming_security(monkeypatch):
    from app.core.url_validation import validate_http_url
    from app.services import tenants as tenants_svc
    import pytest

    # 1. IPv4-mapped IPv6 metadata address MUST be blocked
    with pytest.raises(ValueError):
        validate_http_url("http://[::ffff:169.254.169.254]/latest/meta-data/", "OpenAPI")

    # 2. Pagination over 420 endpoints returns accurate X-Total-Count and zero duplicates across pages
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    db = Session(engine, expire_on_commit=False)
    for i in range(420):
        db.add(ResourceEndpoint(method="GET", path=f"/api/items/{i:04d}", operation=f"Item {i}", source="openapi", sync_status="Active"))
    db.commit()

    @contextmanager
    def scoped_db(app_id, central):
        yield db

    monkeypatch.setattr(discovery, "tenant_db", scoped_db)
    monkeypatch.setattr(tenants_svc, "resolve_request_app_id", lambda *a, **kw: "app-a")
    monkeypatch.setattr("app.core.security.require_tenant_access", lambda *a, **kw: None)
    app.dependency_overrides[require_admin] = lambda: Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})
    app.dependency_overrides[get_central_db] = lambda: db
    try:
        client = TestClient(app)
        seen_ids = set()
        for page in range(1, 6):
            r = client.get("/api/v1/endpoints", params={"appId": "app-a", "page": page, "page_size": 100})
            assert r.status_code == 200
            assert r.headers.get("X-Total-Count") == "420"
            items = r.json()
            for it in items:
                assert it["id"] not in seen_ids
                seen_ids.add(it["id"])
        assert len(seen_ids) == 420

        # 3. Streaming OpenAPI download aborts with 413 when body exceeds 5 MB
        class _OversizedStream:
            status_code = 200
            headers = {}
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def iter_bytes(self):
                for _ in range(10):
                    yield b"x" * (1024 * 1024)

        class _FakeClient:
            def __init__(self, **kw): pass
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def stream(self, *a, **kw): return _OversizedStream()

        monkeypatch.setattr(discovery.httpx, "Client", _FakeClient)
        monkeypatch.setattr("app.services.scope_resolution.socket.getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))])
        big = client.post("/api/v1/endpoints/import-url", json={"appId": "app-a", "url": "https://example.com/openapi.json"})
        assert big.status_code == 413

        # 4. Disabling TLS certificate verification MUST be rejected in production
        from types import SimpleNamespace
        monkeypatch.setattr("app.core.config.get_settings", lambda: SimpleNamespace(environment="production"))
        insecure = client.post("/api/v1/endpoints/import-url", json={"appId": "app-a", "url": "https://example.com/openapi.json", "verifyTls": False})
        assert insecure.status_code == 422
    finally:
        app.dependency_overrides.clear()
        db.close()
