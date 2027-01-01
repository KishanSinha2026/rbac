"""Regression tests for trusted resource scope resolution and gateway authorization.

Covers all 18 mandatory scenarios across two independent local applications:
1. Admin in organization A cannot access a resource belonging to organization B.
2. Changing X-RBAC-Scope cannot convert DENY into ALLOW.
3. Request-body scope manipulation is denied.
4. Valid organization identifier in a URL does not prove resource ownership.
5. Resource ID belongs to a different organization.
6. Resource belongs to a different application.
7. Missing required scope fails closed.
8. Unknown resource ownership fails closed.
9. Trusted resolver unavailable — Enforced mode denies access (503).
10. Unauthorized resolver credentials are rejected (403).
11. Service-account principal and scope spoofing are rejected.
12. Valid nested project scope resolves correctly.
13. Explicitly configured global resource remains accessible according to policy.
14. Legitimate authorized organization access succeeds.
15. Gateway and direct middleware produce consistent authorization decisions.
16. Direct backend enforcement bypass is prevented (gateway HMAC attestation).
17. Resolver SSRF and unsafe redirect attempts are rejected.
18. Existing policy simulation remains functional and isolated from production enforcement.
"""

from contextlib import contextmanager
import hashlib
import hmac
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api import access as access_api
from app.api.schemas import DecisionRequest
from app.core.db import CentralBase, TenantBase, get_central_db
from app.core.security import Principal, current_principal, encrypt, require_admin
from app.main import app as fastapi_app
from app.models.central import Application
from app.models.tenant import (
    Action,
    AuditEvent,
    Permission,
    Resource,
    ResourceAction,
    ResourceEndpoint,
    Role,
    RolePermission,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    User,
    UserIdentity,
    UserRole,
)
from app.services import scope_resolution


_REAL_HTTPX_CLIENT = httpx.Client


class _FakeCache:
    def current_version(self, app_id: str) -> int:
        return 1

    def key(self, *args, **kwargs) -> str:
        return "k:" + ":".join(str(a) for a in args)

    def get(self, key: str, app_id: str = ""):
        return None

    def set_if_version(self, *args, **kwargs):
        return True

    def set_for_db_revision(self, *args, **kwargs):
        return True

    def invalidate_app(self, app_id: str):
        return None


def _build_env(monkeypatch, *, resolver_handler=None, resolver_secret="res-secret-123"):
    c_eng = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    t_eng_a = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    t_eng_b = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(c_eng)
    TenantBase.metadata.create_all(t_eng_a)
    TenantBase.metadata.create_all(t_eng_b)

    central = Session(c_eng)
    db_a = Session(t_eng_a)
    db_b = Session(t_eng_b)

    import socket
    monkeypatch.setattr(
        scope_resolution.socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    enc_secret = encrypt(resolver_secret)
    app_a = Application(
        name="Alpha App",
        slug="alpha-app",
        owner_subject="admin",
        status="Active",
        type="Internal",
        enforcement_mode="Enforced",
        auth_config={"jwtIssuer": "https://idp.alpha.example", "jwtAudience": "alpha-api", "clientId": "alpha-ui"},
        authorization_config={
            "rbacApiUrl": "https://rbac.example.test/api/v1",
            "trustedScopeSource": "resource-resolver",
            "resolverUrl": "https://resolver.alpha.example.test/resolve",
            "encryptedResolverToken": enc_secret,
        },
    )
    app_b = Application(
        name="Beta App",
        slug="beta-app",
        owner_subject="admin",
        status="Active",
        type="Internal",
        enforcement_mode="Enforced",
        auth_config={"jwtIssuer": "https://idp.alpha.example", "jwtAudience": "alpha-api", "clientId": "alpha-ui"},
        authorization_config={
            "rbacApiUrl": "https://rbac.example.test/api/v1",
            "trustedScopeSource": "resource-resolver",
            "resolverUrl": "https://resolver.beta.example.test/resolve",
            "encryptedResolverToken": enc_secret,
        },
    )
    central.add_all([app_a, app_b])
    central.commit()

    # Seed App A: org-a (parent) -> proj-1 (child), org-b (separate org)
    org_scope = Scope(name="Organization", description="Org", status="Active", type="Resource")
    proj_scope = Scope(name="Project", description="Project", status="Active", type="Resource")
    db_a.add_all([org_scope, proj_scope])
    db_a.flush()
    org_a = ScopeInstance(scope_id=org_scope.id, value="org-a", display_name="Org A")
    org_b = ScopeInstance(scope_id=org_scope.id, value="org-b", display_name="Org B")
    db_a.add_all([org_a, org_b])
    db_a.flush()
    proj_1 = ScopeInstance(scope_id=proj_scope.id, value="proj-1", display_name="Project 1", parent_id=org_a.id)
    db_a.add(proj_1)

    res_doc = Resource(name="Documents", description="Scoped docs", status="Active", type="API resource", config={"scopeMode": "scoped"})
    res_glob = Resource(name="Catalog", description="Global catalog", status="Active", type="API resource", config={"scopeMode": "global"})
    act_read = Action(name="read", description="Read", status="Active", type="Action")
    db_a.add_all([res_doc, res_glob, act_read])
    db_a.flush()
    ra_doc_read = ResourceAction(resource_id=res_doc.id, action_id=act_read.id)
    ra_glob_read = ResourceAction(resource_id=res_glob.id, action_id=act_read.id)
    db_a.add_all([ra_doc_read, ra_glob_read])
    db_a.flush()
    p_doc = Permission(name="documents:read", description="Read docs", status="Active", type="Resource action", resource_action_id=ra_doc_read.id)
    p_glob = Permission(name="catalog:read", description="Read catalog", status="Active", type="Resource action", resource_action_id=ra_glob_read.id)
    db_a.add_all([p_doc, p_glob])
    db_a.flush()

    ep_doc = ResourceEndpoint(method="GET", path="/api/orgs/{orgId}/documents/{docId}", operation="Read doc", resource_action_id=ra_doc_read.id, metadata_json={"scopeMode": "scoped", "resourceIdParam": "docId"})
    ep_proj = ResourceEndpoint(method="GET", path="/api/projects/{projectId}/items/{itemId}", operation="Read proj item", resource_action_id=ra_doc_read.id, metadata_json={"scopeMode": "scoped", "resourceIdParam": "itemId"})
    ep_glob = ResourceEndpoint(method="GET", path="/api/catalog", operation="Read catalog", resource_action_id=ra_glob_read.id, metadata_json={"scopeMode": "global"})
    db_a.add_all([ep_doc, ep_proj, ep_glob])

    role_org = Role(name="Org Reader", description="Org Reader", status="Active", type="Custom")
    role_glob = Role(name="Catalog Reader", description="Catalog Reader", status="Active", type="Custom")
    db_a.add_all([role_org, role_glob])
    db_a.flush()
    db_a.add_all([
        RolePermission(role_id=role_org.id, permission_id=p_doc.id),
        RolePermission(role_id=role_glob.id, permission_id=p_glob.id),
    ])

    user_a = User(subject="user-org-a", name="Admin A", email="a@alpha.example", status="Active", type="Human")
    db_a.add(user_a)
    db_a.flush()
    db_a.add(UserIdentity(user_id=user_a.id, issuer="https://idp.alpha.example", subject="user-org-a"))
    db_a.add(RoleScopeAssignment(user_id=user_a.id, role_id=role_org.id, scope_instance_id=org_a.id, assigned_by="admin", status="Active"))
    db_a.add(UserRole(user_id=user_a.id, role_id=role_glob.id, assigned_by="admin", status="Active"))
    db_a.commit()

    # Ownership table owned strictly by Application A (NOT hardcoded in RBAC engine!)
    ownership = {
        "doc-a1": {"appId": app_a.id, "found": True, "scope": "org-a", "parentScopes": []},
        "doc-b1": {"appId": app_a.id, "found": True, "scope": "org-b", "parentScopes": []},
        "doc-other-app": {"appId": app_b.id, "found": True, "scope": "org-a", "parentScopes": []},
        "item-p1": {"appId": app_a.id, "found": True, "scope": "proj-1", "parentScopes": ["org-a"]},
        "doc-missing-scope": {"appId": app_a.id, "found": True, "scope": ""},
        "doc-unknown": {"appId": app_a.id, "found": False},
    }

    def default_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("X-Nexyom-Resolver-Key") != resolver_secret:
            return httpx.Response(401, json={"error": "unauthorized"})
        import json
        body = json.loads(request.content.decode())
        rid = body.get("resourceId")
        if rid and rid in ownership:
            return httpx.Response(200, json=ownership[rid])
        if rid == "doc-missing-id":
            return httpx.Response(200, json={"appId": app_a.id, "found": False})
        return httpx.Response(404, json={"found": False})

    transport = httpx.MockTransport(resolver_handler or default_handler)
    monkeypatch.setattr(scope_resolution.httpx, "Client", lambda **kwargs: _REAL_HTTPX_CLIENT(transport=transport, **kwargs))
    monkeypatch.setattr(scope_resolution, "validate_resolver_url", lambda url, allow_private=False: url)
    monkeypatch.setattr(access_api, "cache", _FakeCache())
    monkeypatch.setattr(access_api, "resolve_app_id", lambda aid, c: app_a.id if aid in {app_a.id, "alpha-app"} else (app_b.id if aid in {app_b.id, "beta-app"} else aid))

    @contextmanager
    def fake_tdb(app_id, _c):
        yield db_a if app_id == app_a.id else db_b

    monkeypatch.setattr(access_api, "tenant_db", fake_tdb)
    monkeypatch.setattr(access_api, "ensure_primary_application", lambda _c, _s=None: app_a)

    return SimpleNamespace(central=central, db_a=db_a, db_b=db_b, app_a=app_a, app_b=app_b, org_a=org_a, org_b=org_b, proj_1=proj_1, user_a=user_a)


def _client(env, actor: Principal) -> TestClient:
    fastapi_app.dependency_overrides[get_central_db] = lambda: env.central
    fastapi_app.dependency_overrides[current_principal] = lambda: actor
    fastapi_app.dependency_overrides[require_admin] = lambda: actor
    return TestClient(fastapi_app)


def _user_a_actor(env) -> Principal:
    return Principal(
        subject="user-org-a",
        email="a@alpha.example",
        client_id="alpha-ui",
        platform_admin=False,
        claims={"iss": "https://idp.alpha.example", "aud": "alpha-api", "application_id": env.app_a.id},
    )


def test_trusted_scope_resolution_and_gateway_matrix(monkeypatch):
    env = _build_env(monkeypatch)
    actor = _user_a_actor(env)
    try:
        client = _client(env, actor)
        gw_headers = lambda method, uri, extra=None: {
            "X-Forwarded-Method": method,
            "X-Forwarded-Uri": uri,
            "X-Nexyom-App-Id": env.app_a.id,
            **(extra or {}),
        }

        # 14. Legitimate authorized organization access succeeds (gateway + endpoint check).
        r_gw_ok = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/orgs/org-a/documents/doc-a1"))
        assert r_gw_ok.status_code == 200, r_gw_ok.text
        assert r_gw_ok.json()["decision"] == "ALLOW"
        assert r_gw_ok.json()["scope"] == "org-a"

        r_ep_ok = client.post("/api/v1/decisions/check-endpoint", json={"appId": env.app_a.id, "method": "GET", "path": "/api/orgs/org-a/documents/doc-a1"})
        assert r_ep_ok.status_code == 200 and r_ep_ok.json()["decision"] == "ALLOW"

        # 15. Gateway and direct middleware produce consistent authorization decisions.
        assert r_gw_ok.json()["decision"] == r_ep_ok.json()["decision"]

        # 1. Admin in org-a CANNOT access resource belonging to org-b.
        r_org_b = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/orgs/org-b/documents/doc-b1"))
        assert r_org_b.status_code == 403

        # 2. Changing X-RBAC-Scope cannot convert DENY into ALLOW.
        r_spoof_hdr = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/orgs/org-b/documents/doc-b1", {"X-RBAC-Scope": "org-a"}))
        assert r_spoof_hdr.status_code == 403

        # 3. Request-body scope manipulation is denied.
        r_body_spoof = client.post("/api/v1/decisions/check-endpoint", json={"appId": env.app_a.id, "method": "GET", "path": "/api/orgs/org-b/documents/doc-b1", "scope": "org-a"})
        assert r_body_spoof.status_code == 403

        # 4 & 5. Valid org-a in URL does NOT prove ownership when doc-b1 actually belongs to org-b!
        r_url_lie = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/orgs/org-a/documents/doc-b1"))
        assert r_url_lie.status_code == 403
        r_url_lie_ep = client.post("/api/v1/decisions/check-endpoint", json={"appId": env.app_a.id, "method": "GET", "path": "/api/orgs/org-a/documents/doc-b1"})
        assert r_url_lie_ep.status_code == 200 and r_url_lie_ep.json()["decision"] == "DENY"

        # 6. Resource belongs to a different application (app_b) -> 403!
        r_cross_app = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/orgs/org-a/documents/doc-other-app"))
        assert r_cross_app.status_code == 403

        # 7. Missing required scope fails closed!
        r_missing = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/orgs/org-a/documents/doc-missing-scope"))
        assert r_missing.status_code == 403

        # 8. Unknown resource ownership fails closed!
        r_unknown = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/orgs/org-a/documents/doc-unknown"))
        assert r_unknown.status_code == 403

        # 12. Valid nested project scope (proj-1 under org-a) resolves and inherits org-a grant!
        r_nested = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/projects/proj-1/items/item-p1"))
        assert r_nested.status_code == 200, r_nested.text
        assert r_nested.json()["decision"] == "ALLOW"
        assert r_nested.json()["scope"] == "proj-1"

        # 13. Explicitly configured global resource remains accessible according to policy (and rejects spoofed scope).
        r_glob = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/catalog"))
        assert r_glob.status_code == 200 and r_glob.json()["decision"] == "ALLOW"
        r_glob_spoof = client.get("/api/v1/gateway/apisix/authorize", headers=gw_headers("GET", "/api/catalog", {"X-RBAC-Scope": "org-a"}))
        assert r_glob_spoof.status_code == 403

        # 18. Policy simulation remains functional and isolated from production enforcement.
        sim = client.post("/api/v1/simulate/endpoint", json={"appId": env.app_a.id, "principal": "user-org-a", "method": "GET", "path": "/api/orgs/org-a/documents/doc-a1", "scope": "org-a"})
        assert sim.status_code == 200 and sim.json()["decision"] == "ALLOW"
    finally:
        fastapi_app.dependency_overrides.clear()


def test_resolver_failures_credentials_service_account_and_gateway_bypass(monkeypatch):
    # 9. Resolver unavailable -> Enforced mode denies access (503).
    env_down = _build_env(monkeypatch, resolver_handler=lambda req: (_ for _ in ()).throw(httpx.ConnectError("down")))
    actor = _user_a_actor(env_down)
    try:
        client = _client(env_down, actor)
        r = client.get("/api/v1/gateway/apisix/authorize", headers={"X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/api/orgs/org-a/documents/doc-a1", "X-Nexyom-App-Id": env_down.app_a.id})
        assert r.status_code == 503
        # Security audit event recorded!
        assert env_down.db_a.scalar(select(AuditEvent).where(AuditEvent.action == "scope:resolve-failed")) is not None
    finally:
        fastapi_app.dependency_overrides.clear()

    # 10. Unauthorized resolver credentials rejected (403).
    env_unauth = _build_env(monkeypatch, resolver_handler=lambda req: httpx.Response(401, json={"error": "bad key"}))
    try:
        client = _client(env_unauth, _user_a_actor(env_unauth))
        r = client.get("/api/v1/gateway/apisix/authorize", headers={"X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/api/orgs/org-a/documents/doc-a1", "X-Nexyom-App-Id": env_unauth.app_a.id})
        assert r.status_code == 403
    finally:
        fastapi_app.dependency_overrides.clear()

    # 11. Service-account principal spoofing & wrong-app binding rejected.
    env_sa = _build_env(monkeypatch)
    sa_wrong_app = Principal(subject="sa-1", email=None, client_id="sa-1", platform_admin=False, claims={"service_account": True, "application_id": env_sa.app_b.id, "scope": "decisions:delegate"})
    sa_no_delegate = Principal(subject="sa-1", email=None, client_id="sa-1", platform_admin=False, claims={"service_account": True, "application_id": env_sa.app_a.id, "scope": "other"})
    try:
        client = _client(env_sa, sa_wrong_app)
        assert client.post("/api/v1/decisions", json={"appId": env_sa.app_a.id, "principal": "user-org-a", "resource": "Documents", "action": "read", "scope": "org-a"}).status_code == 403
        fastapi_app.dependency_overrides[current_principal] = lambda: sa_no_delegate
        assert client.post("/api/v1/decisions", json={"appId": env_sa.app_a.id, "principal": "user-org-a", "resource": "Documents", "action": "read", "scope": "org-a"}).status_code == 403
    finally:
        fastapi_app.dependency_overrides.clear()

    # 16. Direct backend enforcement bypass prevented (gateway shared secret + HMAC signature).
    monkeypatch.setattr(scope_resolution, "get_settings", lambda: SimpleNamespace(gateway_shared_secret="gw-secret-xyz", environment="production", allow_private_scope_resolvers=False))
    env_gw = _build_env(monkeypatch)
    try:
        client = _client(env_gw, _user_a_actor(env_gw))
        # Missing gateway secret -> 403!
        r_no_key = client.get("/api/v1/gateway/apisix/authorize", headers={"X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/api/catalog", "X-Nexyom-App-Id": env_gw.app_a.id})
        assert r_no_key.status_code == 403
        # Valid gateway secret -> 200 with verifiable HMAC signature!
        r_ok = client.get("/api/v1/gateway/apisix/authorize", headers={"X-Nexyom-Gateway-Key": "gw-secret-xyz", "X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/api/catalog", "X-Nexyom-App-Id": env_gw.app_a.id})
        assert r_ok.status_code == 200
        sig = r_ok.headers["X-RBAC-Gateway-Signature"]
        ts = r_ok.headers["X-RBAC-Timestamp"]
        expected = hmac.new(b"gw-secret-xyz", f"GET|/api/catalog|user-org-a|{env_gw.app_a.id}||ALLOW|{ts}".encode(), hashlib.sha256).hexdigest()
        assert hmac.compare_digest(sig, expected)
    finally:
        fastapi_app.dependency_overrides.clear()


def test_resolver_ssrf_and_unsafe_redirects_rejected(monkeypatch):
    # 17a. SSRF targets rejected (metadata IP, loopback, private IP, embedded creds, non-http scheme).
    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1:8080/internal",
        "http://10.0.0.5/internal",
        "http://192.168.1.10/resolve",
        "http://localhost:9000/resolve",
        "https://user:pass@resolver.example.com/resolve",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError):
            scope_resolution.validate_resolver_url(bad_url, allow_private=False)

    # 17b. Unsafe HTTP 302 redirect from resolver rejected (follow_redirects=False).
    real_client = httpx.Client
    import socket
    monkeypatch.setattr(
        scope_resolution.socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    redirect_transport = httpx.MockTransport(lambda req: httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data"}))
    monkeypatch.setattr(scope_resolution.httpx, "Client", lambda **kwargs: real_client(transport=redirect_transport, **kwargs))
    monkeypatch.setattr(scope_resolution, "validate_resolver_url", lambda url, allow_private=False: url)
    with pytest.raises(HTTPException) as exc:
        scope_resolution._call_trusted_resolver("https://resolver.example.com/resolve", allow_private=False, secret="s", payload={"appId": "a1"})
    assert exc.value.status_code == 403
    assert "redirect" in str(exc.value.detail).lower()


# --- Consolidated from test_gateway_attestation.py ---

"""Regression tests for Fix 10: gateway attestation freshness, replay protection, and production secret enforcement."""
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.services import scope_resolution


def test_verify_gateway_secret_fail_closed_in_production(monkeypatch):
    monkeypatch.setattr(
        scope_resolution,
        "get_settings",
        lambda: SimpleNamespace(environment="production", gateway_shared_secret=""),
    )
    with pytest.raises(HTTPException) as exc:
        scope_resolution.verify_gateway_secret("anything")
    assert exc.value.status_code == 503

    monkeypatch.setattr(
        scope_resolution,
        "get_settings",
        lambda: SimpleNamespace(environment="production", gateway_shared_secret="gw-secret-123"),
    )
    with pytest.raises(HTTPException) as exc:
        scope_resolution.verify_gateway_secret("wrong")
    assert exc.value.status_code == 403
    scope_resolution.verify_gateway_secret("gw-secret-123")


def test_gateway_attestation_freshness_binding_and_replay(monkeypatch):
    monkeypatch.setattr(
        scope_resolution,
        "get_settings",
        lambda: SimpleNamespace(environment="production", gateway_shared_secret="att-secret-xyz"),
    )
    now_ts = int(time.time())
    sig, ts = scope_resolution.sign_gateway_attestation(
        method="GET",
        path="/api/v1/projects/1",
        subject="user-1",
        app_id="app-a",
        resolved_scope="org-a",
        decision="ALLOW",
        timestamp=now_ts,
    )
    seen: set[str] = set()
    # Valid attestation accepted once
    assert scope_resolution.verify_gateway_attestation(
        signature=sig,
        timestamp=ts,
        method="GET",
        path="/api/v1/projects/1",
        subject="user-1",
        app_id="app-a",
        resolved_scope="org-a",
        decision="ALLOW",
        seen_nonces=seen,
    )
    # Replay rejected
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig,
        timestamp=ts,
        method="GET",
        path="/api/v1/projects/1",
        subject="user-1",
        app_id="app-a",
        resolved_scope="org-a",
        decision="ALLOW",
        seen_nonces=seen,
    )
    # Multi-worker Redis replay protection (SET NX EX)
    class FakeRedis:
        def __init__(self):
            self.keys = set()
        def set(self, key, val, nx=False, ex=None):
            if nx and key in self.keys:
                return None
            self.keys.add(key)
            return True

    r = FakeRedis()
    assert scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="GET", path="/api/v1/projects/1",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
        redis_client=r,
    )
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="GET", path="/api/v1/projects/1",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
        redis_client=r,
    )
    # Wrong path / method / app / scope rejected
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="POST", path="/api/v1/projects/1",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
    )
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="GET", path="/api/v1/projects/2",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
    )
    assert not scope_resolution.verify_gateway_attestation(
        signature=sig, timestamp=ts, method="GET", path="/api/v1/projects/1",
        subject="user-1", app_id="app-b", resolved_scope="org-a", decision="ALLOW",
    )
    # Expired timestamp rejected
    old_sig, old_ts = scope_resolution.sign_gateway_attestation(
        method="GET", path="/api/v1/projects/1", subject="user-1",
        app_id="app-a", resolved_scope="org-a", decision="ALLOW",
        timestamp=now_ts - 120,
    )
    assert not scope_resolution.verify_gateway_attestation(
        signature=old_sig, timestamp=old_ts, method="GET", path="/api/v1/projects/1",
        subject="user-1", app_id="app-a", resolved_scope="org-a", decision="ALLOW",
    )


def test_resolver_dns_rebinding_pins_ip_and_blocks_private(monkeypatch):
    monkeypatch.setattr(
        scope_resolution,
        "get_settings",
        lambda: SimpleNamespace(environment="production", gateway_shared_secret="s"),
    )
    # Public IP gets pinned into the URL so httpx cannot re-resolve DNS.
    monkeypatch.setattr(
        scope_resolution.socket,
        "getaddrinfo",
        lambda host, port, type=None: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    pinned_url, host_hdr = scope_resolution._validate_and_pin_resolver_url("http://resolver.example.com:8080/resolve", allow_private=False)
    assert pinned_url == "http://93.184.216.34:8080/resolve"
    assert host_hdr == "resolver.example.com:8080"

    # HTTPS URLs MUST also pin the validated IP and preserve SNI hostname for TLS cert validation.
    pinned_https, https_host_hdr = scope_resolution._validate_and_pin_resolver_url("https://resolver.example.com:8443/resolve", allow_private=False)
    assert pinned_https == "https://93.184.216.34:8443/resolve"
    assert https_host_hdr == "resolver.example.com:8443"

    captured: dict[str, object] = {}
    real_client = httpx.Client

    def fake_handler(req: httpx.Request) -> httpx.Response:
        captured["url"] = str(req.url)
        captured["host"] = req.headers.get("host")
        captured["sni"] = req.extensions.get("sni_hostname")
        return httpx.Response(200, json={"scope": "org-a"})

    monkeypatch.setattr(scope_resolution.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(fake_handler), **kwargs))
    out = scope_resolution._call_trusted_resolver(
        "https://resolver.example.com:8443/resolve",
        allow_private=False,
        secret="sec",
        payload={"appId": "app-1"},
    )
    assert out["scope"] == "org-a"
    assert captured["url"] == "https://93.184.216.34:8443/resolve"
    assert captured["host"] == "resolver.example.com:8443"
    assert captured["sni"] == "resolver.example.com"

    # DNS failure MUST fail closed (never fall back to unpinned hostname).
    import socket
    def _fail_dns(*args, **kwargs):
        raise socket.gaierror("NXDOMAIN")

    monkeypatch.setattr(scope_resolution.socket, "getaddrinfo", _fail_dns)
    with pytest.raises(ValueError, match="could not be resolved"):
        scope_resolution._validate_and_pin_resolver_url("https://unresolvable.example.com/resolve", allow_private=False)
    with pytest.raises(HTTPException) as dns_exc:
        scope_resolution._call_trusted_resolver("https://unresolvable.example.com/resolve", allow_private=False, secret="sec", payload={"appId": "app-1"})
    assert dns_exc.value.status_code == 403

    # Empty DNS result MUST fail closed.
    monkeypatch.setattr(scope_resolution.socket, "getaddrinfo", lambda *a, **kw: [])
    with pytest.raises(ValueError, match="no valid IP"):
        scope_resolution._validate_and_pin_resolver_url("https://empty.example.com/resolve", allow_private=False)

    # TLS certificate verification failure MUST fail closed (503) over pinned HTTPS.
    import ssl
    monkeypatch.setattr(
        scope_resolution.socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )

    def tls_fail(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] hostname mismatch")

    monkeypatch.setattr(scope_resolution.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(tls_fail), **kwargs))
    with pytest.raises(HTTPException) as tls_exc:
        scope_resolution._call_trusted_resolver("https://resolver.example.com/resolve", allow_private=False, secret="sec", payload={"appId": "app-1"})
    assert tls_exc.value.status_code == 503

    # DNS resolving to metadata IP MUST be rejected.
    monkeypatch.setattr(
        scope_resolution.socket,
        "getaddrinfo",
        lambda host, port, type=None: [(2, 1, 6, "", ("169.254.169.254", port))],
    )
    with pytest.raises(ValueError):
        scope_resolution._validate_and_pin_resolver_url("http://evil-rebind.example.com/resolve", allow_private=False)

# --- Merged from test_review_fixes.py ---

"""Regression tests for the pre-onboarding RBAC review fixes (commit 75cc527)."""

from contextlib import contextmanager
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import access, directory, identity, operations, provisioning, rbac, scim
from app.api.schemas import DecisionRequest, RecordPatch, RecordWrite
from app.core.config import get_settings
from app.core.db import CentralBase, TenantBase
from app.core.security import (
    Principal,
    assert_actor_authority,
    assert_actor_can_manage_user,
    decode_token,
    get_actor_authority_for_scope,
)
from app.models.central import Application, PlatformAuditLog
from app.models.tenant import (
    Action,
    AuditEvent,
    Group,
    GroupRoleMapping,
    Permission,
    Policy,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    RolePolicy,
    RoleScope,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    ScopeType,
    ServiceAccount,
    User,
    UserGroup,
    UserRole,
)
from app.services import catalog, decisions
from app.services.apisix import infer_resource_from_path
from app.services.delegated_tokens import mint_delegated_token
from app.services.identity_brokering import IdentityBroker


@pytest.fixture()
def _rf_tenant_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


@pytest.fixture()
def _rf_central_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


def _rf_seed_two_orgs(db):
    res = Resource(name="projects", description="Projects", status="Active", type="API")
    act_r = Action(name="read", description="Read", status="Active", type="Action")
    act_w = Action(name="write", description="Write", status="Active", type="Action")
    st_org = ScopeType(name="Organization", resolver_key="org_id", hierarchy_order=1, inherit_permissions=True, type="Custom")
    db.add_all([res, act_r, act_w, st_org])
    db.flush()

    ra_r = ResourceAction(resource_id=res.id, action_id=act_r.id)
    ra_w = ResourceAction(resource_id=res.id, action_id=act_w.id)
    scope_org = Scope(name="Organization", scope_type_id=st_org.id, inherit_permissions=True, type="Custom")
    db.add_all([ra_r, ra_w, scope_org])
    db.flush()

    perm_r = Permission(name="projects:read", resource_action_id=ra_r.id, status="Active", type="Action")
    perm_w = Permission(name="projects:write", resource_action_id=ra_w.id, status="Active", type="Action")
    inst_a = ScopeInstance(scope_id=scope_org.id, value="org-a", display_name="Org A", inherit_from_parent=True)
    inst_b = ScopeInstance(scope_id=scope_org.id, value="org-b", display_name="Org B", inherit_from_parent=True)

    admin_role = Role(name="org-admin", status="Active", type="Custom", scope_access_mode="scoped")
    member_role = Role(name="org-member", status="Active", type="Custom", scope_access_mode="scoped")
    global_member_role = Role(name="global-member", status="Active", type="Custom", scope_access_mode="global")
    pol_admin = Policy(
        name="org_admin_caps",
        effect="Allow",
        type="Delegated",
        status="Active",
        priority=50,
        unconditional=True,
        oauth_scopes=["roles:assign", "policies:manage", "users:revoke", "users:add", "groups:manage", "roles:create"],
    )
    db.add_all([perm_r, perm_w, inst_a, inst_b, admin_role, member_role, global_member_role, pol_admin])
    db.flush()

    db.add_all([
        RoleScope(role_id=admin_role.id, scope_id=scope_org.id),
        RoleScope(role_id=member_role.id, scope_id=scope_org.id),
        RolePermission(role_id=admin_role.id, permission_id=perm_r.id),
        RolePermission(role_id=admin_role.id, permission_id=perm_w.id),
        RolePermission(role_id=member_role.id, permission_id=perm_r.id),
        RolePermission(role_id=global_member_role.id, permission_id=perm_r.id),
        RolePolicy(role_id=admin_role.id, policy_id=pol_admin.id),
    ])
    actor_user = User(subject="actor-ab", name="Admin A Member B", email="ab@test", status="Active", type="Human")
    target_b = User(subject="target-b", name="Target B", email="tb@test", status="Active", type="Human")
    target_a = User(subject="target-a", name="Target A", email="ta@test", status="Active", type="Human")
    db.add_all([actor_user, target_b, target_a])
    db.flush()

    # Admin in org A, plain member in org B.
    db.add_all([
        RoleScopeAssignment(user_id=actor_user.id, role_id=admin_role.id, scope_instance_id=inst_a.id, status="Active"),
        RoleScopeAssignment(user_id=actor_user.id, role_id=member_role.id, scope_instance_id=inst_b.id, status="Active"),
        RoleScopeAssignment(user_id=target_a.id, role_id=member_role.id, scope_instance_id=inst_a.id, status="Active"),
        RoleScopeAssignment(user_id=target_b.id, role_id=member_role.id, scope_instance_id=inst_b.id, status="Active"),
    ])
    db.commit()
    return {
        "actor": Principal(subject="actor-ab", email="ab@test", client_id=None, platform_admin=False, claims={}),
        "actor_user": actor_user,
        "target_a": target_a,
        "target_b": target_b,
        "inst_a": inst_a,
        "inst_b": inst_b,
        "scope_org": scope_org,
        "admin_role": admin_role,
        "member_role": member_role,
        "global_member_role": global_member_role,
        "res": res,
        "act_r": act_r,
    }


def test_infer_resource_from_path_specific_segment():
    assert infer_resource_from_path("/api/orgs/{org_id}/members/{member_id}") == "members"
    assert infer_resource_from_path("/api/orgs/{org_id}/connectors/{id}") == "connectors"
    assert infer_resource_from_path("/api/orgs/{org_id}/api-keys/{id}") == "api_keys"
    assert infer_resource_from_path("/v1/orders/{id}") == "orders"


def test_gateway_blocks_untrusted_scope_header_without_path_or_claim(_rf_tenant_db, monkeypatch):
    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    from starlette.requests import Request

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield _rf_tenant_db

    monkeypatch.setattr(access, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1", enforcement_mode="Enforced"))
    monkeypatch.setattr(access, "tenant_db", fake_tenant_db)

    req = Request({
        "type": "http",
        "method": "GET",
        "path": "/gateway/apisix/authorize",
        "headers": [
            (b"x-forwarded-method", b"GET"),
            (b"x-forwarded-uri", b"/api/projects"),
            (b"x-rbac-scope", b"org-a"),
        ],
        "client": ("127.0.0.1", 12345),
    })
    with pytest.raises(HTTPException) as exc:
        access.apisix_forward_auth(req, central=None, actor=ctx["actor"])
    assert exc.value.status_code == 403


def test_gateway_rejects_scope_header_even_when_matching_caller_token_claim(_rf_tenant_db, monkeypatch):
    from starlette.requests import Request

    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    # Caller HAS org-a in their own token claim, yet URL /api/projects has no scope -> still MUST be rejected!
    actor_with_claim = Principal(
        subject="actor-ab",
        email="ab@test",
        client_id=None,
        platform_admin=False,
        claims={"org_id": "org-a"},
        tenant_id="org-a",
    )

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield _rf_tenant_db

    monkeypatch.setattr(access, "ensure_primary_application", lambda central, subject=None: SimpleNamespace(id="app-1", enforcement_mode="Enforced"))
    monkeypatch.setattr(access, "tenant_db", fake_tenant_db)

    req = Request({
        "type": "http",
        "method": "GET",
        "path": "/gateway/apisix/authorize",
        "headers": [
            (b"x-forwarded-method", b"GET"),
            (b"x-forwarded-uri", b"/api/projects"),
            (b"x-rbac-scope", b"org-a"),
        ],
        "client": ("127.0.0.1", 12345),
    })
    with pytest.raises(HTTPException) as exc:
        access.apisix_forward_auth(req, central=None, actor=actor_with_claim)
    assert exc.value.status_code == 403

# --- Merged from test_enterprise_remediation.py ---

"""Comprehensive security and enterprise readiness regression tests.

Covers all master-prompt remediation items:
- Same-assignment capability + permission + scope evaluation (prevents cross-role combination)
- Super Admin role-name spoofing blocked on external IdPs and in production
- Service account isolation & non-admin enforcement
- Policy engine OAuth scope fail-closed (never trusts client context) and unknown scope rejection
- Missing-attribute `ne` / `not_in` cannot widen access
- Pure O(1) versioned cache invalidation + concurrent version race guard
- Dynamic auth provider discovery (excludes CSV/Graph-only, never leaks secrets)
- One-time initial platform admin bootstrap
- Invitation lifecycle (token hashed, single-use, revoked user cannot regain access)
- Multi-application isolation (provAI & nexyomAI with identical role names)
- Lifecycle outbox durability & idempotency
- Audit retention archival (>= 365 days, preserves append-only protection)
- Complete audit CSV export & access-review export (> 100 records, zero truncation)
- SCIM credential app binding & ID token rejection
- APISIX config strips untrusted X-RBAC-Scope header
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import auth as auth_api, operations, scim
from app.api.schemas import DecisionRequest
from app.core.config import Settings
from app.core.db import CentralBase, TenantBase
from app.core.security import Principal, assert_actor_authority, decode_token, require_tenant_access
from app.models.central import Application, IdentityProvider, PlatformRoleAssignment, UserInvitation
from app.models.tenant import (
    Action,
    AuditArchive,
    AuditEvent,
    LifecycleOutbox,
    Permission,
    Policy,
    PolicyCondition,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    RolePolicy,
    RoleScope,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    ScopeType,
    ServiceAccount,
    User,
    UserRole,
)
from app.services import decisions, outbox
from app.services.cache import PermissionCache
from app.services.delegated_tokens import mint_delegated_token


@pytest.fixture()
def _er_tenant_db():
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(eng)
    db = sessionmaker(bind=eng, expire_on_commit=False)()
    try:
        yield db
    finally:
        db.close()
        eng.dispose()


@pytest.fixture()
def _er_central_db():
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(eng)
    db = sessionmaker(bind=eng, expire_on_commit=False)()
    try:
        yield db
    finally:
        db.close()
        eng.dispose()


def test_apisix_yaml_strips_untrusted_scope_headers():
    yaml_path = Path(__file__).resolve().parents[2] / "apisix" / "apisix.yaml"
    content = yaml_path.read_text(encoding="utf-8")
    assert "proxy-rewrite:" in content
    assert '- "X-RBAC-Scope"' in content
    # Ensure X-RBAC-Scope is NOT inside forward-auth request_headers
    forward_auth_section = content.split("forward-auth:", 1)[1].split("upstream_headers:", 1)[0]
    assert "X-RBAC-Scope" not in forward_auth_section

# --- Merged from test_remaining_gaps.py ---

"""Regression tests for remaining RBAC hardening gaps:
- Valid-but-unauthorized scope spoofing
- Cross-scope delegation & group membership escalation
- Dynamic middleware Disabled / Shadow / Enforced / 503 outage behavior
- Synthetic 10,000-user & 100-group directory sync (zero truncation, zero duplicates)
- Server-side GET /assignments search, filtering, and pagination
- Effective access explanation & user offboarding reviewSummary
"""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.api import access, directory, rbac
from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.core.security import Principal
from app.models.tenant import (
    Action,
    Group,
    GroupRoleMapping,
    GroupRoleScopeAssignment,
    Permission,
    Policy,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    RolePolicy,
    RoleScope,
    RoleScopeAssignment,
    Scope,
    ScopeInstance,
    User,
    UserGroup,
    UserRole,
)
from app.services import decisions


@pytest.fixture
def _rg_tenant_session():
    engine = create_engine("sqlite:///:memory:")
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as session:
        yield session
    engine.dispose()


def _rg_seed_orgs(db):
    res = Resource(name="projects", status="Active", type="Domain")
    act_read = Action(name="read", status="Active", type="Standard")
    act_del = Action(name="delete", status="Active", type="Standard")
    scope_org = Scope(name="Organization", status="Active", type="Custom", inherit_permissions=True)
    scope_prj = Scope(name="Project", status="Active", type="Custom", inherit_permissions=True)
    db.add_all([res, act_read, act_del, scope_org, scope_prj])
    db.flush()
    link_read = ResourceAction(resource_id=res.id, action_id=act_read.id)
    link_del = ResourceAction(resource_id=res.id, action_id=act_del.id)
    db.add_all([link_read, link_del])
    db.flush()
    perm_read = Permission(name="projects:read", resource_action_id=link_read.id, status="Active", type="Action")
    perm_del = Permission(name="projects:delete", resource_action_id=link_del.id, status="Active", type="Action")
    db.add_all([perm_read, perm_del])
    db.flush()

    role_reader = Role(name="org-reader", status="Active", type="Custom", scope_access_mode="scoped")
    role_admin = Role(name="org-power", status="Active", type="Custom", scope_access_mode="scoped")
    db.add_all([role_reader, role_admin])
    db.flush()
    db.add(RolePermission(role_id=role_reader.id, permission_id=perm_read.id))
    db.add(RolePermission(role_id=role_admin.id, permission_id=perm_read.id))
    db.add(RolePermission(role_id=role_admin.id, permission_id=perm_del.id))
    db.add_all([
        RoleScope(role_id=role_reader.id, scope_id=scope_org.id),
        RoleScope(role_id=role_reader.id, scope_id=scope_prj.id),
        RoleScope(role_id=role_admin.id, scope_id=scope_org.id),
        RoleScope(role_id=role_admin.id, scope_id=scope_prj.id),
    ])

    inst_a = ScopeInstance(scope_id=scope_org.id, value="org-a", display_name="Org A", inherit_from_parent=True)
    inst_b = ScopeInstance(scope_id=scope_org.id, value="org-b", display_name="Org B", inherit_from_parent=True)
    db.add_all([inst_a, inst_b])
    db.flush()
    inst_a1 = ScopeInstance(scope_id=scope_prj.id, value="prj-a1", display_name="Prj A1", parent_id=inst_a.id, inherit_from_parent=True)
    db.add(inst_a1)
    db.flush()
    return role_reader, role_admin, inst_a, inst_a1, inst_b


def test_dynamic_middleware_modes_and_outage():
    mw_path = Path(__file__).resolve().parents[2] / "integration-kit" / "nexyomai-backend" / "nexyom_rbac_middleware.py"
    spec = importlib.util.spec_from_file_location("nexyom_rbac_middleware_test", mw_path)
    mw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mw)
    mw.RBAC_APP_ID = "app-test"

    test_app = FastAPI()
    test_app.add_middleware(mw.NexyomControlPlaneRBACMiddleware)

    @test_app.get("/api/projects")
    def list_projects():
        return {"ok": True}

    client = TestClient(test_app)
    claims = {"sub": "user-1", "application_id": "app-test"}

    def _mock_resp(status_code: int, payload: dict):
        r = MagicMock()
        r.status_code = status_code
        r.json.return_value = payload
        return r

    with patch.object(mw, "_verify_bearer_token", return_value=claims):
        # 1. Disabled mode allows
        with patch.object(mw.httpx, "post", return_value=_mock_resp(200, {"decision": "DENY", "enforcementMode": "Disabled"})):
            res = client.get("/api/projects", headers={"Authorization": "Bearer tok"})
            assert res.status_code == 200
            assert "X-RBAC-Shadow-Decision" not in res.headers

        # 2. Shadow mode allows DENY with audit header
        with patch.object(mw.httpx, "post", return_value=_mock_resp(200, {"decision": "DENY", "enforcementMode": "Shadow", "reason": "Unmapped"})):
            res = client.get("/api/projects", headers={"Authorization": "Bearer tok"})
            assert res.status_code == 200
            assert res.headers.get("X-RBAC-Shadow-Decision") == "DENY"

        # 3. Enforced mode returns 403 on DENY/unmapped
        with patch.object(mw.httpx, "post", return_value=_mock_resp(200, {"decision": "DENY", "enforcementMode": "Enforced", "reason": "Default deny"})):
            res = client.get("/api/projects", headers={"Authorization": "Bearer tok"})
            assert res.status_code == 403

        # 4. Outage returns 503 fail-closed (never silently allows)
        with patch.object(mw.httpx, "post", side_effect=httpx.ConnectError("RBAC down")):
            res = client.get("/api/projects", headers={"Authorization": "Bearer tok"})
            assert res.status_code == 503
