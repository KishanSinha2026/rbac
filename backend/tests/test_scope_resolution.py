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
from __future__ import annotations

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

    enc_secret = encrypt(resolver_secret)
    app_a = Application(
        name="Alpha App",
        slug="alpha-app",
        owner_subject="admin",
        status="Active",
        type="Internal",
        enforcement_mode="Enforced",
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
        claims={"iss": "https://idp.alpha.example", "application_id": env.app_a.id},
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
    redirect_transport = httpx.MockTransport(lambda req: httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data"}))
    monkeypatch.setattr(scope_resolution.httpx, "Client", lambda **kwargs: real_client(transport=redirect_transport, **kwargs))
    monkeypatch.setattr(scope_resolution, "validate_resolver_url", lambda url, allow_private=False: url)
    with pytest.raises(HTTPException) as exc:
        scope_resolution._call_trusted_resolver("https://resolver.example.com/resolve", allow_private=False, secret="s", payload={"appId": "a1"})
    assert exc.value.status_code == 403
    assert "redirect" in str(exc.value.detail).lower()
