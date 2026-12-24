"""End-to-end tests for the embeddable nexyom_rbac_sdk (no separate :8000 server, no Redis)."""
from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from nexyom_rbac_sdk import EmbeddedRBAC, RBACConfig
from nexyom_rbac_sdk.models import (
    Action,
    Permission,
    Policy,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    Scope,
    ScopeType,
    User,
)
from nexyom_rbac_sdk.security import SDKPrincipal


def _build_embedded_app(monkeypatch, tmp_path):
    db_file = tmp_path / "host_app.db"
    app = FastAPI()

    @app.get("/api/health")
    def health():
        return {"ok": True}

    @app.get("/api/orders")
    def list_orders():
        return {"orders": [1, 2]}

    @app.post("/api/orders")
    def create_order():
        return {"created": True}

    @app.delete("/api/orders/{order_id}")
    def delete_order(order_id: str):
        return {"deleted": order_id}

    rbac = EmbeddedRBAC(RBACConfig(
        database_url=f"sqlite:///{db_file}",
        schema="rbac",
        jwt_issuer="https://idp.example.test",
        jwt_audience="host-api",
        jwks_url="https://idp.example.test/jwks",
        admin_role="rbac-admin",
    ))

    # Stub JWT verifier so tests can exercise both admin and regular users cleanly.
    tokens = {
        "admin-tok": SDKPrincipal(subject="admin-1", email="admin@test", is_admin=True, claims={}),
        "alice-tok": SDKPrincipal(subject="alice", email="alice@test", is_admin=False, claims={}),
    }
    monkeypatch.setattr(rbac.verifier, "verify", lambda tok: tokens[tok] if tok in tokens else (_ for _ in ()).throw(__import__("fastapi").HTTPException(401, "Invalid token")))

    rbac.attach(app, include_admin_api=True, enable_middleware=True)
    return app, rbac, TestClient(app)


def test_embedded_sdk_autodiscovery_enforcement_and_revocation(monkeypatch, tmp_path):
    _, rbac, client = _build_embedded_app(monkeypatch, tmp_path)

    # 1. Public health bypasses RBAC
    assert client.get("/api/health").status_code == 200

    # 2. Missing/invalid token -> 401
    assert client.get("/api/orders").status_code == 401
    assert client.get("/api/orders", headers={"Authorization": "Bearer bad"}).status_code == 401

    # 3. Verify GET=read, POST=write, DELETE=delete auto-discovered inside host DB
    eps = client.get("/rbac/api/v1/endpoints", headers={"Authorization": "Bearer admin-tok"})
    assert eps.status_code == 200
    assert {e["method"] for e in eps.json()} == {"GET", "POST", "DELETE"}
    perms = client.get("/rbac/api/v1/permissions", headers={"Authorization": "Bearer admin-tok"}).json()
    perm_names = {p["name"] for p in perms}
    assert {"orders:read", "orders:write", "orders:delete"}.issubset(perm_names)

    # 4. Create Alice + Reader role with ONLY orders:read via headless Admin API
    alice = client.post("/rbac/api/v1/users", json={"subject": "alice", "name": "Alice"}, headers={"Authorization": "Bearer admin-tok"}).json()
    role = client.post("/rbac/api/v1/roles", json={"name": "Reader"}, headers={"Authorization": "Bearer admin-tok"}).json()
    read_perm = next(p for p in perms if p["name"] == "orders:read")
    assert client.post(f"/rbac/api/v1/roles/{role['id']}/permissions", json={"permissionId": read_perm["id"]}, headers={"Authorization": "Bearer admin-tok"}).status_code == 201
    assert client.post("/rbac/api/v1/assignments/users", json={"principalId": alice["id"], "roleId": role["id"]}, headers={"Authorization": "Bearer admin-tok"}).status_code == 201

    # 5. GET allowed (200), POST denied (403 — needs orders:write), DELETE denied (403)
    assert client.get("/api/orders", headers={"Authorization": "Bearer alice-tok"}).status_code == 200
    assert client.post("/api/orders", headers={"Authorization": "Bearer alice-tok"}).status_code == 403
    assert client.delete("/api/orders/123", headers={"Authorization": "Bearer alice-tok"}).status_code == 403

    # 6. Revoking Alice immediately invalidates in-memory cache -> 403
    assert client.post(f"/rbac/api/v1/users/{alice['id']}/revoke", headers={"Authorization": "Bearer admin-tok"}).status_code == 200
    assert client.get("/api/orders", headers={"Authorization": "Bearer alice-tok"}).status_code == 403

    # 7. Audit trail persisted straight inside host app's DB
    audit = client.get("/rbac/api/v1/audit", headers={"Authorization": "Bearer admin-tok"}).json()
    assert len(audit) >= 4
    assert any(a["result"] == "Allowed" and a["subject"] == "alice" for a in audit)
    assert any(a["result"] == "Denied" and a["subject"] == "alice" for a in audit)

    # 8. DB outage fails closed with 503
    monkeypatch.setattr(rbac, "check_and_audit_endpoint", lambda **_kw: (_ for _ in ()).throw(RuntimeError("DB down")))
    assert client.get("/api/orders", headers={"Authorization": "Bearer alice-tok"}).status_code == 503


def test_embedded_sdk_hierarchy_numbering_and_system_locks(monkeypatch, tmp_path):
    _, rbac, client = _build_embedded_app(monkeypatch, tmp_path)
    hdr = {"Authorization": "Bearer admin-tok"}

    # 1-indexed scope type hierarchy: root=#1, child=#2
    st_root = client.post("/rbac/api/v1/scope-types", json={"name": "Org", "resolverKey": "org"}, headers=hdr).json()
    assert st_root["level"] == 1
    st_child = client.post("/rbac/api/v1/scope-types", json={"name": "Project", "resolverKey": "project", "parentId": st_root["id"]}, headers=hdr).json()
    assert st_child["level"] == 2

    # System scope is locked against modification
    with rbac.session() as db:
        sys_scope = Scope(name="GlobalSystem", scope_kind="System")
        sys_type = ScopeType(name="BuiltInType", resolver_key="sys", scope_kind="System", hierarchy_order=1)
        db.add_all([sys_scope, sys_type])
        db.commit()
        sys_scope_id, sys_type_id = sys_scope.id, sys_type.id

    assert client.delete(f"/rbac/api/v1/scope-types/{sys_type_id}", headers=hdr).status_code == 403
    assert client.post(f"/rbac/api/v1/scopes/{sys_scope_id}/instances", json={"value": "x"}, headers=hdr).status_code == 403
    assert client.post("/rbac/api/v1/policies", json={"name": "Bad", "scopeId": sys_scope_id}, headers=hdr).status_code == 403

    # Non-admin cannot access headless Admin API
    assert client.get("/rbac/api/v1/users", headers={"Authorization": "Bearer alice-tok"}).status_code == 403
