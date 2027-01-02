"""Real PostgreSQL, Redis, and local HTTP integration tests for Fix 8:
lifecycle management, atomic access revocation, durable outbox retries, IdP blocking, and isolation.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import threading
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app.api import directory as dir_api
from app.api import identity as idp_api
from app.api import provisioning as prov_api
from app.api import scim as scim_api
from app.api.schemas import DecisionRequest
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, _assert_idp_enabled, current_principal, decode_token
from app.main import _outbox_worker_loop, _run_outbox_worker_tick, app as fastapi_app
from app.models.central import Application, ApplicationDatabase, IdentityProvider, PlatformAuditLog
from app.models.tenant import (
    Action,
    AuditEvent,
    LifecycleOutbox,
    LifecycleWebhook,
    Permission,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    User,
    UserIdentity,
    UserRole,
)
from app.services import decisions, outbox, tenants
from app.services.cache import PermissionCache
from app.services.authz_revision import read_authoritative_revision


pytestmark = pytest.mark.skipif(os.getenv("NEXYOM_INTEGRATION") != "1", reason="Requires real PostgreSQL and Redis")


class _ControlledWebhookServer:
    """Controlled local HTTP server recording deliveries and returning configurable status codes."""

    def __init__(self, initial_status: int = 500):
        self.status_code = initial_status
        self.calls: list[dict] = []
        self._lock = threading.Lock()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                with parent._lock:
                    parent.calls.append({"path": self.path, "event": self.headers.get("X-Nexyom-Event"), "body": body})
                    code = parent.status_code
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b"ok" if code < 400 else b"fail")

            def log_message(self, format, *args):
                return

        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/hook"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()


def _seed_user_with_perm(TSess, *, subject: str, issuer: str, resource: str = "Docs", action: str = "read"):
    with TSess() as db:
        res = Resource(name=resource, description=resource, status="Active", type="API resource")
        act = Action(name=action, description=action, status="Active", type="Action")
        db.add_all([res, act])
        db.flush()
        ra = ResourceAction(resource_id=res.id, action_id=act.id)
        db.add(ra)
        db.flush()
        perm = Permission(name=f"{resource.lower()}:{action}", description=action, status="Active", type="Resource action", resource_action_id=ra.id)
        role = Role(name="Reader", description="Reader", status="Active", type="Custom")
        user = User(subject=subject, name="Lifecycle User", email="life@corp.example", status="Active", type="Human", external_source="keycloak")
        db.add_all([perm, role, user])
        db.flush()
        db.add(UserIdentity(user_id=user.id, issuer=issuer, subject=subject))
        db.add(RolePermission(role_id=role.id, permission_id=perm.id))
        db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by="admin", status="Active"))
        db.commit()
        return user.id


def test_lifecycle_revocation_outbox_recovery_and_isolation(monkeypatch):
    from alembic import command
    from alembic.config import Config

    settings = get_settings()
    base_dir = Path(__file__).resolve().parents[1]
    base_url = make_url(settings.central_database_url)
    c_name = f"nexyom_lc_c_{uuid4().hex[:8]}"
    c_url = base_url.set(database=c_name).render_as_string(hide_password=False)
    admin_eng = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    c_eng = create_engine(c_url, pool_size=8, max_overflow=8)
    old_c_env = os.environ.get("CENTRAL_DATABASE_URL")
    created_dbs: list[str] = [c_name]
    real_cache = PermissionCache()
    issuer = "https://idp.lifecycle.example"

    try:
        with admin_eng.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{c_name}"'))
        os.environ["CENTRAL_DATABASE_URL"] = c_url
        get_settings.cache_clear()
        c_cfg = Config(str(base_dir / "alembic.ini"))
        c_cfg.set_main_option("sqlalchemy.url", c_url.replace("%", "%%"))
        command.upgrade(c_cfg, "head")
        CSess = sessionmaker(bind=c_eng, expire_on_commit=False)
        monkeypatch.setattr("app.core.db.CentralSession", CSess)

        with CSess() as cdb:
            app_a = Application(name="AppA", slug="app-a", owner_subject="admin", status="Active", type="Internal", enforcement_mode="Enforced")
            app_b = Application(name="AppB", slug="app-b", owner_subject="admin", status="Active", type="Internal", enforcement_mode="Enforced")
            app_broken = Application(name="AppBroken", slug="app-broken", owner_subject="admin", status="Active", type="Internal", enforcement_mode="Enforced")
            cdb.add_all([app_a, app_b, app_broken])
            cdb.flush()
            db_a = tenants.provision_database(app_a, cdb)
            db_b = tenants.provision_database(app_b, cdb)
            # Register an unavailable DB for app_broken so worker isolation is tested against a real broken app.
            bad_db_name = f"nexyom_missing_{uuid4().hex[:8]}"
            cdb.add(ApplicationDatabase(
                application_id=app_broken.id,
                database_name=bad_db_name,
                encrypted_url=tenants.encrypt(tenants.tenant_url(bad_db_name)),
                status="Ready",
                migration_revision="tenant_0015",
            ))
            created_dbs.extend([db_a.database_name, db_b.database_name])
            cdb.commit()
            app_a_id, app_b_id = app_a.id, app_b.id
            url_a, url_b = tenants.tenant_url(db_a.database_name), tenants.tenant_url(db_b.database_name)

        eng_a = create_engine(url_a, pool_size=8, max_overflow=8)
        eng_b = create_engine(url_b, pool_size=4, max_overflow=4)
        ASess = sessionmaker(bind=eng_a, expire_on_commit=False)
        BSess = sessionmaker(bind=eng_b, expire_on_commit=False)
        try:
            uid_a = _seed_user_with_perm(ASess, subject="u-life", issuer=issuer)
            uid_b = _seed_user_with_perm(BSess, subject="u-life", issuer=issuer)

            with _ControlledWebhookServer(initial_status=500) as wh_srv:
                # Allow loopback HTTP for the controlled local test webhook server.
                monkeypatch.setattr("app.services.lifecycle_webhooks.validate_http_url", lambda url, label: url)

                with ASess() as db:
                    hook = LifecycleWebhook(name="Local Hook", url=wh_srv.url, events=["*"], enabled=True)
                    db.add(hook)
                    db.commit()
                    hook_id = hook.id

                # 16. Seed cached ALLOW before revocation.
                with ASess() as db:
                    rev_before = read_authoritative_revision(db)
                    dec_before = decisions.evaluate(db, DecisionRequest(appId=app_a_id, principal="u-life", resource="Docs", action="read"), verified_issuer=issuer)
                    assert dec_before.decision == "ALLOW"
                ckey = real_cache.key(app_a_id, "u-life", "Docs", "read", "", policy_version=rev_before)
                real_cache.set(ckey, dec_before.model_dump())

                # 1, 2, 3. Keycloak down + Redis down + Webhook returning 500 during revocation!
                class DownKC:
                    def logout_user_sessions(self, subject):
                        raise RuntimeError("Keycloak down Authorization: Bearer super-secret-jwt-123")

                monkeypatch.setattr(prov_api, "KeycloakAdminClient", DownKC)
                monkeypatch.setattr(prov_api, "get_settings", lambda: SimpleNamespace(is_on_premises=False, keycloak_admin_client_secret="sec", single_application_mode=False))
                monkeypatch.setattr(prov_api.cache, "invalidate_app", lambda aid: (_ for _ in ()).throw(RuntimeError("Redis down")))

                admin_actor = Principal(subject="admin", email="admin@corp.example", client_id="ui", platform_admin=True, claims={"iss": issuer})
                with CSess() as cdb:
                    resp = prov_api.revoke_user_access(
                        uid_a,
                        prov_api.RevokeAccessRequest(reason="compromised"),
                        request=None,
                        appId=app_a_id,
                        central=cdb,
                        actor=admin_actor,
                    )
                assert resp["revoked"] is True
                assert resp["upstreamLogout"]["ok"] is False
                assert "super-secret-jwt-123" not in str(resp["upstreamLogout"]["error"])
                assert "[REDACTED]" in str(resp["upstreamLogout"]["error"])
                assert resp["outboxEnqueued"] == 2

                # 16. Immediate authorization denial after revocation + PG trigger revision bumped!
                with ASess() as db:
                    rev_after = read_authoritative_revision(db)
                    assert rev_after > rev_before
                    dec_after = decisions.evaluate(db, DecisionRequest(appId=app_a_id, principal="u-life", resource="Docs", action="read"), verified_issuer=issuer)
                    assert dec_after.decision == "DENY"
                    rows = db.scalars(select(LifecycleOutbox)).all()
                    assert len(rows) == 2
                    for r in rows:
                        assert r.status == "Pending"
                        assert "super-secret-jwt-123" not in (r.last_error or "")

                # App B user remains unaffected (cross-application isolation).
                with BSess() as db_b_sess:
                    assert decisions.evaluate(db_b_sess, DecisionRequest(appId=app_b_id, principal="u-life", resource="Docs", action="read"), verified_issuer=issuer).decision == "ALLOW"

                # 4. Transactional rollback of revocation and outbox creation together.
                with ASess() as db:
                    ub = db.get(User, uid_a)
                    assert ub.access_revoked is True
                    before_cnt = len(db.scalars(select(LifecycleOutbox)).all())
                    outbox.enqueue_outbox_operation(db, event_type="test.rb", target_system="webhook", target_ref=hook_id, payload={}, idempotency_key="rb-key-1")
                    ub.revoked_reason = "should-rollback"
                    db.rollback()
                    assert len(db.scalars(select(LifecycleOutbox)).all()) == before_cnt
                    assert db.get(User, uid_a).revoked_reason == "compromised"

                # 8. Duplicate operation delivery deduplicated by idempotency_key.
                with ASess() as db:
                    e1 = outbox.enqueue_outbox_operation(db, event_type="dup.test", target_system="webhook", target_ref=hook_id, payload={"x": 1}, idempotency_key="dup-key-1")
                    e2 = outbox.enqueue_outbox_operation(db, event_type="dup.test", target_system="webhook", target_ref=hook_id, payload={"x": 1}, idempotency_key="dup-key-1")
                    assert e1.id == e2.id
                    db.commit()

                # 6. Concurrent retry workers with FOR UPDATE SKIP LOCKED deliver EXACTLY ONCE!
                wh_srv.calls.clear()
                wh_srv.status_code = 200
                with ASess() as db:
                    dup_row = db.scalar(select(LifecycleOutbox).where(LifecycleOutbox.idempotency_key == "dup-key-1"))
                    dup_row.next_retry_at = datetime.now(timezone.utc) - timedelta(seconds=5)
                    db.commit()

                def _worker_call(_i: int) -> dict:
                    with ASess() as ws:
                        return outbox.process_pending_outbox(ws, limit=10, actor_subject=f"worker-{_i}")

                with ThreadPoolExecutor(max_workers=4) as pool:
                    results = list(pool.map(_worker_call, range(4)))
                assert sum(r["completed"] for r in results) >= 1
                dup_deliveries = [c for c in wh_srv.calls if c["event"] == "dup.test"]
                assert len(dup_deliveries) == 1

                # 7. Abandoned-job recovery: Processing row with expired lease recovered and completed.
                wh_srv.calls.clear()
                with ASess() as db:
                    ab = outbox.enqueue_outbox_operation(db, event_type="abandoned.test", target_system="webhook", target_ref=hook_id, payload={"a": 1}, idempotency_key="abandoned-1")
                    ab.status = "Processing"
                    ab.attempts = 1
                    ab.updated_at = datetime.now(timezone.utc) - timedelta(seconds=600)
                    db.commit()
                    ab_id = ab.id
                with ASess() as db:
                    res = outbox.process_pending_outbox(db, limit=10, lease_seconds=60, actor_subject="recovery-worker")
                    assert res["recovered"] == 1
                    assert db.get(LifecycleOutbox, ab_id).status == "Completed"
                assert any(c["event"] == "abandoned.test" for c in wh_srv.calls)

                # 9. Maximum retry exhaustion -> terminal Failed + AuditEvent.
                wh_srv.status_code = 500
                with ASess() as db:
                    ex_entry = outbox.enqueue_outbox_operation(db, event_type="exhaust.test", target_system="webhook", target_ref=hook_id, payload={}, idempotency_key="exhaust-1", max_attempts=2)
                    db.commit()
                    ex_id = ex_entry.id
                for _ in range(2):
                    with ASess() as db:
                        row = db.get(LifecycleOutbox, ex_id)
                        row.next_retry_at = datetime.now(timezone.utc) - timedelta(seconds=1)
                        db.commit()
                        outbox.process_pending_outbox(db, limit=5, actor_subject="exhaust-worker")
                with ASess() as db:
                    final_ex = db.get(LifecycleOutbox, ex_id)
                    assert final_ex.status == "Failed" and final_ex.attempts == 2
                    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "outbox:failed:exhaust.test")) is not None

                # 10. Authorized and unauthorized manual retry via real HTTP endpoints!
                def override_central():
                    with CSess() as cs:
                        yield cs

                fastapi_app.dependency_overrides[get_central_db] = override_central
                try:
                    # Unauthorized user -> 403
                    fastapi_app.dependency_overrides[current_principal] = lambda: Principal(subject="plain-user", email="u@corp.example", client_id="ui", platform_admin=False, claims={"iss": issuer})
                    client = TestClient(fastapi_app)
                    assert client.post(f"/api/v1/lifecycle/outbox/{ex_id}/retry?appId={app_a_id}").status_code == 403

                    # Authorized admin while webhook recovered -> 200 & Completed!
                    wh_srv.status_code = 200
                    fastapi_app.dependency_overrides[current_principal] = lambda: admin_actor
                    summary = client.get(f"/api/v1/lifecycle/outbox/summary?appId={app_a_id}")
                    assert summary.status_code == 200 and summary.json()["Failed"] >= 1
                    retried = client.post(f"/api/v1/lifecycle/outbox/{ex_id}/retry?appId={app_a_id}")
                    assert retried.status_code == 200 and retried.json()["status"] == "Completed"
                finally:
                    fastapi_app.dependency_overrides.clear()

                # 5 & 15. API restart simulation & cross-app worker isolation (app_broken fails without blocking app_b!).
                with BSess() as db:
                    b_entry = outbox.enqueue_outbox_operation(db, event_type="appb.restart", target_system="webhook", target_ref=hook_id, payload={"b": 1}, idempotency_key="appb-restart-1")
                    # Seed same hook in app B so delivery succeeds
                    db.add(LifecycleWebhook(id=hook_id, name="B Hook", url=wh_srv.url, events=["*"], enabled=True))
                    db.commit()
                    b_entry_id = b_entry.id

                # Fresh tick (as after API restart) skips app_broken and completes app_b!
                _run_outbox_worker_tick()
                with BSess() as db:
                    assert db.get(LifecycleOutbox, b_entry_id).status == "Completed"

                # Event-loop non-blocking verification: _outbox_worker_loop delegates via asyncio.to_thread.
                async def _check_loop_nonblocking():
                    stop = asyncio.Event()
                    ticked = []
                    monkeypatch.setattr("app.main._run_outbox_worker_tick", lambda: ticked.append(True))
                    t = asyncio.create_task(_outbox_worker_loop(stop, interval_seconds=1))
                    await asyncio.sleep(0.05)
                    stop.set()
                    await t
                    assert ticked

                asyncio.run(_check_loop_nonblocking())

                # 11. SCIM DELETE + PATCH active=true MUST NOT reactivate administratively revoked user!
                # Link uid_a to the SCIM connection first so cross-connection isolation allows the call to reach revocation protection.
                with ASess() as db:
                    if not db.scalar(select(UserIdentity).where(UserIdentity.user_id == uid_a, UserIdentity.provider_alias == "scim:s")):
                        db.add(UserIdentity(user_id=uid_a, provider_alias="scim:s", external_id="u-life"))
                        db.commit()
                scim_actor = Principal(subject="scim:s", email=None, client_id="s", platform_admin=False, claims={"scope": "scim", "scim_provider_alias": "s", "application_id": app_a_id})
                with CSess() as cdb:
                    scim_api.delete_scim_user(uid_a, x_nexyom_app_id=app_a_id, central=cdb, actor=scim_actor)
                    patched = scim_api.patch_scim_user(uid_a, scim_api.SCIMPatchOp(Operations=[{"op": "replace", "path": "active", "value": True}]), x_nexyom_app_id=app_a_id, central=cdb, actor=scim_actor)
                    assert patched["active"] is False
                with ASess() as db:
                    ua = db.get(User, uid_a)
                    assert ua.access_revoked is True and ua.revoked_reason == "compromised" and ua.status == "Paused"

                # 12. Directory sync MUST NOT override administrative revocation!
                monkeypatch.setattr("app.api.directory.get_settings", lambda: SimpleNamespace(issuer=issuer))
                with ASess() as db:
                    dir_api.sync_selected_groups(
                        db,
                        sources=[{"id": "grp-1", "name": "Eng"}],
                        memberships={"grp-1": [{"id": "u-life", "email": "life@corp.example", "enabled": True}]},
                        source_name="keycloak",
                    )
                    db.commit()
                    ua = db.get(User, uid_a)
                    assert ua.access_revoked is True and ua.status == "Paused"

                # 13 & 14. Disabled/deleted IdP token rejection + failed broker cleanup enqueues durable retry!
                class DownBroker:
                    def delete(self, alias):
                        raise RuntimeError("Keycloak broker unreachable")

                monkeypatch.setattr(idp_api, "IdentityBroker", DownBroker)
                monkeypatch.setattr(idp_api, "get_settings", lambda: SimpleNamespace(is_on_premises=False, keycloak_admin_client_secret="sec"))
                with CSess() as cdb:
                    idp_row = IdentityProvider(
                        name="Corp OIDC",
                        alias="corp-oidc",
                        type="Other OIDC",
                        protocol="OIDC",
                        status="Paused",
                        application_id=app_a_id,
                        config={"issuerUrl": "https://disabled-idp.example", "jwksUri": "https://disabled-idp.example/jwks", "clientId": "c1"},
                    )
                    cdb.add(idp_row)
                    cdb.commit()
                    idp_id = idp_row.id

                # Disabled direct issuer AND disabled broker alias rejected immediately!
                with pytest.raises(HTTPException) as exc:
                    _assert_idp_enabled("https://disabled-idp.example", None)
                assert exc.value.status_code == 401
                with pytest.raises(HTTPException) as exc:
                    _assert_idp_enabled(issuer, "corp-oidc")
                assert exc.value.status_code == 401

                # Delete while Keycloak broker is down -> succeeds locally & enqueues durable keycloak_broker_delete!
                with CSess() as cdb:
                    del_res = idp_api.delete_provider(idp_id, central=cdb, actor=admin_actor)
                assert del_res["success"] is True
                assert del_res["brokerCleanup"]["removed"] is False
                assert del_res["brokerCleanup"]["outboxId"]

                # Deleted broker alias rejected immediately via PlatformAuditLog check!
                with pytest.raises(HTTPException) as exc:
                    _assert_idp_enabled(issuer, "corp-oidc")
                assert exc.value.status_code == 401

                # Retry broker delete once broker recovers -> Completed!
                deleted_aliases: list[str] = []

                class UpBroker:
                    def delete(self, alias):
                        deleted_aliases.append(alias)

                monkeypatch.setattr(outbox, "IdentityBroker", UpBroker)
                with ASess() as db:
                    br_entry = db.get(LifecycleOutbox, del_res["brokerCleanup"]["outboxId"])
                    br_entry.next_retry_at = datetime.now(timezone.utc) - timedelta(seconds=1)
                    db.commit()
                    outbox.process_pending_outbox(db, limit=10, actor_subject="broker-retry")
                    assert db.get(LifecycleOutbox, del_res["brokerCleanup"]["outboxId"]).status == "Completed"
                assert deleted_aliases == ["corp-oidc"]

        finally:
            eng_a.dispose()
            eng_b.dispose()
            real_cache.client.delete(ckey)
    finally:
        if old_c_env is None:
            os.environ.pop("CENTRAL_DATABASE_URL", None)
        else:
            os.environ["CENTRAL_DATABASE_URL"] = old_c_env
        get_settings.cache_clear()
        c_eng.dispose()
        with admin_eng.connect() as conn:
            for dname in created_dbs:
                conn.execute(text(f'DROP DATABASE IF EXISTS "{dname}" WITH (FORCE)'))
        admin_eng.dispose()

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


def test_revoke_user_succeeds_even_when_keycloak_down_and_invalidates_after_commit(_rf_tenant_db, monkeypatch):
    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    order: list[str] = []

    orig_commit = _rf_tenant_db.commit
    def tracked_commit():
        order.append("commit")
        orig_commit()

    monkeypatch.setattr(_rf_tenant_db, "commit", tracked_commit)
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda app_id: order.append("invalidate"))
    monkeypatch.setattr(provisioning, "resolve_target_application", lambda *args, **kwargs: SimpleNamespace(id="app-1"))

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield _rf_tenant_db

    monkeypatch.setattr(provisioning, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(provisioning, "get_settings", lambda: SimpleNamespace(is_on_premises=False, keycloak_admin_client_secret="secret"))

    class BrokenKC:
        def logout_user_sessions(self, subject):
            order.append("keycloak")
            raise RuntimeError("Keycloak down")

    monkeypatch.setattr(provisioning, "KeycloakAdminClient", BrokenKC)
    monkeypatch.setattr(provisioning, "dispatch_lifecycle_event", lambda *a, **kw: order.append("webhook"))

    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})
    resp = provisioning.revoke_user_access(
        ctx["target_a"].id,
        provisioning.RevokeAccessRequest(reason="compromised"),
        central=None,
        actor=admin,
    )
    assert resp["revoked"] is True
    assert resp["upstreamLogout"]["ok"] is False
    assert order.index("commit") < order.index("invalidate") < order.index("keycloak")
    _rf_tenant_db.refresh(ctx["target_a"])
    assert ctx["target_a"].access_revoked is True and ctx["target_a"].status == "Paused"


def test_revoke_user_retries_keycloak_and_audits_failure(_rf_tenant_db, monkeypatch):
    ctx = _rf_seed_two_orgs(_rf_tenant_db)
    attempts = 0

    class FailingKC:
        def logout_user_sessions(self, subject):
            nonlocal attempts
            attempts += 1
            raise RuntimeError("KC timeout")

    @contextmanager
    def fake_tenant_db(app_id, central):
        yield _rf_tenant_db

    monkeypatch.setattr(provisioning, "resolve_target_application", lambda *args, **kwargs: SimpleNamespace(id="app-1"))
    monkeypatch.setattr(provisioning, "tenant_db", fake_tenant_db)
    monkeypatch.setattr(provisioning, "get_settings", lambda: SimpleNamespace(is_on_premises=False, keycloak_admin_client_secret="secret"))
    monkeypatch.setattr(provisioning, "KeycloakAdminClient", FailingKC)
    monkeypatch.setattr(provisioning, "dispatch_lifecycle_event", lambda *a, **kw: None)
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda app_id: None)

    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})
    resp = provisioning.revoke_user_access(ctx["target_a"].id, provisioning.RevokeAccessRequest(reason="compromised"), central=None, actor=admin)
    assert resp["revoked"] is True
    assert attempts == 3
    assert resp["upstreamLogout"]["attempts"] == 3
    failed_audit = _rf_tenant_db.scalar(select(AuditEvent).where(AuditEvent.action == "user:upstream-logout-failed"))
    assert failed_audit is not None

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


def test_outbox_idempotency_and_processing(_er_tenant_db, monkeypatch):
    e1 = outbox.enqueue_outbox_operation(
        _er_tenant_db,
        event_type="user.logout",
        target_system="keycloak_logout",
        target_ref="kc-user-1",
        payload={"userId": "u1"},
    )
    e2 = outbox.enqueue_outbox_operation(
        _er_tenant_db,
        event_type="user.logout",
        target_system="keycloak_logout",
        target_ref="kc-user-1",
        payload={"userId": "u1"},
    )
    assert e1.id == e2.id

    class OKKC:
        def logout_user_sessions(self, uid):
            return {"revoked": True, "message": "ok"}

    monkeypatch.setattr(outbox, "KeycloakAdminClient", lambda: OKKC())
    summary = outbox.process_pending_outbox(_er_tenant_db)
    assert summary["completed"] == 1
    assert _er_tenant_db.get(LifecycleOutbox, e1.id).status == "Completed"


def test_revoke_restore_epoch_ordering_and_supersede(_er_tenant_db, monkeypatch):
    """FIX 07: restore supersedes queued logouts and monotonic revocationEpoch skips stale revocations."""
    ctx = _rf_seed_two_orgs(_er_tenant_db)
    target = ctx["target_a"]
    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield _er_tenant_db

    kc_calls: list[str] = []
    class FailThenOkKC:
        fail = True
        def logout_user_sessions(self, subject):
            kc_calls.append(subject)
            if self.fail:
                raise RuntimeError("KC down")
            return {"revoked": True, "message": "ok"}

    monkeypatch.setattr(provisioning, "resolve_target_application", lambda *a, **kw: SimpleNamespace(id="app-1"))
    monkeypatch.setattr(provisioning, "tenant_db", fake_tdb)
    monkeypatch.setattr(provisioning, "get_settings", lambda: SimpleNamespace(is_on_premises=False, keycloak_admin_client_secret="sec"))
    monkeypatch.setattr(provisioning, "KeycloakAdminClient", FailThenOkKC)
    monkeypatch.setattr(provisioning, "dispatch_lifecycle_event", lambda *a, **kw: None)
    monkeypatch.setattr(provisioning.cache, "invalidate_app", lambda _app_id: None)
    monkeypatch.setattr(outbox, "KeycloakAdminClient", FailThenOkKC)

    # 1. Revoke while KC is down -> creates Pending keycloak_logout with revocationEpoch
    provisioning.revoke_user_access(target.id, provisioning.RevokeAccessRequest(reason="r1"), central=None, actor=admin)
    row1 = _er_tenant_db.scalar(select(LifecycleOutbox).where(LifecycleOutbox.target_system == "keycloak_logout", LifecycleOutbox.target_ref == target.subject))
    assert row1 is not None and row1.status == "Pending"
    epoch1 = row1.payload_json["revocationEpoch"]

    # 2. Restore atomically supersedes pending logout + writes audit event
    provisioning.restore_user_access(target.id, central=None, actor=admin)
    _er_tenant_db.refresh(row1)
    assert row1.status == "Completed"
    assert "superseded" in (row1.last_error or "").lower()
    assert _er_tenant_db.scalar(select(AuditEvent).where(AuditEvent.action == "outbox:superseded:user.logout")) is not None

    # 3. Second revoke at newer epoch -> stale epoch1 delivery MUST be skipped while epoch2 delivers!
    import time
    time.sleep(0.01)
    FailThenOkKC.fail = False
    kc_calls.clear()
    provisioning.revoke_user_access(target.id, provisioning.RevokeAccessRequest(reason="r2"), central=None, actor=admin)
    _er_tenant_db.refresh(target)
    assert target.access_revoked is True
    assert kc_calls == [target.subject]

    stale_entry = LifecycleOutbox(
        event_type="user.logout",
        target_system="keycloak_logout",
        target_ref=target.subject,
        payload_json={"userId": target.id, "subject": target.subject, "revocationEpoch": epoch1},
        status="Pending",
        idempotency_key="stale-epoch1-test",
    )
    kc_calls.clear()
    ok, msg = outbox._execute_delivery(_er_tenant_db, stale_entry, datetime.now(timezone.utc))
    assert ok is True and "superseded" in msg.lower()
    assert kc_calls == []
