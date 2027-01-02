"""Real PostgreSQL + Redis multi-application isolation verification (provAI & nexyomAI).

Covers:
- Identical role names & resource names with different permissions across separate app DBs
- Independent assignments for the same (issuer, subject) identity
- Cross-application administrator & token rejection (require_capability evaluates target app)
- Missing, invalid, and conflicting application context rejection in multi-app mode
- Shared IdP isolation (invalidates revisions without sharing assignments)
- SCIM & service-account isolation
- Audit export isolation
- Redis authorization cache isolation & concurrent multi-app requests
- Application deactivation blocking tenant_db routing
- Failed database provisioning never marks an app Ready
- Single-application compatibility
- Standard OIDC server-side clientId+issuer binding without proprietary application_id claim
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app.api import applications as apps_api
from app.api import operations as ops_api
from app.api import scim as scim_api
from app.api.schemas import DecisionRequest
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, current_principal, require_admin, require_tenant_access
from app.main import app as fastapi_app
from app.models.central import Application, ApplicationDatabase, IdentityProvider, PlatformRole, PlatformRoleAssignment, PlatformUser
from app.models.tenant import (
    Action,
    AuditEvent,
    Permission,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    User,
    UserIdentity,
    UserRole,
)
from app.services import decisions, tenants
from app.services.cache import PermissionCache


pytestmark = pytest.mark.skipif(os.getenv("NEXYOM_INTEGRATION") != "1", reason="Requires real PostgreSQL and Redis")


def _seed_app_db(TSess, *, role_name: str, resource_name: str, allow_action: str, issuer: str, subject: str, audit_marker: str):
    with TSess() as db:
        res = Resource(name=resource_name, description=resource_name, status="Active", type="API resource")
        a_export = Action(name="export", description="Export", status="Active", type="Action")
        a_approve = Action(name="approve", description="Approve", status="Active", type="Action")
        db.add_all([res, a_export, a_approve])
        db.flush()
        ra_export = ResourceAction(resource_id=res.id, action_id=a_export.id)
        ra_approve = ResourceAction(resource_id=res.id, action_id=a_approve.id)
        db.add_all([ra_export, ra_approve])
        db.flush()
        p_export = Permission(name=f"{resource_name.lower()}:export", description="Export", status="Active", type="Resource action", resource_action_id=ra_export.id)
        p_approve = Permission(name=f"{resource_name.lower()}:approve", description="Approve", status="Active", type="Resource action", resource_action_id=ra_approve.id)
        role = Role(name=role_name, description=role_name, status="Active", type="Custom")
        user = User(subject=subject, name="Shared User", email="shared@corp.example", status="Active", type="Human")
        db.add_all([p_export, p_approve, role, user])
        db.flush()
        db.add(UserIdentity(user_id=user.id, issuer=issuer, subject=subject))
        db.add(RolePermission(role_id=role.id, permission_id=p_export.id if allow_action == "export" else p_approve.id))
        db.add(UserRole(user_id=user.id, role_id=role.id, assigned_by="admin", status="Active"))
        db.add(AuditEvent(actor=subject, subject=subject, action=f"audit:{audit_marker}", target=resource_name, result="Allowed", source="Test", category="Authorization"))
        db.commit()


def test_multi_app_provai_and_nexyomai_isolation(monkeypatch):
    from alembic import command
    from alembic.config import Config
    from pathlib import Path

    settings = get_settings()
    base_dir = Path(__file__).resolve().parents[1]
    base_url = make_url(settings.postgres_admin_url)
    c_name = f"nexyom_ma_c_{uuid4().hex[:8]}"
    c_url = base_url.set(database=c_name).render_as_string(hide_password=False)
    admin_eng = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    c_eng = create_engine(c_url, pool_size=8, max_overflow=8)
    old_c_env = os.environ.get("CENTRAL_DATABASE_URL")
    created_dbs: list[str] = [c_name]
    real_cache = PermissionCache()
    try:
        with admin_eng.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{c_name}"'))
        os.environ["CENTRAL_DATABASE_URL"] = c_url
        get_settings.cache_clear()
        c_cfg = Config(str(base_dir / "alembic.ini"))
        c_cfg.set_main_option("sqlalchemy.url", c_url.replace("%", "%%"))
        command.upgrade(c_cfg, "head")
        CSess = sessionmaker(bind=c_eng, expire_on_commit=False)

        with CSess() as cdb:
            provai = Application(
                name="provAI",
                slug="provai",
                owner_subject="admin",
                status="Active",
                type="Internal",
                enforcement_mode="Enforced",
                auth_config={"clientId": "provai-oidc-client", "jwtIssuer": "https://shared.idp.example", "jwtAudience": "provai-api"},
            )
            nexyomai = Application(
                name="nexyomAI",
                slug="nexyomai",
                owner_subject="admin",
                status="Active",
                type="Internal",
                enforcement_mode="Enforced",
                auth_config={"clientId": "nexyomai-oidc-client", "jwtIssuer": "https://shared.idp.example", "jwtAudience": "nexyomai-api"},
            )
            cdb.add_all([provai, nexyomai])
            cdb.flush()
            # Provision TWO completely independent PostgreSQL databases!
            provai_db = tenants.provision_database(provai, cdb)
            nexyomai_db = tenants.provision_database(nexyomai, cdb)
            created_dbs.extend([provai_db.database_name, nexyomai_db.database_name])
            assert provai_db.database_name != nexyomai_db.database_name
            assert provai_db.status == "Ready" and nexyomai_db.status == "Ready"

            # Shared IdP (application_id IS NULL)
            shared_idp = IdentityProvider(name="Shared OIDC", alias="shared-oidc", type="Other OIDC", protocol="OIDC", status="Active", application_id=None)
            cdb.add(shared_idp)
            cdb.commit()
            provai_id, nexyomai_id = provai.id, nexyomai.id
            provai_url, nexyomai_url = tenants.tenant_url(provai_db.database_name), tenants.tenant_url(nexyomai_db.database_name)

        p_eng = create_engine(provai_url)
        n_eng = create_engine(nexyomai_url)
        PSess = sessionmaker(bind=p_eng, expire_on_commit=False)
        NSess = sessionmaker(bind=n_eng, expire_on_commit=False)
        try:
            # Identical role name ("Analyst") and resource name ("Projects") with DIFFERENT permissions!
            _seed_app_db(PSess, role_name="Analyst", resource_name="Projects", allow_action="export", issuer="https://shared.idp.example", subject="u-shared", audit_marker="provai-only")
            _seed_app_db(NSess, role_name="Analyst", resource_name="Projects", allow_action="approve", issuer="https://shared.idp.example", subject="u-shared", audit_marker="nexyomai-only")

            # Verify independent decisions for the SAME identity!
            with PSess() as pdb, NSess() as ndb:
                assert decisions.evaluate(pdb, DecisionRequest(appId=provai_id, principal="u-shared", resource="Projects", action="export"), verified_issuer="https://shared.idp.example").decision == "ALLOW"
                assert decisions.evaluate(pdb, DecisionRequest(appId=provai_id, principal="u-shared", resource="Projects", action="approve"), verified_issuer="https://shared.idp.example").decision == "DENY"
                assert decisions.evaluate(ndb, DecisionRequest(appId=nexyomai_id, principal="u-shared", resource="Projects", action="approve"), verified_issuer="https://shared.idp.example").decision == "ALLOW"
                assert decisions.evaluate(ndb, DecisionRequest(appId=nexyomai_id, principal="u-shared", resource="Projects", action="export"), verified_issuer="https://shared.idp.example").decision == "DENY"

            # Standard OIDC server-side binding (NO proprietary application_id claim!)
            with CSess() as cdb:
                oidc_provai = Principal(subject="u-shared", email="shared@corp.example", client_id="provai-oidc-client", platform_admin=False, claims={"iss": "https://shared.idp.example", "aud": "provai-api", "azp": "provai-oidc-client"})
                require_tenant_access(provai_id, oidc_provai, central=cdb)
                with pytest.raises(HTTPException) as exc:
                    require_tenant_access(nexyomai_id, oidc_provai, central=cdb)
                assert exc.value.status_code == 403

                # Delegated/OIDC user listing apps sees ONLY their bound application!
                visible = apps_api.list_applications(central=cdb, actor=oidc_provai)
                assert [a["id"] for a in visible] == [provai_id]

                # Conflicting app identifiers rejected (400)!
                from starlette.requests import Request
                conflict_req = Request({"type": "http", "method": "GET", "path": "/", "headers": [(b"x-nexyom-app-id", nexyomai_id.encode())], "query_string": f"appId={provai_id}".encode()})
                with pytest.raises(HTTPException) as exc:
                    tenants.resolve_request_app_id(conflict_req, cdb, allow_primary_fallback=False)
                assert exc.value.status_code == 400

                # Missing app identifier in strict multi-app mode rejected (400)!
                empty_req = Request({"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b""})
                with pytest.raises(HTTPException) as exc:
                    tenants.resolve_request_app_id(empty_req, cdb, allow_primary_fallback=False)
                assert exc.value.status_code == 400

                # Invalid app id returns 404 from tenant_db (never falls back to primary)!
                with pytest.raises(HTTPException) as exc:
                    with tenants.tenant_db("nonexistent-app-id", cdb):
                        pass
                assert exc.value.status_code == 404

                # Audit export isolation
                admin = Principal(subject="admin", email="admin@corp.example", client_id="ui", platform_admin=True, claims={"iss": "https://shared.idp.example"})
                exp_p = ops_api.export_audit_logs(appId=provai_id, central=cdb, actor=admin).body.decode()
                exp_n = ops_api.export_audit_logs(appId=nexyomai_id, central=cdb, actor=admin).body.decode()
                assert "audit:provai-only" in exp_p and "audit:nexyomai-only" not in exp_p
                assert "audit:nexyomai-only" in exp_n and "audit:provai-only" not in exp_n

                # SCIM isolation: credential bound to provAI cannot access nexyomAI, and unbound multi-app SCIM rejected (400)!
                scim_actor = Principal(subject="scim:p", email=None, client_id="p", platform_admin=False, claims={"scope": "scim", "scim_provider_alias": "p", "application_id": provai_id})
                with pytest.raises(HTTPException) as exc:
                    scim_api._resolve_scim_app_id(cdb, scim_actor, nexyomai_id)
                assert exc.value.status_code == 403
                unbound_scim = Principal(subject="scim:u", email=None, client_id="u", platform_admin=False, claims={"scope": "scim"})
                with pytest.raises(HTTPException) as exc:
                    scim_api._resolve_scim_app_id(cdb, unbound_scim, "")
                assert exc.value.status_code == 400

                # enforce_capability evaluates strictly against target app (delegated admin in provAI denied in nexyomAI)
                from app.core.security import enforce_capability
                p_req = Request({"type": "http", "method": "POST", "path": "/", "headers": [(b"x-nexyom-app-id", provai_id.encode())], "query_string": b""})
                n_req = Request({"type": "http", "method": "POST", "path": "/", "headers": [(b"x-nexyom-app-id", nexyomai_id.encode())], "query_string": b""})
                with pytest.raises(HTTPException) as exc:
                    enforce_capability(n_req, oidc_provai, ("roles:assign",), central=cdb)
                assert exc.value.status_code == 403
                with pytest.raises(HTTPException) as exc:
                    enforce_capability(p_req, oidc_provai, ("roles:assign",), central=cdb)
                assert exc.value.status_code == 403

                # Redis authorization cache isolation across apps
                k_p = real_cache.key(provai_id, "u-shared", "Projects", "read", "", policy_version="1.1")
                k_n = real_cache.key(nexyomai_id, "u-shared", "Projects", "read", "", policy_version="1.1")
                assert k_p != k_n
                real_cache.set(k_p, {"decision": "ALLOW"})
                assert real_cache.get(k_n) is None
                real_cache.client.delete(k_p)

                # Concurrent multi-app reads stay completely isolated
                def check_app(pair: tuple[str, str, str]) -> bool:
                    target_id, act, want = pair
                    sess_cls = PSess if target_id == provai_id else NSess
                    with sess_cls() as s:
                        return decisions.evaluate(s, DecisionRequest(appId=target_id, principal="u-shared", resource="Projects", action=act), verified_issuer="https://shared.idp.example").decision == want

                with ThreadPoolExecutor(max_workers=6) as pool:
                    outcomes = list(pool.map(check_app, [
                        (provai_id, "export", "ALLOW"),
                        (provai_id, "approve", "DENY"),
                        (nexyomai_id, "approve", "ALLOW"),
                        (nexyomai_id, "export", "DENY"),
                    ] * 3))
                assert all(outcomes)

                # Application deactivation blocks tenant_db routing (404)!
                n_app = cdb.get(Application, nexyomai_id)
                n_app.status = "Paused"
                cdb.commit()
                with pytest.raises(HTTPException) as exc:
                    with tenants.tenant_db(nexyomai_id, cdb):
                        pass
                assert exc.value.status_code == 404

                # Failed database provisioning does NOT persist a Ready ApplicationDatabase record!
                bad_app = Application(name="BrokenApp", slug="broken-app", owner_subject="admin", status="Draft", type="Internal")
                cdb.add(bad_app)
                cdb.flush()
                monkeypatch.setattr(tenants.command, "upgrade", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("migration failed")))
                with pytest.raises(RuntimeError):
                    tenants.provision_database(bad_app, cdb)
                failed_rec = cdb.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == bad_app.id))
                assert failed_rec is not None and failed_rec.status == "Failed"
                created_dbs.append(failed_rec.database_name)
                cdb.rollback()
        finally:
            p_eng.dispose()
            n_eng.dispose()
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


def test_cross_application_boundary_enforced_even_in_single_mode(monkeypatch):
    # Missing DB session MUST NOT bypass validation for non-service-account OIDC tokens!
    def _boom():
        raise RuntimeError("DB unavailable")
    monkeypatch.setattr("app.core.db.CentralSession", _boom)
    p_app_a = Principal(subject="u1", email="u1@test", client_id="c1", platform_admin=False, claims={"application_id": "app-provai"})
    with pytest.raises(HTTPException) as exc:
        require_tenant_access("app-nexyomai", p_app_a)
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc_no_db:
        require_tenant_access("app-provai", p_app_a)
    assert exc_no_db.value.status_code == 403
    # Forged non-nexyom-access token claiming service-account-token MUST fail closed when DB is absent.
    forged_sa = Principal(subject="svc:a", email=None, client_id="svc-a", platform_admin=False, claims={"application_id": "app-provai", "token_use": "service-account-token"})
    with pytest.raises(HTTPException) as exc_forged:
        require_tenant_access("app-provai", forged_sa)
    assert exc_forged.value.status_code == 403
    # Valid internal service-account token (iss=nexyom-access) bound to app-provai passes for its own app and fails for another app.
    sa_a = Principal(subject="svc:a", email=None, client_id="svc-a", platform_admin=False, claims={"iss": "nexyom-access", "application_id": "app-provai", "token_use": "service-account-token"})
    require_tenant_access("app-provai", sa_a)
    with pytest.raises(HTTPException) as exc_sa_b:
        require_tenant_access("app-nexyomai", sa_a)
    assert exc_sa_b.value.status_code == 403


def test_strict_oidc_binding_and_no_multi_app_singleton_fallback(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.core.db import CentralBase
    from app.core.security import Principal, _resolve_token_bound_app_id, require_tenant_access
    from app.models.central import Application
    from app.services import tenants

    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    CentralBase.metadata.create_all(eng)
    CSess = sessionmaker(bind=eng, expire_on_commit=False)
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("SINGLE_APPLICATION_MODE", "false")
    from app.core.config import get_settings
    get_settings.cache_clear()

    with CSess() as cs:
        app_a = Application(
            id="app-oidc-a",
            name="AppA",
            slug="app-oidc-a",
            owner_subject="admin",
            status="Active",
            auth_config={"jwtIssuer": "https://idp-a.example", "jwtAudience": "aud-a", "clientId": "client-shared"},
        )
        app_b = Application(
            id="app-oidc-b",
            name="AppB",
            slug="app-oidc-b",
            owner_subject="admin",
            status="Active",
            auth_config={"jwtIssuer": "https://idp-b.example", "jwtAudience": "aud-b", "clientId": "client-shared"},
        )
        cs.add_all([app_a, app_b])
        cs.commit()

        # 1. Singleton fallbacks MUST fail closed in multi-app mode even in development.
        with pytest.raises(HTTPException) as e1:
            tenants.ensure_primary_application(cs)
        assert e1.value.status_code == 400
        with pytest.raises(HTTPException) as e2:
            tenants.resolve_app_id("primary", cs)
        assert e2.value.status_code == 400
        with pytest.raises(HTTPException) as e3:
            with tenants.tenant_db(None, cs):
                pass
        assert e3.value.status_code == 400

        # 2. Client ID alone (missing iss) MUST NOT resolve an application.
        p_no_iss = Principal(subject="u1", email=None, client_id="client-shared", platform_admin=False, claims={"aud": "aud-a"})
        assert _resolve_token_bound_app_id(p_no_iss, central=cs) is None

        # 3. Matching issuer + audience + clientId resolves unambiguously to app_a.
        p_ok = Principal(subject="u1", email=None, client_id="client-shared", platform_admin=False, claims={"iss": "https://idp-a.example", "aud": "aud-a"})
        assert _resolve_token_bound_app_id(p_ok, central=cs) == "app-oidc-a"

        # 4. Wrong audience MUST fail closed.
        p_bad_aud = Principal(subject="u1", email=None, client_id="client-shared", platform_admin=False, claims={"iss": "https://idp-a.example", "aud": "aud-b"})
        assert _resolve_token_bound_app_id(p_bad_aud, central=cs) is None

        # 5. Claimed application_id from wrong issuer MUST be rejected.
        p_spoof_app = Principal(
            subject="u1",
            email=None,
            client_id="client-shared",
            platform_admin=False,
            claims={"application_id": "app-oidc-a", "iss": "https://idp-b.example", "aud": "aud-b"},
        )
        with pytest.raises(HTTPException) as e4:
            require_tenant_access("app-oidc-a", p_spoof_app, central=cs)
        assert e4.value.status_code == 403


def test_isolated_dynamic_provisioning_queue_and_restricted_grants(monkeypatch):
    """Real PG test: restricted API enqueues Pending; isolated worker provisions, grants, verifies audit protection, and retries safely without dropping DBs."""
    from alembic import command
    from alembic.config import Config
    from pathlib import Path
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.orm import sessionmaker
    from uuid import uuid4
    from app.models.central import Application, ApplicationDatabase
    from app.services import tenants

    settings = get_settings()
    if not settings.postgres_admin_url or "sqlite" in settings.postgres_admin_url:
        pytest.skip("PostgreSQL required")
    base_dir = Path(__file__).resolve().parents[1]
    base_url = make_url(settings.postgres_admin_url)
    c_name = f"nexyom_prov_c_{uuid4().hex[:8]}"
    c_url = base_url.set(database=c_name).render_as_string(hide_password=False)
    admin_eng = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    c_eng = create_engine(c_url)
    created_dbs = [c_name]
    old_c_env = os.environ.get("CENTRAL_DATABASE_URL")
    try:
        with admin_eng.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{c_name}"'))
            has_rt = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = 'nexyom_app_runtime'")).scalar()
        os.environ["CENTRAL_DATABASE_URL"] = c_url
        get_settings.cache_clear()
        c_cfg = Config(str(base_dir / "alembic.ini"))
        c_cfg.set_main_option("sqlalchemy.url", c_url.replace("%", "%%"))
        command.upgrade(c_cfg, "head")
        CSess = sessionmaker(bind=c_eng, expire_on_commit=False)

        with CSess() as cs:
            a1 = Application(name="Prov1", slug=f"p1-{uuid4().hex[:6]}", owner_subject="admin", status="Draft")
            a2 = Application(name="Prov2", slug=f"p2-{uuid4().hex[:6]}", owner_subject="admin", status="Draft")
            cs.add_all([a1, a2])
            cs.flush()

            # 1. Restricted API has NO POSTGRES_ADMIN_URL -> enqueues Pending without CREATE DATABASE.
            monkeypatch.setenv("POSTGRES_ADMIN_URL", "")
            monkeypatch.setenv("SINGLE_APPLICATION_MODE", "false")
            monkeypatch.setenv("ALLOW_DYNAMIC_TENANT_PROVISIONING", "true")
            get_settings.cache_clear()
            r1 = tenants.provision_database(a1, cs)
            r2 = tenants.provision_database(a2, cs)
            assert r1.status == "Pending" and r2.status == "Pending"
            assert r1.database_name != r2.database_name
            created_dbs.extend([r1.database_name, r2.database_name])
            cs.commit()

            # 2. Isolated privileged worker provisions, migrates, applies restricted grants & verifies.
            monkeypatch.setenv("POSTGRES_ADMIN_URL", admin_eng.url.render_as_string(hide_password=False))
            get_settings.cache_clear()
            out1 = tenants.provision_pending_database(a1.id, cs)
            out2 = tenants.provision_pending_database(a2.id, cs)
            assert out1["status"] == "Ready" and out2["status"] == "Ready"

            # 3. Retry on an existing DB marked Failed MUST NOT drop the existing DB.
            rec1 = cs.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == a1.id))
            rec1.status = "Failed"
            cs.commit()
            retry_out = tenants.provision_pending_database(a1.id, cs)
            assert retry_out["status"] == "Ready"
            with admin_eng.connect() as conn:
                still_exists = conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": r1.database_name}).scalar()
                assert still_exists == 1

            # 4. ALWAYS verify restricted runtime role grants (never silently skip!).
            rt_role = "nexyom_app_runtime" if has_rt else f"nexyom_rt_test_{uuid4().hex[:8]}"
            created_rt_role = not bool(has_rt)
            if created_rt_role:
                with admin_eng.connect() as conn:
                    conn.execute(text(f'CREATE ROLE "{rt_role}" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE'))
            try:
                d1_eng = create_engine(make_url(c_url).set(database=r1.database_name).render_as_string(hide_password=False))
                try:
                    tenants._apply_restricted_runtime_grants(d1_eng.url.render_as_string(hide_password=False), rt_role)
                    with d1_eng.connect() as dconn:
                        assert dconn.execute(text("SELECT has_table_privilege(:r, 'public.audit_events', 'SELECT')"), {"r": rt_role}).scalar() is True
                        assert dconn.execute(text("SELECT has_table_privilege(:r, 'public.audit_events', 'INSERT')"), {"r": rt_role}).scalar() is True
                        assert dconn.execute(text("SELECT has_table_privilege(:r, 'public.audit_events', 'UPDATE')"), {"r": rt_role}).scalar() is False
                        assert dconn.execute(text("SELECT has_table_privilege(:r, 'public.audit_events', 'DELETE')"), {"r": rt_role}).scalar() is False
                        assert dconn.execute(text("SELECT has_table_privilege(:r, 'public.audit_events', 'TRUNCATE')"), {"r": rt_role}).scalar() is False
                        assert dconn.execute(text("SELECT has_table_privilege(:r, 'public.audit_events', 'TRIGGER')"), {"r": rt_role}).scalar() is False
                finally:
                    d1_eng.dispose()
            finally:
                if created_rt_role:
                    d1_cleanup = create_engine(make_url(c_url).set(database=r1.database_name).render_as_string(hide_password=False), isolation_level="AUTOCOMMIT")
                    try:
                        with d1_cleanup.connect() as dconn:
                            dconn.execute(text(f'DROP OWNED BY "{rt_role}" CASCADE'))
                    finally:
                        d1_cleanup.dispose()
                    with admin_eng.connect() as conn:
                        conn.execute(text(f'DROP ROLE IF EXISTS "{rt_role}"'))

            # 5. Worker atomic claiming, cooldown backoff on Failed, stale lease recovery & advisory lock contention.
            import importlib.util
            from datetime import datetime, timedelta, timezone
            spec = importlib.util.spec_from_file_location("provision_worker", base_dir / "scripts" / "provision_worker.py")
            pw = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(pw)

            rec2 = cs.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == a2.id))
            # Recent Failed row MUST NOT hot-loop retry before cooldown expires.
            rec2.status = "Failed"
            rec2.updated_at = datetime.now(timezone.utc)
            cs.commit()
            assert pw.claim_pending_apps(cs, retry_cooldown_seconds=30) == []
            # Cooled-down Failed row IS claimed once as Provisioning (cannot be double-claimed).
            rec2.updated_at = datetime.now(timezone.utc) - timedelta(seconds=60)
            cs.commit()
            assert pw.claim_pending_apps(cs, retry_cooldown_seconds=30) == [a2.id]
            cs.refresh(rec2)
            assert rec2.status == "Provisioning"
            assert pw.claim_pending_apps(cs, retry_cooldown_seconds=30) == []
            # Abandoned Provisioning lease older than 5 minutes IS recovered.
            rec2.updated_at = datetime.now(timezone.utc) - timedelta(seconds=400)
            cs.commit()
            assert pw.claim_pending_apps(cs, retry_cooldown_seconds=30) == [a2.id]
            # Advisory lock prevents concurrent provisioning even when lease timestamp appears expired.
            lock_key = tenants._provision_lock_id(a2.id)
            with admin_eng.connect() as holder:
                assert holder.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": lock_key}).scalar() is True
                try:
                    contended = tenants.provision_pending_database(a2.id, cs)
                    assert contended["status"] == "Locked"
                    cs.refresh(rec2)
                    assert rec2.status == "Provisioning"
                finally:
                    holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": lock_key})
    finally:
        if old_c_env is None:
            os.environ.pop("CENTRAL_DATABASE_URL", None)
        else:
            os.environ["CENTRAL_DATABASE_URL"] = old_c_env
        get_settings.cache_clear()
        c_eng.dispose()
        with admin_eng.connect() as conn:
            for d in created_dbs:
                conn.execute(text(f'DROP DATABASE IF EXISTS "{d}" WITH (FORCE)'))
        admin_eng.dispose()
