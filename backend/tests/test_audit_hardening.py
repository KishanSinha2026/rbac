"""Regression tests covering P0/P1/P2 audit hardening fixes."""
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.api import access, directory, rbac
from app.api.schemas import DecisionRequest
from app.core.db import TenantBase
from app.core.security import Principal, get_actor_authority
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
from app.services.directory_connectors import validate_kerberos_config
from app.services.keycloak import KeycloakAdminClient


@pytest.fixture
def tenant_session():
    engine = create_engine("sqlite:///:memory:")
    TenantBase.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as session:
        yield session
    engine.dispose()


def _seed_basic(db):
    res = Resource(name="projects", status="Active", type="Domain")
    act = Action(name="read", status="Active", type="Standard")
    scope_org = Scope(name="Organization", status="Active", type="Custom", inherit_permissions=True)
    scope_prj = Scope(name="Project", status="Active", type="Custom", inherit_permissions=True)
    db.add_all([res, act, scope_org, scope_prj])
    db.flush()
    link = ResourceAction(resource_id=res.id, action_id=act.id)
    db.add(link)
    db.flush()
    perm = Permission(name="projects:read", resource_action_id=link.id, status="Active", type="Action")
    db.add(perm)
    db.flush()
    role = Role(name="reader", status="Active", type="Custom", scope_access_mode="scoped")
    db.add(role)
    db.flush()
    db.add(RolePermission(role_id=role.id, permission_id=perm.id))
    db.add(RoleScope(role_id=role.id, scope_id=scope_org.id))
    db.add(RoleScope(role_id=role.id, scope_id=scope_prj.id))
    inst_a = ScopeInstance(scope_id=scope_org.id, value="org-a", display_name="Org A", inherit_from_parent=True)
    inst_a1 = ScopeInstance(scope_id=scope_prj.id, value="prj-a1", display_name="Prj A1", inherit_from_parent=True)
    inst_b = ScopeInstance(scope_id=scope_org.id, value="org-b", display_name="Org B", inherit_from_parent=True)
    db.add_all([inst_a, inst_b])
    db.flush()
    inst_a1.parent_id = inst_a.id
    db.add(inst_a1)
    db.flush()
    return perm, role, inst_a, inst_a1, inst_b


def test_inactive_paused_and_deleted_groups_do_not_grant_permissions_or_capabilities(tenant_session):
    _perm, role, _inst_a, _inst_a1, _inst_b = _seed_basic(tenant_session)
    role.scope_access_mode = "global"
    pol = Policy(name="roles_assign", effect="Allow", type="Delegated", status="Active", priority=50, unconditional=True, oauth_scopes=["roles:assign"])
    user = User(subject="u-grp", name="Grp User", email="u@test", status="Active", type="Human")
    grp = Group(name="eng", status="Active", type="Manual", deleted_in_source=False)
    tenant_session.add_all([pol, user, grp])
    tenant_session.flush()
    tenant_session.add(RolePolicy(role_id=role.id, policy_id=pol.id))
    tenant_session.add(GroupRoleMapping(group_id=grp.id, role_id=role.id))
    tenant_session.add(UserGroup(user_id=user.id, group_id=grp.id))
    tenant_session.commit()

    principal = Principal(subject="u-grp", email="u@test", client_id=None, platform_admin=False, claims={})
    # Active group grants both permission and delegated capability
    assert decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-grp", resource="projects", action="read")).decision == "ALLOW"
    assert "roles:assign" in get_actor_authority(tenant_session, principal)["capabilities"]

    # Paused group immediately stops granting both
    grp.status = "Paused"
    tenant_session.commit()
    assert decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-grp", resource="projects", action="read")).decision == "DENY"
    assert "roles:assign" not in get_actor_authority(tenant_session, principal)["capabilities"]

    # Deleted-in-source group also stops granting both even if status is Active
    grp.status = "Active"
    grp.deleted_in_source = True
    tenant_session.commit()
    assert decisions.evaluate(tenant_session, DecisionRequest(appId="primary", principal="u-grp", resource="projects", action="read")).decision == "DENY"
    assert "roles:assign" not in get_actor_authority(tenant_session, principal)["capabilities"]


def test_delegated_admin_cross_scope_boundary_enforced(tenant_session):
    _perm, role, inst_a, inst_a1, inst_b = _seed_basic(tenant_session)
    pol = Policy(name="roles_assign", effect="Allow", type="Delegated", status="Active", priority=50, unconditional=True, oauth_scopes=["roles:assign"])
    delegated = User(subject="del-a", name="Delegated A", email="dela@test", status="Active", type="Human")
    tenant_session.add_all([pol, delegated])
    tenant_session.flush()
    tenant_session.add(RolePolicy(role_id=role.id, policy_id=pol.id))
    tenant_session.add(RoleScopeAssignment(user_id=delegated.id, role_id=role.id, scope_instance_id=inst_a.id, status="Active"))
    tenant_session.commit()

    actor = Principal(subject="del-a", email="dela@test", client_id=None, platform_admin=False, claims={})

    # Allowed inside assigned scope and inheriting child
    rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_a.id, "assign")
    rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_a1.id, "assign")
    rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_a1.id, "revoke")

    # Blocked on sibling scope or global scope
    with pytest.raises(HTTPException) as exc_other:
        rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_b.id, "assign")
    assert exc_other.value.status_code == 403

    with pytest.raises(HTTPException) as exc_revoke:
        rbac._assert_actor_assignment_boundary(tenant_session, actor, role, inst_b.id, "revoke")
    assert exc_revoke.value.status_code == 403

    with pytest.raises(HTTPException) as exc_global:
        rbac._assert_actor_assignment_boundary(tenant_session, actor, role, None, "assign")
    assert exc_global.value.status_code == 403


def test_untrusted_scope_header_guard(tenant_session):
    _seed_basic(tenant_session)
    org_scope = tenant_session.scalar(select(Scope).where(Scope.name == "Organization"))
    # Valid matching scope instance
    assert access._validate_untrusted_scope_header(tenant_session, "/api/orgs/org-a", "org-a") is None
    # Valid registered Scope.name and Scope.id must be accepted (regression test for scalars vs execute)
    assert access._validate_untrusted_scope_header(tenant_session, "/api/orgs", "Organization") is None
    assert access._validate_untrusted_scope_header(tenant_session, "/api/orgs", org_scope.id) is None
    # Empty header allowed (handled by default-deny for scoped roles)
    assert access._validate_untrusted_scope_header(tenant_session, "/api/orgs/org-a", "") is None
    # Unknown/spoofed scope rejected
    err_unknown = access._validate_untrusted_scope_header(tenant_session, "/api/orgs/org-a", "fake-scope")
    assert err_unknown and "untrusted" in err_unknown.lower()
    # Conflicting path vs header rejected
    err_conflict = access._validate_untrusted_scope_header(tenant_session, "/api/orgs/org-b", "org-a")
    assert err_conflict and "conflicts" in err_conflict.lower()


def test_inactive_global_role_never_grants_global_scope_authority(tenant_session):
    _perm, active_scoped_role, inst_a, inst_a1, inst_b = _seed_basic(tenant_session)
    paused_global_role = Role(name="old-global", status="Paused", type="Custom", scope_access_mode="global")
    user = User(subject="u-mixed", name="Mixed User", email="m@test", status="Active", type="Human")
    tenant_session.add_all([paused_global_role, user])
    tenant_session.flush()
    tenant_session.add(UserRole(user_id=user.id, role_id=paused_global_role.id, assigned_by="adm", status="Active"))
    tenant_session.add(RoleScopeAssignment(user_id=user.id, role_id=active_scoped_role.id, scope_instance_id=inst_a.id, status="Active"))
    tenant_session.commit()

    principal = Principal(subject="u-mixed", email="m@test", client_id=None, platform_admin=False, claims={})
    auth = get_actor_authority(tenant_session, principal)
    assert auth["hasGlobalScope"] is False
    assert auth["allowedScopeInstanceIds"] == {inst_a.id, inst_a1.id}
    assert inst_b.id not in auth["allowedScopeInstanceIds"]


def test_sync_safety_preserves_memberships_and_blocks_partial_reconcile(tenant_session):
    user = User(subject="u-1", name="Alice", email="a@test", status="Active", type="Human", external_source="keycloak")
    grp = Group(name="Team", external_id="g-1", status="Active", type="Synced", external_source="keycloak")
    tenant_session.add_all([user, grp])
    tenant_session.flush()
    tenant_session.add(UserGroup(user_id=user.id, group_id=grp.id))
    tenant_session.commit()

    # Failed membership fetch for g-1 MUST preserve Alice's existing membership
    directory.sync_selected_groups(
        tenant_session,
        [{"id": "g-1", "name": "Team"}],
        {},
        source_name="keycloak",
        failed_group_ids={"g-1"},
    )
    tenant_session.commit()
    assert tenant_session.scalars(select(UserGroup).where(UserGroup.group_id == grp.id)).all()

    # Incomplete or empty reconcile MUST NOT deactivate Alice
    assert directory._reconcile_deleted_users(tenant_session, "keycloak", {"u-other"}, complete=False) == 0
    assert directory._reconcile_deleted_users(tenant_session, "keycloak", set(), complete=True) == 0
    tenant_session.refresh(user)
    assert user.status == "Active" and not user.deleted_in_source

    # Complete non-empty reconcile disables missing user
    assert directory._reconcile_deleted_users(tenant_session, "keycloak", {"u-other"}, complete=True) == 1
    tenant_session.commit()
    tenant_session.refresh(user)
    assert user.status == "Paused" and user.deleted_in_source is True

    # Incomplete LDAP group pause does nothing
    lgrp = Group(name="LTeam", external_id="lg-1", status="Active", type="Synced", external_source="ldap")
    tenant_session.add(lgrp)
    tenant_session.commit()
    assert directory._pause_unselected_ldap_groups(tenant_session, {"lg-2"}, complete=False) == 0
    tenant_session.refresh(lgrp)
    assert lgrp.status == "Active"


def test_keycloak_pagination_exceeds_5000_limit():
    client = KeycloakAdminClient(url="http://kc.test", realm="nexyom", client_id="admin", client_secret="secret")
    total_records = 10250

    def fake_get(url, headers=None, params=None):
        first = params["first"]
        mx = params["max"]
        batch = [{"id": f"u-{i}"} for i in range(first, min(first + mx, total_records))]
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = batch
        resp.raise_for_status.return_value = None
        return resp

    with patch.object(client, "_token", return_value="tok"), patch("httpx.Client") as hc:
        hc.return_value.__enter__.return_value.get.side_effect = fake_get
        rows = client.list_items("users")
    assert len(rows) == total_records


def test_dynamic_middleware_has_no_hardcoded_route_map():
    mw_path = Path(__file__).resolve().parents[2] / "integration-kit" / "nexyomai-backend" / "nexyom_rbac_middleware.py"
    src = mw_path.read_text(encoding="utf-8")
    assert "ROUTE_PERMISSIONS" not in src
    assert "/decisions/check-endpoint" in src
    assert "Shadow" in src and "Disabled" in src and "Enforced" in src


def test_kerberos_validation_distinguishes_config_only():
    res = validate_kerberos_config({"kerberosRealm": "CORP.LOCAL", "kdcHost": "kdc.corp.local", "servicePrincipal": "HTTP/app@CORP.LOCAL"})
    assert res["success"] is True
    assert res["configOnly"] is True
    assert "not live-verified" in res["message"].lower()


def test_role_impact_preview_is_read_only(tenant_session):
    _perm, role, inst_a, _inst_a1, _inst_b = _seed_basic(tenant_session)
    u = User(subject="u-imp", name="Impact User", email="imp@test", status="Active", type="Human")
    tenant_session.add(u)
    tenant_session.flush()
    tenant_session.add(RoleScopeAssignment(user_id=u.id, role_id=role.id, scope_instance_id=inst_a.id, status="Active"))
    tenant_session.commit()

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield tenant_session

    admin = Principal(subject="adm", email=None, client_id=None, platform_admin=True, claims={})
    with patch("app.api.rbac.resolve_target_application", return_value=SimpleNamespace(id="app-1")), \
         patch("app.api.rbac.tenant_db", side_effect=fake_tdb):
        preview = rbac.preview_role_impact(
            role.id,
            rbac.RoleSettingsUpdate(scopeAccessMode="global", permissions=["projects:read", "projects:write"], scopeIds=[]),
            central=None,
            actor=admin,
        )
    assert preview["mutated"] is False
    assert preview["affectedUserCount"] == 1
    assert preview["permissionsAdded"] == ["projects:write"]
    assert preview["proposedScopeAccessMode"] == "global"
    tenant_session.refresh(role)
    assert role.scope_access_mode == "scoped"


def test_disabled_mode_writes_observational_decision_and_audit(tenant_session):
    from starlette.requests import Request
    from app.models.tenant import AuditEvent, AuthorizationDecision

    @contextmanager
    def fake_tdb(_app_id, _central):
        yield tenant_session

    fake_app = SimpleNamespace(id="app-1", enforcement_mode="Disabled")
    actor = Principal(subject="u-obs", email="obs@test", client_id=None, platform_admin=True, claims={})
    req = Request({"type": "http", "method": "POST", "path": "/api/v1/decisions/check-endpoint", "headers": [], "client": ("127.0.0.1", 12345)})

    with patch("app.api.access.ensure_primary_application", return_value=fake_app), \
         patch("app.api.access.tenant_db", side_effect=fake_tdb):
        res_ep = access.decide_endpoint(
            access.EndpointDecisionRequest(appId="app-1", principal="u-obs", method="GET", path="/api/orgs", scope="Organization"),
            req,
            central=None,
            actor=actor,
        )
        res_gw = access.apisix_forward_auth(req, central=None, actor=actor)

    assert res_ep.decision == "ALLOW" and res_ep.enforcementMode == "Disabled"
    assert res_gw["decision"] == "ALLOW" and res_gw["mode"] == "Disabled"
    decs = tenant_session.scalars(select(AuthorizationDecision)).all()
    audits = tenant_session.scalars(select(AuditEvent)).all()
    assert len(decs) == 2 and all(d.enforcement_mode == "Disabled" for d in decs)
    assert len(audits) == 2 and all(a.metadata_json.get("observedOnly") is True for a in audits)


# --- Consolidated from test_audit_compliance.py ---

"""Real PostgreSQL integration tests for Fix 9:
append-only UPDATE/DELETE/TRUNCATE protection, least-privilege runtime DB role,
platform reset & app deletion preservation, deterministic 12-month retention & atomic archival,
tamper detection, CSV formula injection prevention, audit isolation, durable deleted-IdP state,
and shared IdP platform-level outbox queue surviving app removal.
"""

import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from app.api import applications as apps_api
from app.api import identity as idp_api
from app.api import operations as ops_api
from app.core.audit import redact_sensitive
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, _assert_idp_enabled, current_principal
from app.main import app as fastapi_app
from app.models.central import (
    Application,
    IdentityProvider,
    PlatformAuditArchive,
    PlatformAuditLog,
    PlatformLifecycleOutbox,
    RevokedIdentityProvider,
)
from app.models.tenant import AuditArchive, AuditEvent
from app.services import audit_archive, outbox, tenants





@pytest.mark.skipif(os.getenv("NEXYOM_INTEGRATION") != "1", reason="Requires real PostgreSQL")
def test_audit_compliance_triggers_retention_archives_and_isolation(tmp_path, monkeypatch):
    from alembic import command
    from alembic.config import Config

    monkeypatch.setenv("AUDIT_ARCHIVE_DIR", str(tmp_path / "archives"))
    settings = get_settings()
    base_dir = Path(__file__).resolve().parents[1]
    base_url = make_url(settings.central_database_url)
    c_name = f"nexyom_aud_c_{uuid4().hex[:8]}"
    c_url = base_url.set(database=c_name).render_as_string(hide_password=False)
    admin_eng = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    c_eng = create_engine(c_url, pool_size=8, max_overflow=8)
    old_c_env = os.environ.get("CENTRAL_DATABASE_URL")
    created_dbs: list[str] = [c_name]
    rt_role = f"nexyom_rt_{uuid4().hex[:6]}"
    rt_pass = f"Rt!{uuid4().hex[:12]}"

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
            app_a = Application(name="AuditA", slug="audit-a", owner_subject="admin", status="Active", type="Internal")
            app_b = Application(name="AuditB", slug="audit-b", owner_subject="admin", status="Active", type="Internal")
            cdb.add_all([app_a, app_b])
            cdb.flush()
            db_a = tenants.provision_database(app_a, cdb)
            db_b = tenants.provision_database(app_b, cdb)
            created_dbs.extend([db_a.database_name, db_b.database_name])
            cdb.commit()
            app_a_id, app_b_id = app_a.id, app_b.id
            url_a = tenants.tenant_url(db_a.database_name)

        eng_a = create_engine(url_a, pool_size=8, max_overflow=8)
        ASess = sessionmaker(bind=eng_a, expire_on_commit=False)
        try:
            old_ts = datetime.now(timezone.utc) - timedelta(days=400)
            recent_ts = datetime.now(timezone.utc) - timedelta(days=10)

            with ASess() as db:
                # Seed 2 old events (eligible for archive), 1 recent event, and 120 events for full export + CSV injection test.
                db.add(AuditEvent(time=old_ts, actor="old-actor", action="auth:login", target="portal", result="Allowed", source="OIDC", category="Security", tenant_key="org-a", metadata_json=redact_sensitive({"clientSecret": "top-secret-123", "note": "Bearer eyJ.abc.def"})))
                db.add(AuditEvent(time=old_ts + timedelta(seconds=10), actor="old-actor-2", action="=SUM(1,2)", target="+cmd|' /C calc'!A0", result="Denied", source="Test", category="Authorization", tenant_key="org-b"))
                db.add(AuditEvent(time=recent_ts, actor="recent-actor", action="policy:update", target="p1", result="Changed", source="Admin API", category="RBAC", tenant_key="org-a"))
                for i in range(120):
                    db.add(AuditEvent(time=recent_ts + timedelta(seconds=i), actor=f"bulk-{i}", action="decision:check", target=f"r-{i}", result="Allowed", source="API", category="Authorization", tenant_key="org-a"))
                db.commit()

            # 22. Verify secrets and Bearer tokens are redacted in stored audit metadata.
            with ASess() as db:
                ev0 = db.scalar(select(AuditEvent).where(AuditEvent.actor == "old-actor"))
                assert "top-secret-123" not in json.dumps(ev0.metadata_json)
                assert "eyJ.abc.def" not in json.dumps(ev0.metadata_json)

            # 1, 2, 3. Unauthorized UPDATE, DELETE, TRUNCATE rejected by PostgreSQL triggers!
            with eng_a.connect() as conn:
                with pytest.raises(DBAPIError):
                    conn.execute(text("UPDATE audit_events SET result = 'Denied' WHERE actor = 'old-actor'"))
                conn.rollback()
                with pytest.raises(DBAPIError):
                    conn.execute(text("DELETE FROM audit_events WHERE actor = 'old-actor'"))
                conn.rollback()
                with pytest.raises(DBAPIError):
                    conn.execute(text("TRUNCATE TABLE audit_events"))
                conn.rollback()

            with c_eng.connect() as conn:
                with pytest.raises(DBAPIError):
                    conn.execute(text("TRUNCATE TABLE platform_audit_logs"))
                conn.rollback()

            # 4. Least-privilege runtime DB role CANNOT disable audit trigger or mutate/truncate audit_events!
            with eng_a.connect() as conn:
                conn.execute(text(f"CREATE ROLE {rt_role} LOGIN PASSWORD '{rt_pass}' NOSUPERUSER NOCREATEDB NOCREATEROLE"))
                conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {rt_role}"))
                conn.execute(text(f"GRANT SELECT, INSERT ON TABLE audit_events TO {rt_role}"))
                conn.commit()
            rt_url = make_url(url_a).set(username=rt_role, password=rt_pass)
            rt_eng = create_engine(rt_url)
            try:
                with rt_eng.connect() as rconn:
                    for sql in (
                        "ALTER TABLE audit_events DISABLE TRIGGER ALL",
                        "UPDATE audit_events SET result='Denied'",
                        "DELETE FROM audit_events",
                        "TRUNCATE TABLE audit_events",
                    ):
                        with pytest.raises(DBAPIError):
                            rconn.execute(text(sql))
                        rconn.rollback()
            finally:
                rt_eng.dispose()
                with eng_a.connect() as conn:
                    conn.execute(text(f"REVOKE ALL ON TABLE audit_events FROM {rt_role}"))
                    conn.execute(text(f"REVOKE USAGE ON SCHEMA public FROM {rt_role}"))
                    conn.execute(text(f"DROP ROLE IF EXISTS {rt_role}"))
                    conn.commit()

            # 6. Application deactivation preserves audit history!
            admin = Principal(subject="super-admin", email="admin@corp.example", client_id="ui", platform_admin=True, claims={"iss": "https://idp.test"})
            with CSess() as cdb:
                apps_api.deactivate_application(app_b_id, central=cdb, actor=admin)
                assert cdb.get(Application, app_b_id).status == "Paused"
                assert cdb.scalar(select(PlatformAuditLog).where(PlatformAuditLog.action == "application:deactivate")) is not None

            # 7. Retention shorter than 12 months rejected (422)!
            with pytest.raises(HTTPException) as exc:
                audit_archive.archive_tenant_audit_events(ASess(), app_a_id, retention_days=180, actor_subject="admin")
            assert exc.value.status_code == 422

            # 15. Storage failure preserves original audit records!
            orig_replace = os.replace
            monkeypatch.setattr(audit_archive.os, "replace", lambda src, dst: (_ for _ in ()).throw(OSError("disk full")))
            with ASess() as db:
                before_count = db.execute(text("SELECT COUNT(*) FROM audit_events")).scalar()
                with pytest.raises(OSError):
                    audit_archive.archive_tenant_audit_events(db, app_a_id, retention_days=365, actor_subject="admin")
                assert db.execute(text("SELECT COUNT(*) FROM audit_events")).scalar() == before_count
            monkeypatch.setattr(audit_archive.os, "replace", orig_replace)

            # 16. Interrupted archival leaves stale .tmp.* file which is cleaned up safely on next run!
            app_dir = audit_archive.safe_archive_subdir(app_a_id)
            stale_tmp = app_dir / "audit-old.jsonl.gz.tmp.123.deadbeef"
            stale_tmp.write_bytes(b"partial")
            old_mtime = time.time() - 7200
            os.utime(stale_tmp, (old_mtime, old_mtime))

            # 8, 9, 10, 12. Concurrent retention workers archive ONLY the 2 older records (window_key dedup)!
            def _run_ret(_i: int) -> dict:
                with ASess() as ws:
                    return audit_archive.archive_tenant_audit_events(ws, app_a_id, retention_days=365, actor_subject=f"ret-{_i}")

            with ThreadPoolExecutor(max_workers=4) as pool:
                ret_results = list(pool.map(_run_ret, range(4)))
            assert sum(r.get("archived", 0) for r in ret_results) == 2
            assert not stale_tmp.exists()

            # 11. Repeated archival does NOT duplicate existing archives!
            with ASess() as db:
                rep = audit_archive.archive_tenant_audit_events(db, app_a_id, retention_days=365, actor_subject="admin")
                assert rep["archived"] == 0 and rep["skippedWindows"] == 1
                archives = db.scalars(select(AuditArchive)).all()
                assert len(archives) == 1
                arch = archives[0]
                assert arch.record_count == 2
                # Recent record within 12-month window remains in DB and NOT in archive!
                raw_gz = Path(arch.storage_location).read_bytes()
                assert hashlib.sha256(raw_gz).hexdigest() == arch.sha256_checksum
                arch_lines = [json.loads(line) for line in gzip.decompress(raw_gz).decode("utf-8").splitlines() if line]
                assert len(arch_lines) == 2
                assert all(r["actor"] != "recent-actor" for r in arch_lines)

            # 13, 14, 19, 20, 21. HTTP checks: checksum verification, tampered download rejection, >100 export, CSV injection, unauthorized download!
            def override_central():
                with CSess() as cs:
                    yield cs

            fastapi_app.dependency_overrides[get_central_db] = override_central
            try:
                client = TestClient(fastapi_app)
                # 21. Unauthorized user cannot download archive -> 403
                fastapi_app.dependency_overrides[current_principal] = lambda: Principal(subject="user", email="u@test", client_id="ui", platform_admin=False, claims={"iss": "https://idp.test"})
                assert client.get(f"/api/v1/audit/archives/{arch.id}/download?appId={app_a_id}").status_code == 403

                # 13. Authorized download succeeds + verifies SHA-256 + audits download
                fastapi_app.dependency_overrides[current_principal] = lambda: admin
                dl = client.get(f"/api/v1/audit/archives/{arch.id}/download?appId={app_a_id}")
                assert dl.status_code == 200 and dl.headers["X-Archive-SHA256"] == arch.sha256_checksum

                # 19 & 20. Full CSV export returns >100 records AND neutralizes formula injection!
                exp = client.get(f"/api/v1/audit/export?appId={app_a_id}")
                assert exp.status_code == 200
                assert int(exp.headers["X-Total-Count"]) >= 123
                parsed = list(csv.reader(io.StringIO(exp.text)))
                assert any(row[6].startswith("'=SUM(1,2)") for row in parsed[1:])
                assert any(row[7].startswith("'+cmd|") for row in parsed[1:])

                # 14. Tampered archive file MUST be rejected with HTTP 500!
                saved_bytes = Path(arch.storage_location).read_bytes()
                Path(arch.storage_location).write_bytes(b"corrupted-bytes")
                try:
                    bad_dl = client.get(f"/api/v1/audit/archives/{arch.id}/download?appId={app_a_id}")
                    assert bad_dl.status_code == 500
                    listed = client.get(f"/api/v1/audit/archives?appId={app_a_id}").json()
                    assert listed[0]["integrityOk"] is False
                finally:
                    Path(arch.storage_location).write_bytes(saved_bytes)
            finally:
                fastapi_app.dependency_overrides.clear()

            # 23 & 24. Shared deleted IdP uses durable RevokedIdentityProvider + central PlatformLifecycleOutbox (survives audit archival & app removal)!
            class DownBroker:
                def delete(self, alias):
                    raise RuntimeError("broker down")

            monkeypatch.setattr(idp_api, "IdentityBroker", DownBroker)
            monkeypatch.setattr(idp_api, "get_settings", lambda: SimpleNamespace(is_on_premises=False, keycloak_admin_client_secret="sec"))
            with CSess() as cdb:
                shared = IdentityProvider(
                    name="Shared Deleted",
                    alias="shared-del-idp",
                    type="Other OIDC",
                    protocol="OIDC",
                    status="Active",
                    application_id=None,
                    config={"issuerUrl": "https://shared-del.example", "jwksUri": "https://shared-del.example/jwks", "clientId": "c1"},
                )
                cdb.add(shared)
                cdb.commit()
                sid = shared.id
                del_res = idp_api.delete_provider(sid, central=cdb, actor=admin)
                assert del_res["brokerCleanup"]["removed"] is False
                assert cdb.scalar(select(RevokedIdentityProvider).where(RevokedIdentityProvider.alias == "shared-del-idp")) is not None
                assert cdb.scalar(select(PlatformLifecycleOutbox).where(PlatformLifecycleOutbox.target_ref == "shared-del-idp")) is not None

            # Deleted IdP remains blocked even with zero matching PlatformAuditLog rows!
            with pytest.raises(HTTPException) as exc:
                _assert_idp_enabled("https://shared-del.example", "shared-del-idp")
            assert exc.value.status_code == 401

            # 5. Platform compliance tables (RevokedIdentityProvider, PlatformLifecycleOutbox) persist and complete independently of applications!
            with CSess() as cdb:
                assert cdb.scalar(select(RevokedIdentityProvider).where(RevokedIdentityProvider.alias == "shared-del-idp")) is not None
                assert cdb.scalar(select(PlatformLifecycleOutbox).where(PlatformLifecycleOutbox.target_ref == "shared-del-idp")) is not None

            # Platform outbox retry completes cleanly even when broker was previously unavailable!
            deleted_aliases: list[str] = []

            class UpBroker:
                def delete(self, alias):
                    deleted_aliases.append(alias)

            monkeypatch.setattr(outbox, "IdentityBroker", UpBroker)
            with CSess() as cdb:
                p_row = cdb.scalar(select(PlatformLifecycleOutbox).where(PlatformLifecycleOutbox.target_ref == "shared-del-idp"))
                p_row.next_retry_at = datetime.now(timezone.utc) - timedelta(seconds=1)
                cdb.commit()
                p_res = outbox.process_platform_outbox(cdb, actor_subject="platform-worker")
                assert p_res["completed"] == 1
                assert deleted_aliases == ["shared-del-idp"]
        finally:
            eng_a.dispose()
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


def test_audit_records_are_append_only_and_default_retention_is_365_days(_rf_tenant_db, _rf_central_db):
    ev = AuditEvent(actor="a", action="test:op", target="t", result="Allowed", source="Test", category="RBAC")
    _rf_tenant_db.add(ev)
    _rf_tenant_db.commit()

    ev.result = "Denied"
    with pytest.raises(RuntimeError, match="append-only"):
        _rf_tenant_db.flush()
    _rf_tenant_db.rollback()

    _rf_tenant_db.delete(ev)
    with pytest.raises(RuntimeError, match="append-only"):
        _rf_tenant_db.flush()
    _rf_tenant_db.rollback()

    pev = PlatformAuditLog(actor_subject="a", action="idp:update", target="entra", result="Changed")
    _rf_central_db.add(pev)
    _rf_central_db.commit()
    _rf_central_db.delete(pev)
    with pytest.raises(RuntimeError, match="append-only"):
        _rf_central_db.flush()
    _rf_central_db.rollback()

    admin = Principal(subject="a", email=None, client_id=None, platform_admin=True, claims={})
    assert operations.get_platform_settings(central=_rf_central_db, actor=admin)["auditRetention"] == "365 days"


def test_stored_90_day_retention_upgraded_and_enforced(_rf_central_db):
    from app.api.schemas import SettingsWrite
    from app.models.central import PlatformSetting

    _rf_central_db.add(PlatformSetting(key="platform", value={"organization": "Nexyom", "region": "US East", "defaultDecision": "Deny", "sessionMinutes": 60, "syncFrequency": "Hourly", "emailAlerts": True, "auditRetention": "90 days"}))
    _rf_central_db.commit()

    admin = Principal(subject="super-admin", email=None, client_id=None, platform_admin=True, claims={})
    assert operations.get_platform_settings(central=_rf_central_db, actor=admin)["auditRetention"] == "365 days"

    with pytest.raises(HTTPException) as exc:
        operations.update_platform_settings(
            SettingsWrite(organization="Nexyom", region="US East", defaultDecision="Deny", sessionMinutes=60, syncFrequency="Hourly", emailAlerts=True, auditRetention="90 days"),
            central=_rf_central_db,
            actor=admin,
        )
    assert exc.value.status_code == 422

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


def test_audit_retention_archive_and_complete_export_over_100_records(_er_central_db, _er_tenant_db, monkeypatch):
    app_rec = Application(name="nexyomAI", slug="nexyomai", owner_subject="admin", status="Active", type="Internal")
    _er_central_db.add(app_rec)
    _er_central_db.commit()

    old_time = datetime.now(timezone.utc) - timedelta(days=400)
    for i in range(135):
        _er_tenant_db.add(AuditEvent(
            time=old_time if i < 10 else datetime.now(timezone.utc),
            actor=f"actor-{i}",
            action="test:action",
            target=f"target-{i}",
            result="Allowed",
            source="Test",
            category="Authorization",
        ))
    _er_tenant_db.commit()

    @contextmanager
    def fake__er_tenant_db(app_id, central):
        yield _er_tenant_db

    monkeypatch.setattr(operations, "tenant_db", fake__er_tenant_db)
    monkeypatch.setattr(operations, "resolve_request_app_id", lambda *a, **kw: app_rec.id)
    monkeypatch.setattr(operations, "require_tenant_access", lambda *a, **kw: None)

    admin = Principal(subject="admin", email="admin@test", client_id="ui", platform_admin=True, claims={})
    export_resp = operations.export_audit_logs(appId=app_rec.id, central=_er_central_db, actor=admin)
    assert export_resp.headers["X-Total-Count"] == "135"
    lines = export_resp.body.decode("utf-8").strip().splitlines()
    assert len(lines) == 136  # header + 135 rows

    # Archival records manifest without deleting append-only audit rows
    arch = operations.run_audit_retention_archive(appId=app_rec.id, retentionDays=365, central=_er_central_db, actor=admin)
    assert arch["archived"] == 10
    assert arch["checksum"]
    assert _er_tenant_db.query(AuditArchive).count() == 1
    assert _er_tenant_db.query(AuditEvent).count() == 136  # 135 + 1 retention audit event


def test_audit_archive_integrity_corrupted_missing_and_commit_rollback(tmp_path, monkeypatch):
    """FIX 06: partial-day growth, corrupted gzip w/ same count, missing file, FS failure, and DB rollback restore .prev."""
    import gzip
    import json
    from datetime import datetime, timedelta, timezone
    from pathlib import Path
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.core.db import TenantBase
    from app.models.tenant import AuditArchive, AuditEvent
    from app.services import audit_archive

    monkeypatch.setenv("AUDIT_ARCHIVE_DIR", str(tmp_path))
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(eng)
    db = sessionmaker(bind=eng, expire_on_commit=False)()
    app_id = "app-arch-int"
    try:
        old_day = (datetime.now(timezone.utc) - timedelta(days=400)).replace(hour=10, minute=0, second=0, microsecond=0)
        db.add(AuditEvent(time=old_day, actor="a1", action="ev:1", target="t1", result="Allowed", source="T", category="Auth"))
        db.commit()

        # 1. Archive initial partial day (1 record)
        r1 = audit_archive.archive_tenant_audit_events(db, app_id, retention_days=365, actor_subject="worker")
        assert r1["archived"] == 1
        arch_path = Path(r1["storageLocation"])
        valid_bytes_1 = arch_path.read_bytes()

        # 2. Corrupted gzip keeping exact same DB record_count MUST be detected & regenerated!
        arch_path.write_bytes(b"not-a-valid-gzip-stream")
        r_fix = audit_archive.archive_tenant_audit_events(db, app_id, retention_days=365, actor_subject="worker")
        assert r_fix["archived"] == 1 and r_fix["skippedWindows"] == 0
        lines = gzip.decompress(arch_path.read_bytes()).decode("utf-8").splitlines()
        assert len(lines) == 1

        # 3. Missing archive file on disk MUST be detected & regenerated!
        arch_path.unlink()
        r_regen = audit_archive.archive_tenant_audit_events(db, app_id, retention_days=365, actor_subject="worker")
        assert r_regen["archived"] == 1 and arch_path.is_file()
        valid_bytes_after_regen = arch_path.read_bytes()

        # 4. Second record becomes eligible on the SAME UTC day -> partial day re-archived with 2 records!
        db.add(AuditEvent(time=old_day + timedelta(minutes=5), actor="a2", action="ev:2", target="t2", result="Allowed", source="T", category="Auth"))
        db.commit()

        # 5. DB commit failure AFTER atomic replace MUST roll back DB and restore previous verified archive file!
        orig_commit = db.commit
        def _boom_commit():
            raise RuntimeError("simulated db commit failure")
        monkeypatch.setattr(db, "commit", _boom_commit)
        with pytest.raises(RuntimeError, match="simulated db commit failure"):
            audit_archive.archive_tenant_audit_events(db, app_id, retention_days=365, actor_subject="worker")
        monkeypatch.setattr(db, "commit", orig_commit)
        assert arch_path.read_bytes() == valid_bytes_after_regen
        assert list(arch_path.parent.glob("*.prev.*")) == []

        # 6. Retry succeeds and updates archive to contain BOTH records!
        r2 = audit_archive.archive_tenant_audit_events(db, app_id, retention_days=365, actor_subject="worker")
        assert r2["archived"] == 2
        parsed = [json.loads(line) for line in gzip.decompress(arch_path.read_bytes()).decode("utf-8").splitlines() if line]
        assert {p["actor"] for p in parsed} == {"a1", "a2"}
        assert db.scalar(select(AuditArchive)).record_count == 2
        assert valid_bytes_1 != b""
    finally:
        db.close()
        eng.dispose()
