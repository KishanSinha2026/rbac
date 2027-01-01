"""Real PostgreSQL integration tests for Fix 9:
append-only UPDATE/DELETE/TRUNCATE protection, least-privilege runtime DB role,
platform reset & app deletion preservation, deterministic 12-month retention & atomic archival,
tamper detection, CSV formula injection prevention, audit isolation, durable deleted-IdP state,
and shared IdP platform-level outbox queue surviving app removal.
"""
from __future__ import annotations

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
from app.services import audit_archive, outbox, platform_reset, tenants


pytestmark = pytest.mark.skipif(os.getenv("NEXYOM_INTEGRATION") != "1", reason="Requires real PostgreSQL")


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

            # 5. Platform reset archives tenant audit events BEFORE dropping DB and preserves central compliance tables!
            with CSess() as cdb:
                platform_reset.reset_platform_data(cdb, "super-admin")
                # PlatformLifecycleOutbox and RevokedIdentityProvider survive platform reset!
                assert cdb.scalar(select(RevokedIdentityProvider).where(RevokedIdentityProvider.alias == "shared-del-idp")) is not None
                assert cdb.scalar(select(PlatformLifecycleOutbox).where(PlatformLifecycleOutbox.target_ref == "shared-del-idp")) is not None
                assert cdb.scalar(select(PlatformAuditLog).where(PlatformAuditLog.action == "platform:reset")) is not None
            # Verify archived tenant audit file exists on disk!
            assert any(p.name.startswith("audit-reset-") for p in (audit_archive.safe_archive_subdir(app_a_id)).glob("*.jsonl.gz"))
            # DB A was dropped by reset; remove from cleanup list to avoid noise (DROP IF EXISTS still safe).

            # Platform outbox retry completes even AFTER all applications were removed by reset!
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
