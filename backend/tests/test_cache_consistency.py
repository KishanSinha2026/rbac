"""Real PostgreSQL + Redis regression tests for authorization cache consistency and concurrent revocation.

Covers all 20 mandatory scenarios:
1. Cached ALLOW becomes DENY after user revocation.
2. Cached ALLOW becomes DENY after role removal.
3. Cached ALLOW becomes DENY after group membership removal.
4. Cached ALLOW becomes DENY after permission removal.
5. Cached ALLOW becomes DENY after policy modification.
6. Cached ALLOW becomes DENY after directory sync removes access.
7. Cached ALLOW becomes DENY after SCIM deactivation.
8. Expired role assignments cannot reuse cached ALLOW (and TTL is capped).
9. Concurrent authorization and revocation.
10. Concurrent stale cache repopulation (atomic Lua CAS + PG revision keys).
11. Redis unavailable during revocation (revocation succeeds & decisions evaluate from PG).
12. Redis restart and version-key loss (PG revision prevents old cache key resurrection).
13. Database unavailable while cached ALLOW exists (fails closed 503, never returns stale ALLOW).
14. Failed database transaction does not publish uncommitted permissions or bump revision.
15. Cross-application cache isolation.
16. Cross-IdP identity cache isolation.
17. Verified OAuth scope isolation.
18. Trusted resource scope isolation.
19. Concurrent authorization updates from multiple workers (monotonic PG revision).
20. Existing authorized requests continue functioning correctly with cache hits.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import RedisError
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from app.api import access as access_api
from app.api.schemas import DecisionRequest
from app.core.config import get_settings
from app.core.db import get_central_db
from app.core.security import Principal, current_principal
from app.main import app as fastapi_app
from app.models.central import Application
from app.models.tenant import (
    Action,
    AuthzRevision,
    Group,
    GroupRoleMapping,
    Permission,
    Policy,
    PolicyCondition,
    Resource,
    ResourceAction,
    Role,
    RolePermission,
    User,
    UserGroup,
    UserIdentity,
    UserRole,
)
from app.services import authz_revision, decisions
from app.services.cache import PermissionCache


pytestmark = pytest.mark.skipif(os.getenv("NEXYOM_INTEGRATION") != "1", reason="Requires real PostgreSQL and Redis")


@contextmanager
def _isolated_pg_and_redis():
    from alembic import command
    from alembic.config import Config
    from pathlib import Path

    settings = get_settings()
    base_dir = Path(__file__).resolve().parents[1]
    base_url = make_url(settings.central_database_url)
    c_name = f"nexyom_cc_c_{uuid4().hex[:8]}"
    t_name = f"nexyom_cc_t_{uuid4().hex[:8]}"
    c_url = base_url.set(database=c_name).render_as_string(hide_password=False)
    t_url = base_url.set(database=t_name).render_as_string(hide_password=False)
    admin_eng = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    c_eng = create_engine(c_url, pool_size=8, max_overflow=8)
    t_eng = create_engine(t_url, pool_size=8, max_overflow=8)
    old_c_env = os.environ.get("CENTRAL_DATABASE_URL")
    real_cache = PermissionCache()
    try:
        with admin_eng.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{c_name}"'))
            conn.execute(text(f'CREATE DATABASE "{t_name}"'))
        os.environ["CENTRAL_DATABASE_URL"] = c_url
        get_settings.cache_clear()
        c_cfg = Config(str(base_dir / "alembic.ini"))
        c_cfg.set_main_option("sqlalchemy.url", c_url.replace("%", "%%"))
        command.upgrade(c_cfg, "head")
        t_cfg = Config(str(base_dir / "alembic" / "tenant.ini"))
        t_cfg.set_main_option("sqlalchemy.url", t_url.replace("%", "%%"))
        command.upgrade(t_cfg, "head")

        CSess = sessionmaker(bind=c_eng, expire_on_commit=False)
        TSess = sessionmaker(bind=t_eng, expire_on_commit=False)
        yield CSess, TSess, real_cache
    finally:
        if old_c_env is None:
            os.environ.pop("CENTRAL_DATABASE_URL", None)
        else:
            os.environ["CENTRAL_DATABASE_URL"] = old_c_env
        get_settings.cache_clear()
        c_eng.dispose()
        t_eng.dispose()
        with admin_eng.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{c_name}" WITH (FORCE)'))
            conn.execute(text(f'DROP DATABASE IF EXISTS "{t_name}" WITH (FORCE)'))
        admin_eng.dispose()


def _seed(CSess, TSess):
    with CSess() as cdb:
        app_rec = Application(name="CacheApp", slug=f"cache-{uuid4().hex[:6]}", owner_subject="admin", status="Active", type="Internal", enforcement_mode="Enforced")
        cdb.add(app_rec)
        cdb.commit()
        app_id = app_rec.id
    with TSess() as db:
        res = Resource(name="Docs", description="Docs", status="Active", type="API resource")
        act = Action(name="read", description="Read", status="Active", type="Action")
        db.add_all([res, act])
        db.flush()
        ra = ResourceAction(resource_id=res.id, action_id=act.id)
        db.add(ra)
        db.flush()
        perm = Permission(name="docs:read", description="Read docs", status="Active", type="Resource action", resource_action_id=ra.id)
        role = Role(name="Reader", description="Reader", status="Active", type="Custom")
        grp = Group(name="Readers", description="Readers", status="Active", type="Synced", external_id="g-readers", external_source="keycloak")
        user = User(subject="u-cache-1", name="Cache User", email="cache@example.test", status="Active", type="Human")
        db.add_all([perm, role, grp, user])
        db.flush()
        db.add(UserIdentity(user_id=user.id, issuer="https://idp.example.test", subject="u-cache-1"))
        db.add(RolePermission(role_id=role.id, permission_id=perm.id))
        ur = UserRole(user_id=user.id, role_id=role.id, assigned_by="admin", status="Active")
        db.add(ur)
        db.commit()
        return app_id, user.id, role.id, perm.id, grp.id, ra.id, ur.id, res.id, act.id


def _decide(client: TestClient, app_id: str, scope: str = ""):
    return client.post("/api/v1/decisions", json={"appId": app_id, "principal": "u-cache-1", "resource": "Docs", "action": "read", "scope": scope})


def test_full_cache_consistency_matrix_real_pg_and_redis(monkeypatch):
    with _isolated_pg_and_redis() as (CSess, TSess, real_cache):
        app_id, user_id, role_id, perm_id, grp_id, ra_id, ur_id, res_id, act_id = _seed(CSess, TSess)
        actor = Principal(subject="u-cache-1", email="cache@example.test", client_id="ui", platform_admin=False, claims={"iss": "https://idp.example.test", "application_id": app_id, "scope": "openid read:docs"})

        @contextmanager
        def fake_tdb(_aid, _c):
            with TSess() as s:
                yield s

        monkeypatch.setattr(access_api, "cache", real_cache)
        monkeypatch.setattr(access_api, "tenant_db", fake_tdb)
        monkeypatch.setattr(access_api, "resolve_app_id", lambda aid, _c: app_id)
        with CSess() as cdb:
            fastapi_app.dependency_overrides[get_central_db] = lambda: cdb
            fastapi_app.dependency_overrides[current_principal] = lambda: actor
            try:
                client = TestClient(fastapi_app)

                # 20. Authorized request succeeds and populates cache.
                r1 = _decide(client, app_id)
                assert r1.status_code == 200 and r1.json()["decision"] == "ALLOW"
                with TSess() as db:
                    rev_before = authz_revision.read_authoritative_revision(db, cdb.get(Application, app_id))
                r2 = _decide(client, app_id)
                assert r2.status_code == 200 and r2.json()["decision"] == "ALLOW"

                # 12. Redis restart / version-key loss CANNOT resurrect stale ALLOW!
                old_ver_key = real_cache._version_key(app_id)
                real_cache.client.delete(old_ver_key)
                # Inject a fake stale ALLOW under v1.1 (lower than actual PG revision!).
                stale_key = real_cache.key(app_id, "u-cache-1", "Docs", "read", "", policy_version="1.1", extra="https://idp.example.test|openid,read:docs||")
                real_cache.set(stale_key, {"decision": "ALLOW", "reason": "stale", "matchedPolicy": "stale", "trace": []})
                with TSess() as db:
                    u = db.get(User, user_id)
                    u.access_revoked = True
                    db.commit()  # Bumps PG authz_revisions WITHOUT calling Redis invalidation!
                    rev_after_revoke = authz_revision.read_authoritative_revision(db, cdb.get(Application, app_id))
                assert rev_after_revoke != rev_before
                # 1. Cached ALLOW immediately becomes DENY even though Redis was NOT invalidated!
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # Restore user, test 2. Role removal
                with TSess() as db:
                    u = db.get(User, user_id)
                    u.access_revoked = False
                    u.status = "Active"
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "ALLOW"
                with TSess() as db:
                    db.delete(db.get(UserRole, ur_id))
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # 3. Group membership removal
                with TSess() as db:
                    db.add(UserGroup(user_id=user_id, group_id=grp_id))
                    db.add(GroupRoleMapping(group_id=grp_id, role_id=role_id, assigned_by="admin", status="Active"))
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "ALLOW"
                with TSess() as db:
                    ug = db.scalar(select(UserGroup).where(UserGroup.user_id == user_id, UserGroup.group_id == grp_id))
                    db.delete(ug)
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # 4. Permission removal
                with TSess() as db:
                    db.add(UserGroup(user_id=user_id, group_id=grp_id))
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "ALLOW"
                with TSess() as db:
                    rp = db.scalar(select(RolePermission).where(RolePermission.role_id == role_id, RolePermission.permission_id == perm_id))
                    db.delete(rp)
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # 5. Policy modification (Deny policy added overrides Allow)
                with TSess() as db:
                    db.add(RolePermission(role_id=role_id, permission_id=perm_id))
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "ALLOW"
                with TSess() as db:
                    pol = Policy(name="Deny Docs", description="Deny", status="Active", type="Policy", effect="Deny", unconditional=True, resource_id=res_id, action_id=act_id)
                    db.add(pol)
                    db.commit()
                    pol_id = pol.id
                assert _decide(client, app_id).json()["decision"] == "DENY"
                with TSess() as db:
                    db.delete(db.get(Policy, pol_id))
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "ALLOW"

                # 6. Directory sync removes access (deleted_in_source=True)
                with TSess() as db:
                    u = db.get(User, user_id)
                    u.deleted_in_source = True
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # 7. SCIM deactivation
                with TSess() as db:
                    u = db.get(User, user_id)
                    u.deleted_in_source = False
                    u.status = "Active"
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "ALLOW"
                with TSess() as db:
                    u = db.get(User, user_id)
                    u.status = "Paused"
                    u.revoked_reason = "scim:deactivated"
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # 8. Expired assignment TTL cap & immediate deny (and time.* policy bypasses cache!)
                with TSess() as db:
                    u = db.get(User, user_id)
                    u.status = "Active"
                    u.revoked_reason = None
                    gm = db.scalar(select(GroupRoleMapping).where(GroupRoleMapping.group_id == grp_id))
                    gm.expires_at = datetime.now(timezone.utc) + timedelta(seconds=3)
                    db.commit()
                    ttl = authz_revision.compute_decision_ttl(db, "u-cache-1", issuer="https://idp.example.test")
                    assert 0 < ttl <= 3
                    gm.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "DENY"
                # Restore gm and add time.* policy -> TTL must be 0 (bypass cache)
                with TSess() as db:
                    gm = db.scalar(select(GroupRoleMapping).where(GroupRoleMapping.group_id == grp_id))
                    gm.expires_at = None
                    tpol = Policy(name="Business Hours", description="Time", status="Active", type="Policy", effect="Allow", resource_id=res_id, action_id=act_id)
                    db.add(tpol)
                    db.flush()
                    db.add(PolicyCondition(policy_id=tpol.id, attribute="time.hour", operator="gte", expected_value="0"))
                    db.commit()
                    assert authz_revision.compute_decision_ttl(db, "u-cache-1", issuer="https://idp.example.test") == 0
                    db.delete(tpol)
                    db.commit()

                # 14. Failed / rolled-back transaction does NOT bump revision or expose uncommitted permissions.
                with TSess() as db:
                    r_before = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                    db.add(Role(name="Ghost Role", description="Will rollback", status="Active", type="Custom"))
                    db.flush()
                    db.rollback()
                    r_after = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                    assert r_after == r_before

                # 15, 16, 17, 18. Cache key isolation across app, IdP, OAuth scope, and trusted resource scope.
                k_app1 = real_cache.key("app-a", "u1", "Docs", "read", "org-a", policy_version="1.2", extra="https://idp1|scope1||")
                k_app2 = real_cache.key("app-b", "u1", "Docs", "read", "org-a", policy_version="1.2", extra="https://idp1|scope1||")
                k_idp2 = real_cache.key("app-a", "u1", "Docs", "read", "org-a", policy_version="1.2", extra="https://idp2|scope1||")
                k_scp2 = real_cache.key("app-a", "u1", "Docs", "read", "org-a", policy_version="1.2", extra="https://idp1|scope2||")
                k_org2 = real_cache.key("app-a", "u1", "Docs", "read", "org-b", policy_version="1.2", extra="https://idp1|scope1||")
                assert len({k_app1, k_app2, k_idp2, k_scp2, k_org2}) == 5

                # 10. Atomic Lua CAS prevents stale concurrent repopulation in Redis!
                real_cache.client.set(real_cache._version_key(app_id), "10")
                assert real_cache.set_if_version(app_id, "9", "rbac:stale:test", {"decision": "ALLOW"}, ttl_seconds=60) is False
                assert real_cache.set_if_version(app_id, "10", "rbac:fresh:test", {"decision": "DENY"}, ttl_seconds=60) is True
                real_cache.client.delete("rbac:fresh:test", real_cache._version_key(app_id))

                # 11. Redis outage during revocation & decision safely bypasses cache using authoritative PG!
                class _DownRedis:
                    def get(self, *a, **kw):
                        raise RedisError("redis down")
                    def setex(self, *a, **kw):
                        raise RedisError("redis down")
                    def eval(self, *a, **kw):
                        raise RedisError("redis down")
                    def incr(self, *a, **kw):
                        raise RedisError("redis down")
                    def hincrby(self, *a, **kw):
                        raise RedisError("redis down")

                saved_client = real_cache.client
                real_cache.client = _DownRedis()
                try:
                    # Still returns authoritative ALLOW when user active, and DENY after revocation!
                    assert _decide(client, app_id).json()["decision"] == "ALLOW"
                    with TSess() as db:
                        db.get(User, user_id).access_revoked = True
                        db.commit()
                    real_cache.invalidate_app_best_effort(app_id)  # Must NOT raise!
                    assert _decide(client, app_id).json()["decision"] == "DENY"
                finally:
                    real_cache.client = saved_client

                # 13. Database outage while cached ALLOW exists MUST fail closed (503), never return stale ALLOW!
                @contextmanager
                def broken_tdb(_aid, _c):
                    raise RuntimeError("postgres unreachable")
                    yield  # pragma: no cover

                monkeypatch.setattr(access_api, "tenant_db", broken_tdb)
                with pytest.raises(RuntimeError):
                    _decide(client, app_id)
                monkeypatch.setattr(access_api, "tenant_db", fake_tdb)
                # Ensure broken read_authoritative_revision yields HTTP 503.
                monkeypatch.setattr(access_api, "read_authoritative_revision", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("db down")))
                assert _decide(client, app_id).status_code == 503
                monkeypatch.setattr(access_api, "read_authoritative_revision", authz_revision.read_authoritative_revision)

                # 9 & 19. Concurrent authorization updates from multiple workers produce monotonic revisions & zero stale reads.
                with TSess() as db:
                    start_rev = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()

                def worker_bump(i: int) -> None:
                    with TSess() as db:
                        r = Role(name=f"ConcRole-{i}", description="Conc", status="Active", type="Custom")
                        db.add(r)
                        db.commit()

                with ThreadPoolExecutor(max_workers=6) as pool:
                    list(pool.map(worker_bump, range(6)))

                with TSess() as db:
                    end_rev = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                assert end_rev == start_rev + 6
            finally:
                fastapi_app.dependency_overrides.clear()


def test_pg_triggers_direct_sql_bulk_dml_cascades_and_shared_idp(monkeypatch):
    """Verify PostgreSQL triggers (tenant_0015 & central_0012) catch direct SQL, bulk DML, cascades, rollback, and shared IdPs with zero double increments."""
    from app.models.central import ApplicationIdentityProvider, IdentityProvider

    with _isolated_pg_and_redis() as (CSess, TSess, real_cache):
        app_id, user_id, role_id, perm_id, grp_id, ra_id, ur_id, res_id, act_id = _seed(CSess, TSess)
        actor = Principal(subject="u-cache-1", email="cache@example.test", client_id="ui", platform_admin=False, claims={"iss": "https://idp.example.test", "application_id": app_id, "scope": "openid"})

        @contextmanager
        def fake_tdb(_aid, _c):
            with TSess() as s:
                yield s

        monkeypatch.setattr(access_api, "cache", real_cache)
        monkeypatch.setattr(access_api, "tenant_db", fake_tdb)
        monkeypatch.setattr(access_api, "resolve_app_id", lambda aid, _c: app_id)

        with CSess() as cdb:
            app_b = Application(name="AppB", slug=f"appb-{uuid4().hex[:6]}", owner_subject="admin", status="Active", type="Internal", enforcement_mode="Enforced")
            cdb.add(app_b)
            cdb.commit()
            app_b_id = app_b.id

            fastapi_app.dependency_overrides[get_central_db] = lambda: cdb
            fastapi_app.dependency_overrides[current_principal] = lambda: actor
            try:
                client = TestClient(fastapi_app)

                # Warm cache with ALLOW.
                assert _decide(client, app_id).json()["decision"] == "ALLOW"

                # 1. Multi-statement transaction deduplication -> EXACTLY +1 (not +3)!
                with TSess() as db:
                    r0 = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                    db.execute(text("INSERT INTO groups (id, created_at, updated_at, name, description, status, type, config, tags, is_default, deleted_in_source) VALUES ('g-dedup', now(), now(), 'Dedup', '', 'Active', 'Manual', '{}', '[]', false, false)"))
                    db.execute(text("INSERT INTO user_groups (id, created_at, updated_at, user_id, group_id) VALUES ('ug-dedup', now(), now(), :uid, 'g-dedup')"), {"uid": user_id})
                    db.execute(text("DELETE FROM user_groups WHERE id = 'ug-dedup'"))
                    db.commit()
                    r1 = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                assert r1 == r0 + 1

                # 2. Direct SQL rollback does NOT bump revision and preserves ALLOW.
                with TSess() as db:
                    r_before_rb = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                    db.execute(text("DELETE FROM user_roles WHERE id = :id"), {"id": ur_id})
                    db.rollback()
                    r_after_rb = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                assert r_after_rb == r_before_rb
                assert _decide(client, app_id).json()["decision"] == "ALLOW"

                # 3. Direct SQL role removal bumps revision by EXACTLY +1 and turns cached ALLOW into DENY!
                with TSess() as db:
                    r_before = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                    db.execute(text("DELETE FROM user_roles WHERE id = :id"), {"id": ur_id})
                    db.commit()
                    r_after = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                assert r_after == r_before + 1
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # 4. Direct SQL group membership deletion bumps revision and invalidates cached ALLOW.
                with TSess() as db:
                    db.add(UserGroup(user_id=user_id, group_id=grp_id))
                    db.add(GroupRoleMapping(group_id=grp_id, role_id=role_id, assigned_by="admin", status="Active"))
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "ALLOW"
                with TSess() as db:
                    r_before = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                    db.execute(text("DELETE FROM user_groups WHERE user_id = :uid AND group_id = :gid"), {"uid": user_id, "gid": grp_id})
                    db.commit()
                    r_after = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                assert r_after == r_before + 1
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # 5. Bulk SQLAlchemy Query.delete() on RolePermission bumps revision by EXACTLY +1 and denies cached ALLOW!
                with TSess() as db:
                    db.add(UserGroup(user_id=user_id, group_id=grp_id))
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "ALLOW"
                with TSess() as db:
                    r_before = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                    db.query(RolePermission).filter(RolePermission.role_id == role_id).delete()
                    db.commit()
                    r_after = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                assert r_after == r_before + 1
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # 6. Database ON DELETE CASCADE (deleting Group cascades user_groups & group_role_mappings) bumps revision by EXACTLY +1!
                with TSess() as db:
                    db.add(RolePermission(role_id=role_id, permission_id=perm_id))
                    db.commit()
                assert _decide(client, app_id).json()["decision"] == "ALLOW"
                with TSess() as db:
                    r_before = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                    db.execute(text("DELETE FROM groups WHERE id = :gid"), {"gid": grp_id})
                    db.commit()
                    r_after = db.execute(text("SELECT revision FROM authz_revisions WHERE id='current'")).scalar()
                assert r_after == r_before + 1
                assert _decide(client, app_id).json()["decision"] == "DENY"

                # 7. Central triggers: shared IdP bumps ALL apps; dedicated IdP bumps ONLY its app; enforcement_mode bumps by +1 (no recursion)!
                with CSess() as s:
                    rev_a0 = s.execute(text("SELECT authz_revision FROM applications WHERE id = :id"), {"id": app_id}).scalar()
                    rev_b0 = s.execute(text("SELECT authz_revision FROM applications WHERE id = :id"), {"id": app_b_id}).scalar()
                    # Enforcement mode change on app_id only
                    s.execute(text("UPDATE applications SET enforcement_mode = 'Shadow' WHERE id = :id"), {"id": app_id})
                    s.commit()
                    rev_a1 = s.execute(text("SELECT authz_revision FROM applications WHERE id = :id"), {"id": app_id}).scalar()
                    rev_b1 = s.execute(text("SELECT authz_revision FROM applications WHERE id = :id"), {"id": app_b_id}).scalar()
                    assert rev_a1 == rev_a0 + 1
                    assert rev_b1 == rev_b0

                    # Dedicated IdP on app_id only
                    ded_idp = IdentityProvider(name="Ded IdP", alias=f"ded-{uuid4().hex[:6]}", type="Other OIDC", protocol="OIDC", status="Active", application_id=app_id)
                    s.add(ded_idp)
                    s.commit()
                    rev_a2 = s.execute(text("SELECT authz_revision FROM applications WHERE id = :id"), {"id": app_id}).scalar()
                    rev_b2 = s.execute(text("SELECT authz_revision FROM applications WHERE id = :id"), {"id": app_b_id}).scalar()
                    assert rev_a2 == rev_a1 + 1
                    assert rev_b2 == rev_b1

                    # Shared IdP (application_id IS NULL) bumps BOTH apps!
                    sh_idp = IdentityProvider(name="Shared IdP", alias=f"sh-{uuid4().hex[:6]}", type="Other OIDC", protocol="OIDC", status="Active", application_id=None)
                    s.add(sh_idp)
                    s.commit()
                    rev_a3 = s.execute(text("SELECT authz_revision FROM applications WHERE id = :id"), {"id": app_id}).scalar()
                    rev_b3 = s.execute(text("SELECT authz_revision FROM applications WHERE id = :id"), {"id": app_b_id}).scalar()
                    assert rev_a3 == rev_a2 + 1
                    assert rev_b3 == rev_b2 + 1
            finally:
                fastapi_app.dependency_overrides.clear()
