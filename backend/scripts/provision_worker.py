"""Isolated privileged database migration & dynamic tenant provisioning worker.

Holds migration and PostgreSQL administrative credentials outside the FastAPI API container.
On startup it upgrades central + existing Ready tenant databases and applies least-privilege runtime grants.
Then it polls ``application_databases`` using ``FOR UPDATE SKIP LOCKED``, atomically claims rows by
transitioning them to ``Provisioning`` (preventing concurrent double-provisioning), recovers stale
``Provisioning`` leases after 5 minutes, applies cooldown backoff to ``Failed`` retries, never drops
existing databases, verifies runtime connectivity + immutable audit privileges, and marks ``Ready``.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import logging
import os
import sys
import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, or_, select
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import get_settings
from app.models.central import Application, ApplicationDatabase
from app.services.tenants import (
    _apply_restricted_runtime_grants,
    provision_pending_database,
    upgrade_application_database,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [provisioner] %(levelname)s %(message)s")
log = logging.getLogger("nexyom.provisioner")

STALE_LEASE_SECONDS = 300
FAILED_RETRY_COOLDOWN_SECONDS = 30


def _privileged_central_url() -> str:
    settings = get_settings()
    return (
        os.environ.get("MIGRATION_DATABASE_URL")
        or getattr(settings, "migration_database_url", "")
        or settings.central_database_url
    )


def _run_startup_migrations(SessionLocal) -> None:
    settings = get_settings()
    central_url = _privileged_central_url()
    ini_path = Path(__file__).resolve().parents[1] / "alembic.ini"
    cfg = Config(str(ini_path))
    cfg.attributes["sqlalchemy_url"] = central_url
    cfg.set_main_option("sqlalchemy.url", central_url.replace("%", "%%"))
    log.info("Running central Alembic upgrade head")
    command.upgrade(cfg, "head")

    runtime_user = settings.tenant_database_user
    mig_user = os.environ.get("MIGRATION_DB_USER") or getattr(settings, "migration_db_user", "") or ""
    if mig_user and runtime_user and runtime_user != mig_user:
        log.info("Applying restricted runtime grants to central database for role=%s", runtime_user)
        _apply_restricted_runtime_grants(central_url, runtime_user)

    with SessionLocal() as db:
        apps = db.scalars(select(Application).order_by(Application.created_at.asc())).all()
        seen_dbs: set[str] = set()
        upgraded = 0
        for app in apps:
            rec = db.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app.id))
            if rec and rec.status in {"Pending", "Failed", "Provisioning"}:
                log.info("Deferring app=%s (status=%s) to provisioning queue", app.id, rec.status)
                continue
            if rec and rec.database_name in seen_dbs:
                continue
            try:
                res = upgrade_application_database(app, db)
                seen_dbs.add(res["databaseName"])
                upgraded += 1
            except Exception as exc:
                db.rollback()
                log.exception("Startup upgrade failed for app=%s (continuing other apps): %s", app.id, exc)
                if rec:
                    rec.status = "Failed"
                    db.commit()
        log.info("Startup upgraded %d ready application database(s)", upgraded)


def claim_pending_apps(db, *, limit: int = 5, retry_cooldown_seconds: int = FAILED_RETRY_COOLDOWN_SECONDS) -> list[str]:
    """Atomically recover stale leases and claim Pending / cooled-down Failed rows via FOR UPDATE SKIP LOCKED."""
    now = datetime.now(timezone.utc)
    stale_before = now - timedelta(seconds=STALE_LEASE_SECONDS)
    retry_before = now - timedelta(seconds=retry_cooldown_seconds)

    rows = db.scalars(
        select(ApplicationDatabase)
        .where(
            or_(
                ApplicationDatabase.status == "Pending",
                (ApplicationDatabase.status == "Failed") & (ApplicationDatabase.updated_at <= retry_before),
                (ApplicationDatabase.status == "Provisioning") & (ApplicationDatabase.updated_at <= stale_before),
            )
        )
        .order_by(ApplicationDatabase.created_at.asc())
        .with_for_update(skip_locked=True)
        .limit(limit)
    ).all()
    claimed: list[str] = []
    for row in rows:
        row.status = "Provisioning"
        row.updated_at = now
        claimed.append(row.application_id)
    db.commit()
    return claimed


def process_once(SessionLocal=None, *, retry_cooldown_seconds: int = FAILED_RETRY_COOLDOWN_SECONDS) -> int:
    owns_engine = SessionLocal is None
    eng = None
    if owns_engine:
        eng = create_engine(_privileged_central_url(), pool_pre_ping=True)
        SessionLocal = sessionmaker(bind=eng, expire_on_commit=False)
    processed = 0
    try:
        with SessionLocal() as db:
            app_ids = claim_pending_apps(db, retry_cooldown_seconds=retry_cooldown_seconds)
        for app_id in app_ids:
            with SessionLocal() as db:
                try:
                    res = provision_pending_database(app_id, db)
                    if res.get("status") == "Locked":
                        log.info("Skipping app=%s (advisory lock held by another worker)", app_id)
                        continue
                    log.info("Provisioned app=%s db=%s rev=%s status=%s", app_id, res["databaseName"], res["revision"], res["status"])
                    processed += 1
                except Exception as exc:
                    db.rollback()
                    log.exception("Provisioning failed for app=%s: %s", app_id, exc)
                    rec = db.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app_id).with_for_update())
                    if rec and rec.status != "Ready":
                        rec.status = "Failed"
                        rec.updated_at = datetime.now(timezone.utc)
                        db.commit()
    finally:
        if eng is not None:
            eng.dispose()
    return processed


def main() -> int:
    parser = argparse.ArgumentParser(description="Nexyom isolated database migration & provisioning worker")
    parser.add_argument("--once", action="store_true", help="Run startup migrations and one provisioning pass, then exit")
    parser.add_argument("--interval", type=float, default=1.0, help="Polling interval in seconds")
    args = parser.parse_args()

    eng = create_engine(_privileged_central_url(), pool_pre_ping=True, pool_size=4, max_overflow=4)
    SessionLocal = sessionmaker(bind=eng, expire_on_commit=False)
    try:
        _run_startup_migrations(SessionLocal)
        process_once(SessionLocal)
        if args.once:
            return 0

        log.info("Provisioning worker active (polling every %.1fs)", args.interval)
        heartbeat_path = Path("/tmp/provisioner.heartbeat")
        while True:
            try:
                process_once(SessionLocal)
                try:
                    heartbeat_path.write_text(datetime.now(timezone.utc).isoformat(), encoding="utf-8")
                except OSError:
                    pass
            except Exception as exc:
                log.exception("Provisioning poll error: %s", exc)
            time.sleep(args.interval)
    finally:
        eng.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
