"""Isolated privileged database migration & dynamic tenant provisioning worker.

Holds migration and PostgreSQL administrative credentials outside the FastAPI API container.
On startup it upgrades central + existing tenant databases and applies least-privilege runtime grants.
Then it polls ``application_databases`` for ``Pending``/``Failed`` entries using ``FOR UPDATE SKIP LOCKED``,
provisions each database idempotently without ever dropping existing databases, applies tenant migrations,
grants restricted runtime privileges, verifies audit-table protection, and marks the database ``Ready``.
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

# Ensure /app is importable when invoked as `python scripts/provision_worker.py`
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import get_settings
from app.models.central import Application, ApplicationDatabase
from app.services.tenants import (
    _apply_restricted_runtime_grants,
    provision_pending_database,
    upgrade_all_application_databases,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [provisioner] %(levelname)s %(message)s")
log = logging.getLogger("nexyom.provisioner")


def _privileged_central_url() -> str:
    settings = get_settings()
    return (
        os.environ.get("MIGRATION_DATABASE_URL")
        or getattr(settings, "migration_database_url", "")
        or settings.central_database_url
    )


def _run_startup_migrations() -> None:
    settings = get_settings()
    central_url = _privileged_central_url()
    ini_path = Path(__file__).resolve().parents[1] / "alembic.ini"
    cfg = Config(str(ini_path))
    cfg.set_main_option("sqlalchemy.url", central_url.replace("%", "%%"))
    log.info("Running central Alembic upgrade head")
    command.upgrade(cfg, "head")

    runtime_user = settings.tenant_database_user
    mig_user = os.environ.get("MIGRATION_DB_USER") or getattr(settings, "migration_db_user", "") or ""
    if mig_user and runtime_user and runtime_user != mig_user:
        log.info("Applying restricted runtime grants to central database for role=%s", runtime_user)
        _apply_restricted_runtime_grants(central_url, runtime_user)

    eng = create_engine(central_url, pool_pre_ping=True)
    SessionLocal = sessionmaker(bind=eng, expire_on_commit=False)
    try:
        with SessionLocal() as db:
            results = upgrade_all_application_databases(db)
            log.info("Upgraded %d registered application databases", len(results))
    finally:
        eng.dispose()


def process_once() -> int:
    central_url = _privileged_central_url()
    eng = create_engine(central_url, pool_pre_ping=True)
    SessionLocal = sessionmaker(bind=eng, expire_on_commit=False)
    processed = 0
    try:
        with SessionLocal() as db:
            pending = db.scalars(
                select(ApplicationDatabase)
                .where(ApplicationDatabase.status.in_(["Pending", "Failed"]))
                .order_by(ApplicationDatabase.created_at.asc())
                .with_for_update(skip_locked=True)
                .limit(5)
            ).all()
            app_ids = [row.application_id for row in pending]
            db.commit()
        for app_id in app_ids:
            with SessionLocal() as db:
                try:
                    res = provision_pending_database(app_id, db)
                    log.info("Provisioned app=%s db=%s rev=%s status=%s", app_id, res["databaseName"], res["revision"], res["status"])
                    processed += 1
                except Exception as exc:
                    db.rollback()
                    log.exception("Provisioning failed for app=%s: %s", app_id, exc)
                    rec = db.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app_id))
                    if rec:
                        rec.status = "Failed"
                        db.commit()
    finally:
        eng.dispose()
    return processed


def main() -> int:
    parser = argparse.ArgumentParser(description="Nexyom isolated database migration & provisioning worker")
    parser.add_argument("--once", action="store_true", help="Run startup migrations and one provisioning pass, then exit")
    parser.add_argument("--interval", type=float, default=1.0, help="Polling interval in seconds")
    args = parser.parse_args()

    _run_startup_migrations()
    process_once()
    if args.once:
        return 0

    log.info("Provisioning worker active (polling every %.1fs)", args.interval)
    while True:
        try:
            process_once()
        except Exception as exc:
            log.exception("Provisioning poll error: %s", exc)
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
