import logging
import re

from fastapi import HTTPException
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import CentralBase, TenantBase
from app.models.central import Application, ApplicationDatabase
from app.services.cache import cache


logger = logging.getLogger(__name__)


def reset_platform_data(central: Session, actor_subject: str) -> dict:
    """Remove legacy application databases and clear central/RBAC records, retaining schemas."""
    central_tables = list(CentralBase.metadata.sorted_tables)
    central_db_name = make_url(get_settings().central_database_url).database
    names = ", ".join(f'"{table.name}"' for table in central_tables)
    try:
        central.execute(text(f"LOCK TABLE {names} IN ACCESS EXCLUSIVE MODE"))
        applications = central.scalars(select(Application)).all()
        databases = central.scalars(select(ApplicationDatabase)).all()
        app_ids = {app.id for app in applications}

        legacy_databases: list[ApplicationDatabase] = []
        for database in databases:
            # Never drop the unified central database itself.
            if database.database_name == central_db_name:
                continue
            expected = f"nexyom_app_{database.application_id.replace('-', '')}"
            if (
                database.application_id not in app_ids
                or not re.fullmatch(r"nexyom_app_[0-9a-f]{32}", database.database_name)
                or database.database_name != expected
            ):
                raise HTTPException(status_code=409, detail="Application database registry is inconsistent; reset aborted")
            legacy_databases.append(database)

        # A cache failure aborts before any databases or records are removed.
        for app in applications:
            cache.invalidate_app(app.id)

        if legacy_databases:
            admin_engine = create_engine(get_settings().postgres_admin_url, isolation_level="AUTOCOMMIT")
            try:
                with admin_engine.connect() as connection:
                    for database in legacy_databases:
                        connection.execute(text(f'DROP DATABASE IF EXISTS "{database.database_name}" WITH (FORCE)'))
            finally:
                admin_engine.dispose()

        # Preserve append-only audit tables during platform reset (compliance requirement).
        preserved_audit_tables = {"audit_events", "platform_audit_logs"}

        # Clear unified RBAC tables if present in the central database.
        if get_settings().single_application_mode:
            existing_tables = set(
                central.scalars(
                    text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
                ).all()
            )
            for table in reversed(list(TenantBase.metadata.sorted_tables)):
                if table.name in existing_tables and table.name not in preserved_audit_tables:
                    central.execute(table.delete())

        for table in reversed(central_tables):
            if table.name not in preserved_audit_tables:
                central.execute(table.delete())
        central.commit()
    except Exception as exc:
        central.rollback()
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=503, detail="Platform reset did not finish; inspect database state before retrying") from exc

    logger.warning(
        "Platform data reset by %s: %s applications, %s legacy tenant databases",
        actor_subject,
        len(applications),
        len(legacy_databases),
    )
    return {"applicationsRemoved": len(applications), "tenantDatabasesRemoved": len(legacy_databases)}
