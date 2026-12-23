import logging
import re

from fastapi import HTTPException
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import CentralBase
from app.models.central import Application, ApplicationDatabase
from app.services.cache import cache


logger = logging.getLogger(__name__)


def reset_platform_data(central: Session, actor_subject: str) -> dict:
    """Remove registered application databases and central records, retaining the central schema."""
    tables = list(CentralBase.metadata.sorted_tables)
    names = ", ".join(f'"{table.name}"' for table in tables)
    try:
        # Keep registration and other central writes from racing the reset.
        central.execute(text(f"LOCK TABLE {names} IN ACCESS EXCLUSIVE MODE"))
        applications = central.scalars(select(Application)).all()
        databases = central.scalars(select(ApplicationDatabase)).all()
        app_ids = {app.id for app in applications}
        for database in databases:
            expected = f"nexyom_app_{database.application_id.replace('-', '')}"
            if (database.application_id not in app_ids or not re.fullmatch(r"nexyom_app_[0-9a-f]{32}", database.database_name)
                    or database.database_name != expected):
                raise HTTPException(status_code=409, detail="Application database registry is inconsistent; reset aborted")

        # A cache failure aborts before any databases or records are removed.
        for app in applications:
            cache.invalidate_app(app.id)

        if databases:
            admin_engine = create_engine(get_settings().postgres_admin_url, isolation_level="AUTOCOMMIT")
            try:
                with admin_engine.connect() as connection:
                    for database in databases:
                        connection.execute(text(f'DROP DATABASE IF EXISTS "{database.database_name}" WITH (FORCE)'))
            finally:
                admin_engine.dispose()

        for table in reversed(tables):
            central.execute(table.delete())
        central.commit()
    except Exception as exc:
        central.rollback()
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=503, detail="Platform reset did not finish; inspect database state before retrying") from exc

    logger.warning("Platform data reset by %s: %s applications, %s tenant databases", actor_subject, len(applications), len(databases))
    return {"applicationsRemoved": len(applications), "tenantDatabasesRemoved": len(databases)}
