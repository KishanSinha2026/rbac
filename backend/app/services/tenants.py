from contextlib import contextmanager
from functools import lru_cache
from uuid import uuid4
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import Session, sessionmaker
from alembic import command
from alembic.config import Config
from fastapi import HTTPException
from app.core.config import get_settings
from app.core.db import central_engine
from app.core.security import decrypt, encrypt
from app.models.central import Application, ApplicationDatabase


def tenant_url(name: str) -> str:
    settings = get_settings()
    return URL.create("postgresql+psycopg", username=settings.tenant_database_user, password=settings.tenant_database_password, host=settings.tenant_database_host, port=settings.tenant_database_port, database=name).render_as_string(hide_password=False)


@lru_cache(maxsize=128)
def tenant_session_factory(url: str) -> sessionmaker[Session]:
    engine = create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=5)
    return sessionmaker(engine, expire_on_commit=False)


def provision_database(app: Application, db: Session) -> ApplicationDatabase:
    name = f"nexyom_app_{app.id.replace('-', '')}"
    if len(name) > 63:
        raise ValueError("Invalid database name")
    admin_engine = create_engine(get_settings().postgres_admin_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    admin_engine.dispose()
    url = tenant_url(name)
    config = Config("alembic/tenant.ini")
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    try:
        command.upgrade(config, "head")
    except Exception:
        with create_engine(get_settings().postgres_admin_url, isolation_level="AUTOCOMMIT").connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        raise
    record = ApplicationDatabase(application_id=app.id, database_name=name, encrypted_url=encrypt(url), migration_revision="tenant_0001", status="Ready")
    db.add(record)
    db.flush()
    return record


@contextmanager
def tenant_db(app_id: str, central: Session):
    application = central.get(Application, app_id)
    if not application or application.status not in {"Active", "Draft"}:
        raise HTTPException(status_code=404, detail="Application not found")
    database = central.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app_id, ApplicationDatabase.status == "Ready"))
    if not database:
        raise HTTPException(status_code=503, detail="Application database unavailable")
    try:
        stored_url = make_url(decrypt(database.encrypted_url))
        if database.database_name != stored_url.database:
            raise HTTPException(status_code=503, detail="Application database configuration invalid")
        # Managed tenant databases use the current deployment's network address.
        # A URL created from localhost on a developer machine is not reachable inside Docker.
        url = tenant_url(database.database_name)
        with tenant_session_factory(url)() as session:
            yield session
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Authorization data unavailable") from exc
