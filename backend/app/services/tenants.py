from contextlib import contextmanager
from functools import lru_cache
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import Session, sessionmaker
from alembic import command
from alembic.config import Config
from fastapi import HTTPException
from app.core.config import get_settings
from app.core.db import CentralSession, TenantBase
from app.core.security import decrypt, encrypt
from app.models.central import Application, ApplicationDatabase


def tenant_url(name: str) -> str:
    settings = get_settings()
    return URL.create(
        "postgresql+psycopg",
        username=settings.tenant_database_user,
        password=settings.tenant_database_password,
        host=settings.tenant_database_host,
        port=settings.tenant_database_port,
        database=name,
    ).render_as_string(hide_password=False)


@lru_cache(maxsize=128)
def tenant_session_factory(url: str) -> sessionmaker[Session]:
    engine = create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=5)
    return sessionmaker(engine, expire_on_commit=False)


def get_primary_application(central: Session) -> Application | None:
    """Return the configured singleton application, preserving any existing registered app."""
    app = central.scalar(select(Application).where(Application.is_primary.is_(True)).order_by(Application.created_at.asc()))
    if app:
        return app
    return central.scalar(select(Application).order_by(Application.created_at.asc()))


def ensure_primary_application(central: Session, actor_subject: str = "system") -> Application:
    """Ensure the single-application record exists and binds to the unified database."""
    settings = get_settings()
    app = get_primary_application(central)
    if app:
        if not app.is_primary:
            app.is_primary = True
            central.commit()
        return app
    app = Application(
        name=settings.default_app_name,
        slug=settings.default_app_slug,
        description="Primary enterprise application protected by Nexyom Access.",
        status="Draft",
        type="Internal",
        owner_subject=actor_subject,
        is_primary=True,
        enforcement_mode=settings.enforcement_mode,
        config={
            "url": "",
            "clientId": settings.keycloak_ui_client_id if not settings.is_on_premises else (settings.entra_client_id or settings.okta_client_id or settings.oidc_client_id),
            "environment": "Production" if settings.environment == "production" else "Development",
            "backendBaseUrl": "",
            "backendFramework": "FastAPI",
            "integrationMethod": "Middleware",
            "healthCheckEndpoint": "/health/live",
        },
        tags=[],
    )
    central.add(app)
    central.flush()
    _bind_unified_database(app, central)
    central.commit()
    return app


def _bind_unified_database(app: Application, db: Session) -> ApplicationDatabase:
    """Bind the primary application to the unified PostgreSQL database without dynamic CREATE DATABASE."""
    settings = get_settings()
    existing = db.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app.id))
    if existing:
        return existing
    parsed = make_url(settings.central_database_url)
    db_name = parsed.database or "nexyom_platform"
    record = ApplicationDatabase(
        application_id=app.id,
        database_name=db_name,
        encrypted_url=encrypt(settings.central_database_url),
        migration_revision="tenant_0002",
        status="Ready",
    )
    db.add(record)
    db.flush()
    return record


def provision_database(app: Application, db: Session) -> ApplicationDatabase:
    """Bind application database. Dynamic per-application CREATE DATABASE is disabled in single-application mode."""
    settings = get_settings()
    if settings.single_application_mode or not settings.allow_dynamic_tenant_provisioning:
        return _bind_unified_database(app, db)

    name = f"nexyom_app_{app.id.replace('-', '')}"
    if len(name) > 63:
        raise ValueError("Invalid database name")
    admin_engine = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    admin_engine.dispose()
    url = tenant_url(name)
    config = Config("alembic/tenant.ini")
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    try:
        command.upgrade(config, "head")
    except Exception:
        with create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT").connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        raise
    record = ApplicationDatabase(
        application_id=app.id,
        database_name=name,
        encrypted_url=encrypt(url),
        migration_revision="tenant_0002",
        status="Ready",
    )
    db.add(record)
    db.flush()
    return record


def resolve_app_id(app_id: str | None, central: Session) -> str:
    """Resolve an explicit app_id or default to the singleton primary application."""
    if app_id and app_id not in {"global", "default", "primary"}:
        return app_id
    app = ensure_primary_application(central)
    return app.id


@contextmanager
def tenant_db(app_id: str | None, central: Session):
    settings = get_settings()
    if not app_id or app_id in {"global", "default", "primary"}:
        application = ensure_primary_application(central)
        app_id = application.id
    else:
        application = central.get(Application, app_id)
    if not application or application.status not in {"Active", "Draft"}:
        raise HTTPException(status_code=404, detail="Application not found")

    database = central.scalar(
        select(ApplicationDatabase).where(
            ApplicationDatabase.application_id == app_id,
            ApplicationDatabase.status == "Ready",
        )
    )

    # In single-application mode without a separate legacy tenant DB, use the unified central DB directly.
    if settings.single_application_mode:
        if not database:
            with CentralSession() as session:
                yield session
            return
        try:
            stored_url = make_url(decrypt(database.encrypted_url))
            central_db_name = make_url(settings.central_database_url).database
            if stored_url.database == central_db_name:
                with CentralSession() as session:
                    yield session
                return
            # Preserve existing data if upgraded from an older separate tenant DB.
            url = tenant_url(database.database_name)
            with tenant_session_factory(url)() as session:
                yield session
            return
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Authorization data unavailable") from exc

    if not database:
        raise HTTPException(status_code=503, detail="Application database unavailable")
    try:
        stored_url = make_url(decrypt(database.encrypted_url))
        if database.database_name != stored_url.database:
            raise HTTPException(status_code=503, detail="Application database configuration invalid")
        url = tenant_url(database.database_name)
        with tenant_session_factory(url)() as session:
            yield session
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Authorization data unavailable") from exc
