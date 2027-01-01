from alembic import context
from sqlalchemy import engine_from_config, pool
from sqlalchemy.engine import make_url
from app.core.config import get_settings
from app.core.db import TenantBase
from app.models import tenant  # noqa: F401


config = context.config
settings = get_settings()
url = (config.get_main_option("sqlalchemy.url") or "").strip()
if not url or url == "sqlite:///:memory:" or (settings.single_application_mode and "@localhost:5432/postgres" in url):
    if settings.single_application_mode:
        url = settings.central_database_url
        config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))

# Avoid colliding with central's alembic_version table when sharing the unified PostgreSQL DB.
version_table = "alembic_version"
try:
    if url and make_url(url).database == make_url(settings.central_database_url).database:
        version_table = "alembic_version_tenant"
except Exception:
    pass

target_metadata = TenantBase.metadata


def run_migrations_offline():
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        version_table=version_table,
        literal_binds=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    engine = engine_from_config(config.get_section(config.config_ini_section), prefix="sqlalchemy.", poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, version_table=version_table)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
