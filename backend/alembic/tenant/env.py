import os
from alembic import context
from sqlalchemy import engine_from_config, pool
from sqlalchemy.engine import make_url
from app.core.config import get_settings
from app.core.db import TenantBase
from app.models import tenant  # noqa: F401


def _resolve_tenant_migration_url(cfg, settings) -> str:
    """Deterministic precedence (no fragile hostname/substring sniffing):
    1. Explicit programmatic target (cfg.attributes["sqlalchemy_url"]).
    2. Non-empty sqlalchemy.url configured on the Config object.
    3. Explicit TENANT_MIGRATION_DATABASE_URL env var.
    4. Unified central DB URL ONLY in single-application mode.
    """
    attr_url = str(cfg.attributes.get("sqlalchemy_url") or "").strip()
    if attr_url:
        return attr_url
    ini_url = (cfg.get_main_option("sqlalchemy.url") or "").strip()
    if ini_url:
        return ini_url
    env_tenant = (os.environ.get("TENANT_MIGRATION_DATABASE_URL") or "").strip()
    if env_tenant:
        return env_tenant
    if settings.single_application_mode:
        return (
            (os.environ.get("MIGRATION_DATABASE_URL") or "").strip()
            or getattr(settings, "migration_database_url", "")
            or settings.central_database_url
        )
    raise RuntimeError("Explicit tenant database migration URL is required in multi-application mode")


config = context.config
settings = get_settings()
url = _resolve_tenant_migration_url(config, settings)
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
