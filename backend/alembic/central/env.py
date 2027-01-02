import os
from logging.config import fileConfig
from alembic import context
from sqlalchemy import engine_from_config, pool
from app.core.config import get_settings
from app.core.db import CentralBase
from app.models import central


def _resolve_central_migration_url(cfg) -> str:
    """Deterministic precedence (no fragile hostname/substring sniffing):
    1. Explicit programmatic target (cfg.attributes["sqlalchemy_url"]).
    2. Non-empty sqlalchemy.url configured on the Config object (set programmatically or via -x/ini).
    3. Privileged MIGRATION_DATABASE_URL env/setting.
    4. CENTRAL_DATABASE_URL env/setting.
    """
    attr_url = str(cfg.attributes.get("sqlalchemy_url") or "").strip()
    if attr_url:
        return attr_url
    ini_url = (cfg.get_main_option("sqlalchemy.url") or "").strip()
    if ini_url:
        return ini_url
    env_mig = (os.environ.get("MIGRATION_DATABASE_URL") or "").strip()
    if env_mig:
        return env_mig
    settings = get_settings()
    if getattr(settings, "migration_database_url", ""):
        return str(settings.migration_database_url).strip()
    env_central = (os.environ.get("CENTRAL_DATABASE_URL") or "").strip()
    if env_central:
        return env_central
    return str(settings.central_database_url).strip()


config = context.config
_resolved_url = _resolve_central_migration_url(config)
if not _resolved_url:
    raise RuntimeError("No central database migration URL configured")
config.set_main_option("sqlalchemy.url", _resolved_url.replace("%", "%%"))
target_metadata = CentralBase.metadata


def run_migrations_offline():
    context.configure(url=config.get_main_option("sqlalchemy.url"), target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    engine = engine_from_config(config.get_section(config.config_ini_section), prefix="sqlalchemy.", poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
