from logging.config import fileConfig
from alembic import context
from sqlalchemy import engine_from_config, pool
from app.core.config import get_settings
from app.core.db import CentralBase
from app.models import central


config = context.config
import os
_explicit_url = (config.get_main_option("sqlalchemy.url") or "").strip()
if not _explicit_url or _explicit_url.startswith("sqlite:///:memory:") or "@localhost:5432/postgres" in _explicit_url:
    _settings = get_settings()
    _fallback_url = (
        os.environ.get("MIGRATION_DATABASE_URL")
        or getattr(_settings, "migration_database_url", "")
        or _settings.central_database_url
    )
    config.set_main_option("sqlalchemy.url", _fallback_url.replace("%", "%%"))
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
