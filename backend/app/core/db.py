from collections.abc import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from app.core.config import get_settings


class CentralBase(DeclarativeBase):
    pass


class TenantBase(DeclarativeBase):
    pass


central_engine = create_engine(get_settings().central_database_url, pool_pre_ping=True)
CentralSession = sessionmaker(central_engine, expire_on_commit=False)

# Ensure transactional authorization revision hooks are installed whenever DB sessions are used.
import app.services.authz_revision as _authz_revision  # noqa: E402, F401


def get_central_db() -> Generator[Session]:
    with CentralSession() as session:
        yield session
