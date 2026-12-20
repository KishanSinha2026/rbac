from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    environment: str = "development"
    central_database_url: str = "postgresql+psycopg://nexyom:nexyom_dev_only@localhost:5432/nexyom_platform"
    postgres_admin_url: str = "postgresql+psycopg://nexyom:nexyom_dev_only@localhost:5432/postgres"
    tenant_database_host: str = "localhost"
    tenant_database_port: int = 5432
    tenant_database_user: str = "nexyom"
    tenant_database_password: str = "nexyom_dev_only"
    redis_url: str = "redis://localhost:6379/0"
    keycloak_url: str = "http://localhost:8080"
    keycloak_issuer_url: str = "http://localhost:8080"
    keycloak_realm: str = "nexyom"
    keycloak_audience: str = "nexyom-access-api"
    keycloak_admin_client_id: str = "nexyom-access-admin"
    keycloak_admin_client_secret: str = ""
    fernet_key: str = ""
    cors_origins: str = "http://localhost:5173"
    bootstrap_admin_role: str = "nexyom-platform-admin"

    @property
    def issuer(self) -> str:
        return f"{self.keycloak_issuer_url.rstrip('/')}/realms/{self.keycloak_realm}"

    @property
    def jwks_url(self) -> str:
        return f"{self.keycloak_url.rstrip('/')}/realms/{self.keycloak_realm}/protocol/openid-connect/certs"


@lru_cache
def get_settings() -> Settings:
    return Settings()
