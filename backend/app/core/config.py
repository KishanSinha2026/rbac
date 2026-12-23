from functools import lru_cache
from typing import Literal
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # One-line deployment mode switch: RBAC=local or RBAC=on-premises
    rbac: Literal["local", "on-premises"] = "local"

    environment: str = "development"
    single_application_mode: bool = True
    allow_dynamic_tenant_provisioning: bool = False
    default_app_slug: str = "primary-app"
    default_app_name: str = "Primary Application"
    enforcement_enabled: bool = False
    enforcement_mode: Literal["Disabled", "Shadow", "Enforced"] = "Disabled"

    central_database_url: str = "postgresql+psycopg://nexyom:nexyom_dev_only@localhost:5432/nexyom_platform"
    postgres_admin_url: str = "postgresql+psycopg://nexyom:nexyom_dev_only@localhost:5432/postgres"
    tenant_database_host: str = "localhost"
    tenant_database_port: int = 5432
    tenant_database_user: str = "nexyom"
    tenant_database_password: str = "nexyom_dev_only"
    redis_url: str = "redis://localhost:6379/0"
    fernet_key: str = ""
    cors_origins: str = "http://localhost:5173,http://localhost:3000"
    bootstrap_admin_role: str = "nexyom-platform-admin"

    # Local / SaaS Keycloak
    keycloak_url: str = "http://localhost:8080"
    keycloak_issuer_url: str = "http://localhost:8080"
    keycloak_realm: str = "nexyom"
    keycloak_audience: str = "nexyom-access-api"
    keycloak_ui_client_id: str = "nexyom-access-ui"
    keycloak_admin_client_id: str = "nexyom-access-admin"
    keycloak_admin_client_secret: str = ""

    # On-Premises Active Directory / LDAP / LDAPS
    ldap_url: str = ""
    ldap_use_ssl: bool = True
    ldap_starttls: bool = False
    ldap_tls_verify: bool = True
    ldap_ca_cert_path: str = ""
    ldap_bind_dn: str = ""
    ldap_bind_password: str = ""
    ldap_base_dn: str = ""
    ldap_user_base_dn: str = ""
    ldap_group_base_dn: str = ""
    ldap_user_filter: str = "(&(objectClass=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
    ldap_group_filter: str = "(objectClass=group)"
    ldap_user_id_attr: str = "objectGUID"
    ldap_email_attr: str = "mail"
    ldap_name_attr: str = "displayName"
    ldap_group_name_attr: str = "cn"
    ldap_group_member_attr: str = "member"
    ldap_page_size: int = 500
    ldap_ad_managed_policies: bool = True

    # Microsoft Entra ID
    entra_tenant_id: str = ""
    entra_client_id: str = ""
    entra_client_secret: str = ""
    entra_issuer_url: str = ""
    entra_authority_url: str = "https://login.microsoftonline.com"
    entra_scopes: str = "openid profile email"

    # Okta
    okta_domain: str = ""
    okta_auth_server_id: str = "default"
    okta_client_id: str = ""
    okta_client_secret: str = ""
    okta_issuer_url: str = ""
    okta_api_token: str = ""

    # Google Workspace
    google_domain: str = ""
    google_client_id: str = ""
    google_client_secret: str = ""
    google_issuer_url: str = "https://accounts.google.com"
    google_service_account_json_path: str = ""
    google_admin_email: str = ""

    # Generic OIDC
    oidc_provider_name: str = ""
    oidc_issuer_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid profile email"
    oidc_redirect_uri: str = ""
    oidc_pkce_enabled: bool = True
    oidc_token_endpoint: str = ""
    oidc_userinfo_endpoint: str = ""
    oidc_jwks_uri: str = ""

    # Generic SAML 2.0
    saml_entity_id: str = ""
    saml_idp_metadata_url: str = ""
    saml_sso_url: str = ""
    saml_slo_url: str = ""
    saml_idp_cert: str = ""
    saml_acs_url: str = ""
    saml_name_id_format: str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
    saml_sign_requests: bool = True
    saml_want_assertions_signed: bool = True

    # Optional Apache APISIX
    apisix_enabled: bool = False
    apisix_admin_url: str = ""
    apisix_admin_api_key: str = ""
    apisix_verify_tls: bool = True
    apisix_sync_interval_seconds: int = 0

    @field_validator("rbac", mode="before")
    @classmethod
    def normalize_rbac_mode(cls, value: str) -> str:
        normalized = str(value or "local").strip().lower().replace("_", "-")
        if normalized in {"onprem", "on-prem", "onpremises", "on-premises"}:
            return "on-premises"
        if normalized in {"local", "saas"}:
            return "local"
        raise ValueError("RBAC must be 'local' or 'on-premises'")

    @property
    def is_on_premises(self) -> bool:
        return self.rbac == "on-premises"

    @property
    def issuer(self) -> str:
        return f"{self.keycloak_issuer_url.rstrip('/')}/realms/{self.keycloak_realm}"

    @property
    def jwks_url(self) -> str:
        return f"{self.keycloak_url.rstrip('/')}/realms/{self.keycloak_realm}/protocol/openid-connect/certs"

    @property
    def okta_issuer(self) -> str:
        if self.okta_issuer_url:
            return self.okta_issuer_url.rstrip("/")
        if self.okta_domain:
            return f"https://{self.okta_domain.rstrip('/')}/oauth2/{self.okta_auth_server_id}"
        return ""

    @property
    def entra_issuer(self) -> str:
        if self.entra_issuer_url:
            return self.entra_issuer_url.rstrip("/")
        if self.entra_tenant_id:
            return f"{self.entra_authority_url.rstrip('/')}/{self.entra_tenant_id}/v2.0"
        return ""


@lru_cache
def get_settings() -> Settings:
    return Settings()
