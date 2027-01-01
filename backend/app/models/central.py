from datetime import datetime
from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, JSON, String, Text, UniqueConstraint, event
from sqlalchemy.orm import Mapped, mapped_column
from app.core.db import CentralBase
from app.models.common import DisplayMixin, IdMixin, TimestampMixin, utcnow


class Application(DisplayMixin, CentralBase):
    __tablename__ = "applications"
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    owner_subject: Mapped[str] = mapped_column(String(180), nullable=False, index=True)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    enforcement_mode: Mapped[str] = mapped_column(String(24), default="Disabled", nullable=False)
    last_validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_validation_status: Mapped[str | None] = mapped_column(String(24))
    last_validation_message: Mapped[str | None] = mapped_column(Text)
    auth_method: Mapped[str] = mapped_column(String(40), default="None", nullable=False)
    encrypted_credentials: Mapped[str | None] = mapped_column(Text)
    vault_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    vault_config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    encrypted_vault_secret: Mapped[str | None] = mapped_column(Text)
    access_key_prefix: Mapped[str | None] = mapped_column(String(24))
    access_key_hash: Mapped[str | None] = mapped_column(String(128))
    access_key_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    auth_config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    encrypted_auth_client_secret: Mapped[str | None] = mapped_column(Text)
    authorization_config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    validation_results: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    onboarding_state: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    authz_revision: Mapped[int] = mapped_column(BigInteger, default=1, nullable=False)


class ApplicationDatabase(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "application_databases"
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), unique=True, nullable=False)
    database_name: Mapped[str] = mapped_column(String(63), unique=True, nullable=False)
    encrypted_url: Mapped[str] = mapped_column(Text, nullable=False)
    migration_revision: Mapped[str | None] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(24), default="Pending", nullable=False)


class PlatformUser(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "platform_users"
    __table_args__ = (UniqueConstraint("issuer", "subject", name="uq_platform_user_issuer_subject"),)
    issuer: Mapped[str | None] = mapped_column(String(500), index=True)
    subject: Mapped[str] = mapped_column(String(180), nullable=False, index=True)
    email: Mapped[str | None] = mapped_column(String(320), index=True)
    display_name: Mapped[str | None] = mapped_column(String(180))
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class PlatformRole(DisplayMixin, CentralBase):
    __tablename__ = "platform_roles"
    __table_args__ = (UniqueConstraint("name", name="uq_platform_role_name"),)


class PlatformRoleAssignment(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "platform_role_assignments"
    __table_args__ = (UniqueConstraint("user_id", "role_id", name="uq_platform_role_assignment"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("platform_users.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("platform_roles.id", ondelete="CASCADE"), nullable=False)


class IdentityProvider(DisplayMixin, CentralBase):
    __tablename__ = "identity_providers"
    alias: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    protocol: Mapped[str] = mapped_column(String(32), default="OIDC", nullable=False)
    deployment_mode: Mapped[str] = mapped_column(String(24), default="local", nullable=False)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    default_for_console: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    supports_auth: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    supports_directory_sync: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    supports_provisioning: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    application_id: Mapped[str | None] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), index=True)
    encrypted_secret: Mapped[str | None] = mapped_column(Text)
    encrypted_bind_password: Mapped[str | None] = mapped_column(Text)
    encrypted_api_token: Mapped[str | None] = mapped_column(Text)
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_test_status: Mapped[str | None] = mapped_column(String(24))
    last_test_message: Mapped[str | None] = mapped_column(Text)


class ApplicationIdentityProvider(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "application_identity_providers"
    __table_args__ = (UniqueConstraint("application_id", "identity_provider_id", name="uq_app_idp_link"),)
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    identity_provider_id: Mapped[str] = mapped_column(ForeignKey("identity_providers.id", ondelete="CASCADE"), nullable=False, index=True)
    usage: Mapped[str] = mapped_column(String(40), default="auth", nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    config_override: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class UserInvitation(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "user_invitations"
    email: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(180), default="", nullable=False)
    application_id: Mapped[str | None] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    role_id: Mapped[str | None] = mapped_column(String(36))
    scope_instance_id: Mapped[str | None] = mapped_column(String(36))
    expected_issuer: Mapped[str | None] = mapped_column(String(500))
    expected_tenant_id: Mapped[str | None] = mapped_column(String(180))
    expected_subject: Mapped[str | None] = mapped_column(String(180))
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), default="Pending", nullable=False)
    invited_by: Mapped[str] = mapped_column(String(180), nullable=False)
    invited_by_issuer: Mapped[str | None] = mapped_column(String(500))
    invited_by_is_platform_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    accepted_subject: Mapped[str | None] = mapped_column(String(180))
    accepted_issuer: Mapped[str | None] = mapped_column(String(500))
    accepted_tenant_id: Mapped[str | None] = mapped_column(String(180))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)


class PlatformSetting(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "platform_settings"
    key: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    value: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class PlatformAuditLog(IdMixin, CentralBase):
    __tablename__ = "platform_audit_logs"
    __table_args__ = (Index("ix_platform_audit_time_actor", "time", "actor_subject"),)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor_subject: Mapped[str] = mapped_column(String(180), nullable=False)
    action: Mapped[str] = mapped_column(String(500), nullable=False)
    target: Mapped[str] = mapped_column(String(500), nullable=False)
    result: Mapped[str] = mapped_column(String(30), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class PlatformAuditArchive(IdMixin, TimestampMixin, CentralBase):
    """Tracks deterministic checksum-verified archival of central platform audit logs."""
    __tablename__ = "platform_audit_archives"
    __table_args__ = (UniqueConstraint("window_key", name="uq_platform_audit_archives_window_key"),)
    window_key: Mapped[str | None] = mapped_column(String(180), index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    record_count: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_location: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    archived_by: Mapped[str] = mapped_column(String(180), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Archived", nullable=False)


class RevokedIdentityProvider(IdMixin, CentralBase):
    """Durable security revocation state for deleted identity providers (independent of audit log archival)."""
    __tablename__ = "revoked_identity_providers"
    provider_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    alias: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    issuer: Mapped[str | None] = mapped_column(String(500), index=True)
    protocol: Mapped[str] = mapped_column(String(32), default="OIDC", nullable=False)
    application_id: Mapped[str | None] = mapped_column(String(36), index=True)
    deleted_by: Mapped[str] = mapped_column(String(180), nullable=False)
    deleted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    reason: Mapped[str] = mapped_column(String(240), default="deleted", nullable=False)


class PlatformLifecycleOutbox(IdMixin, TimestampMixin, CentralBase):
    """Durable platform-level retry queue for shared IdP broker cleanup independent of application DBs."""
    __tablename__ = "platform_lifecycle_outbox"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_platform_lifecycle_outbox_idempotency"),
        Index("ix_platform_lifecycle_outbox_status_next", "status", "next_retry_at"),
    )
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    target_system: Mapped[str] = mapped_column(String(60), nullable=False)
    target_ref: Mapped[str] = mapped_column(String(240), default="", nullable=False)
    payload_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(180), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Pending", nullable=False)
    attempts: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    max_attempts: Mapped[int] = mapped_column(BigInteger, default=5, nullable=False)
    next_retry_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuthSecurityPolicy(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "auth_security_policies"
    key: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, default="default")
    deployment_mode: Mapped[str] = mapped_column(String(24), default="local", nullable=False)
    ad_managed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    policy_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_sync_status: Mapped[str | None] = mapped_column(String(24))
    last_sync_message: Mapped[str | None] = mapped_column(Text)


class GatewayConnectorConfig(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "gateway_connector_configs"
    connector_type: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, default="apisix")
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    encrypted_api_key: Mapped[str | None] = mapped_column(Text)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    config_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_test_status: Mapped[str | None] = mapped_column(String(24))
    last_test_message: Mapped[str | None] = mapped_column(Text)


class ExternalConnectionConfig(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "external_connection_configs"
    provider: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    config_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    encrypted_secrets: Mapped[str | None] = mapped_column(Text)
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_test_status: Mapped[str | None] = mapped_column(String(24))
    last_test_message: Mapped[str | None] = mapped_column(Text)
    last_test_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


def _reject_audit_mutation(mapper, connection, target) -> None:
    raise RuntimeError("Audit records are append-only and cannot be modified or deleted")


event.listen(PlatformAuditLog, "before_update", _reject_audit_mutation)
event.listen(PlatformAuditLog, "before_delete", _reject_audit_mutation)
