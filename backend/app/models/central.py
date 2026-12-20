from datetime import datetime
from sqlalchemy import Boolean, DateTime, ForeignKey, Index, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.core.db import CentralBase
from app.models.common import DisplayMixin, IdMixin, TimestampMixin, utcnow


class Application(DisplayMixin, CentralBase):
    __tablename__ = "applications"
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    owner_subject: Mapped[str] = mapped_column(String(180), nullable=False, index=True)


class ApplicationDatabase(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "application_databases"
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), unique=True, nullable=False)
    database_name: Mapped[str] = mapped_column(String(63), unique=True, nullable=False)
    encrypted_url: Mapped[str] = mapped_column(Text, nullable=False)
    migration_revision: Mapped[str | None] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(24), default="Pending", nullable=False)


class PlatformUser(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "platform_users"
    subject: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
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
    encrypted_secret: Mapped[str | None] = mapped_column(Text)


class ApplicationIdentityProvider(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "application_identity_providers"
    __table_args__ = (UniqueConstraint("application_id", "provider_id", name="uq_application_provider"),)
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    provider_id: Mapped[str] = mapped_column(ForeignKey("identity_providers.id", ondelete="CASCADE"), nullable=False)


class IntegrationConfig(DisplayMixin, CentralBase):
    __tablename__ = "integration_configs"
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    encrypted_secret: Mapped[str | None] = mapped_column(Text)


class PlatformSetting(IdMixin, TimestampMixin, CentralBase):
    __tablename__ = "platform_settings"
    key: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    value: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class PlatformAuditLog(IdMixin, CentralBase):
    __tablename__ = "platform_audit_logs"
    __table_args__ = (Index("ix_platform_audit_time_actor", "time", "actor_subject"),)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor_subject: Mapped[str] = mapped_column(String(180), nullable=False)
    action: Mapped[str] = mapped_column(String(180), nullable=False)
    target: Mapped[str] = mapped_column(String(180), nullable=False)
    result: Mapped[str] = mapped_column(String(30), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
