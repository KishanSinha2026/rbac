from datetime import datetime
from sqlalchemy import Boolean, DateTime, ForeignKey, Index, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.core.db import TenantBase
from app.models.common import DisplayMixin, IdMixin, TimestampMixin, utcnow


class User(DisplayMixin, TenantBase):
    __tablename__ = "users"
    subject: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    email: Mapped[str | None] = mapped_column(String(320), index=True)
    provider_id: Mapped[str | None] = mapped_column(String(36))


class Group(DisplayMixin, TenantBase):
    __tablename__ = "groups"
    __table_args__ = (UniqueConstraint("name", name="uq_group_name"),)
    external_id: Mapped[str | None] = mapped_column(String(180), index=True)


class UserGroup(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "user_groups"
    __table_args__ = (UniqueConstraint("user_id", "group_id", name="uq_user_group"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=False, index=True)


class Role(DisplayMixin, TenantBase):
    __tablename__ = "roles"
    __table_args__ = (UniqueConstraint("name", name="uq_role_name"),)


class Resource(DisplayMixin, TenantBase):
    __tablename__ = "resources"
    __table_args__ = (UniqueConstraint("name", name="uq_resource_name"),)


class Action(DisplayMixin, TenantBase):
    __tablename__ = "actions"
    __table_args__ = (UniqueConstraint("name", name="uq_action_name"),)


class ResourceAction(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "resource_actions"
    __table_args__ = (UniqueConstraint("resource_id", "action_id", name="uq_resource_action"),)
    resource_id: Mapped[str] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"), nullable=False, index=True)
    action_id: Mapped[str] = mapped_column(ForeignKey("actions.id", ondelete="CASCADE"), nullable=False)


class Permission(DisplayMixin, TenantBase):
    __tablename__ = "permissions"
    __table_args__ = (UniqueConstraint("name", name="uq_permission_name"),)
    resource_action_id: Mapped[str | None] = mapped_column(ForeignKey("resource_actions.id", ondelete="CASCADE"), unique=True)


class UserRole(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "user_roles"
    __table_args__ = (UniqueConstraint("user_id", "role_id", name="uq_user_role"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False, index=True)
    assigned_by: Mapped[str] = mapped_column(String(180), nullable=False)


class RolePermission(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "role_permissions"
    __table_args__ = (UniqueConstraint("role_id", "permission_id", name="uq_role_permission"),)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False, index=True)
    permission_id: Mapped[str] = mapped_column(ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False)


class ScopeType(DisplayMixin, TenantBase):
    __tablename__ = "scope_types"
    __table_args__ = (UniqueConstraint("name", name="uq_scope_type_name"),)
    resolver_key: Mapped[str] = mapped_column(String(180), nullable=False)


class Scope(DisplayMixin, TenantBase):
    __tablename__ = "scopes"
    __table_args__ = (UniqueConstraint("name", name="uq_scope_name"),)
    scope_type_id: Mapped[str | None] = mapped_column(ForeignKey("scope_types.id", ondelete="RESTRICT"))


class ScopeInstance(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "scope_instances"
    __table_args__ = (UniqueConstraint("scope_id", "value", name="uq_scope_instance"),)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(180), nullable=False)
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("scope_instances.id", ondelete="SET NULL"))


class RoleScopeAssignment(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "role_scope_assignments"
    __table_args__ = (UniqueConstraint("user_id", "role_id", "scope_instance_id", name="uq_role_scope_assignment"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)
    scope_instance_id: Mapped[str] = mapped_column(ForeignKey("scope_instances.id", ondelete="CASCADE"), nullable=False, index=True)


class ResourceScopeAction(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "resource_scope_actions"
    __table_args__ = (UniqueConstraint("resource_action_id", "scope_id", name="uq_resource_scope_action"),)
    resource_action_id: Mapped[str] = mapped_column(ForeignKey("resource_actions.id", ondelete="CASCADE"), nullable=False)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False)


class GroupRoleMapping(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "group_role_mappings"
    __table_args__ = (UniqueConstraint("group_id", "role_id", name="uq_group_role_mapping"),)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)


class Policy(DisplayMixin, TenantBase):
    __tablename__ = "policies"
    effect: Mapped[str] = mapped_column(String(10), default="Deny", nullable=False)
    priority: Mapped[int] = mapped_column(default=100, nullable=False)
    resource_id: Mapped[str | None] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"))
    action_id: Mapped[str | None] = mapped_column(ForeignKey("actions.id", ondelete="CASCADE"))


class PolicyCondition(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "policy_conditions"
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id", ondelete="CASCADE"), nullable=False, index=True)
    attribute: Mapped[str] = mapped_column(String(180), nullable=False)
    operator: Mapped[str] = mapped_column(String(20), nullable=False)
    expected_value: Mapped[str] = mapped_column(String(500), nullable=False)


class ResourceEndpoint(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "resource_endpoints"
    __table_args__ = (UniqueConstraint("method", "path", name="uq_endpoint_method_path"), Index("ix_endpoint_resource_action", "resource_action_id"))
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    operation: Mapped[str] = mapped_column(String(180), nullable=False)
    resource_action_id: Mapped[str | None] = mapped_column(ForeignKey("resource_actions.id", ondelete="SET NULL"))


class DirectoryConnection(DisplayMixin, TenantBase):
    __tablename__ = "directory_connections"
    provider_alias: Mapped[str] = mapped_column(String(120), nullable=False)
    encrypted_secret: Mapped[str | None] = mapped_column(Text)


class SyncRun(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "sync_runs"
    connection_id: Mapped[str] = mapped_column(ForeignKey("directory_connections.id", ondelete="CASCADE"), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    imported: Mapped[int] = mapped_column(default=0, nullable=False)
    errors: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class AuditEvent(IdMixin, TenantBase):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_time_actor", "time", "actor"),)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor: Mapped[str] = mapped_column(String(180), nullable=False)
    action: Mapped[str] = mapped_column(String(180), nullable=False)
    target: Mapped[str] = mapped_column(String(180), nullable=False)
    result: Mapped[str] = mapped_column(String(24), nullable=False)
    source: Mapped[str] = mapped_column(String(180), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class AuthorizationDecision(IdMixin, TenantBase):
    __tablename__ = "authorization_decisions"
    __table_args__ = (Index("ix_decision_time_result", "time", "decision"),)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    subject: Mapped[str] = mapped_column(String(180), nullable=False, index=True)
    resource: Mapped[str] = mapped_column(String(180), nullable=False)
    action: Mapped[str] = mapped_column(String(180), nullable=False)
    scope: Mapped[str | None] = mapped_column(String(180))
    decision: Mapped[str] = mapped_column(String(10), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    policy_id: Mapped[str | None] = mapped_column(String(36))
