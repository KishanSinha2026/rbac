"""Self-contained SQLAlchemy 2.0 models isolated in a dedicated PostgreSQL schema (default: `rbac`)."""
from __future__ import annotations

from datetime import datetime, timezone
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, JSON, MetaData, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


RBAC_SCHEMA = "rbac"


class RBACBase(DeclarativeBase):
    """Dedicated declarative base isolated to the `rbac` schema inside the host database."""

    metadata = MetaData(schema=RBAC_SCHEMA)


class _IdTime:
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class User(_IdTime, RBACBase):
    __tablename__ = "users"
    subject: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    email: Mapped[str | None] = mapped_column(String(320), index=True)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False, index=True)
    user_type: Mapped[str] = mapped_column(String(40), default="Human", nullable=False)
    access_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    attributes: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class Group(_IdTime, RBACBase):
    __tablename__ = "groups"
    name: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)


class UserGroup(_IdTime, RBACBase):
    __tablename__ = "user_groups"
    __table_args__ = (UniqueConstraint("user_id", "group_id", name="uq_sdk_user_group"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=False, index=True)


class Role(_IdTime, RBACBase):
    __tablename__ = "roles"
    name: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    role_type: Mapped[str] = mapped_column(String(40), default="Custom", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)


class Resource(_IdTime, RBACBase):
    __tablename__ = "resources"
    name: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)
    attributes: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class Action(_IdTime, RBACBase):
    __tablename__ = "actions"
    name: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)


class ResourceAction(_IdTime, RBACBase):
    __tablename__ = "resource_actions"
    __table_args__ = (UniqueConstraint("resource_id", "action_id", name="uq_sdk_resource_action"),)
    resource_id: Mapped[str] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"), nullable=False, index=True)
    action_id: Mapped[str] = mapped_column(ForeignKey("actions.id", ondelete="CASCADE"), nullable=False)


class Permission(_IdTime, RBACBase):
    __tablename__ = "permissions"
    name: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    resource_action_id: Mapped[str] = mapped_column(ForeignKey("resource_actions.id", ondelete="CASCADE"), unique=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)


class RolePermission(_IdTime, RBACBase):
    __tablename__ = "role_permissions"
    __table_args__ = (UniqueConstraint("role_id", "permission_id", name="uq_sdk_role_permission"),)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False, index=True)
    permission_id: Mapped[str] = mapped_column(ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False)


class ScopeType(_IdTime, RBACBase):
    __tablename__ = "scope_types"
    name: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    resolver_key: Mapped[str] = mapped_column(String(180), nullable=False)
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("scope_types.id", ondelete="SET NULL"))
    inherit_permissions: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    hierarchy_order: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    scope_kind: Mapped[str] = mapped_column(String(40), default="Dynamic", nullable=False)


class Scope(_IdTime, RBACBase):
    __tablename__ = "scopes"
    name: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    scope_type_id: Mapped[str | None] = mapped_column(ForeignKey("scope_types.id", ondelete="RESTRICT"))
    scope_kind: Mapped[str] = mapped_column(String(40), default="Custom", nullable=False)
    inherit_permissions: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)


class ScopeInstance(_IdTime, RBACBase):
    __tablename__ = "scope_instances"
    __table_args__ = (UniqueConstraint("scope_id", "value", name="uq_sdk_scope_instance"),)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(180), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(180))
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("scope_instances.id", ondelete="SET NULL"))
    inherit_from_parent: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class UserRole(_IdTime, RBACBase):
    __tablename__ = "user_roles"
    __table_args__ = (UniqueConstraint("user_id", "role_id", name="uq_sdk_user_role"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)


class GroupRoleMapping(_IdTime, RBACBase):
    __tablename__ = "group_role_mappings"
    __table_args__ = (UniqueConstraint("group_id", "role_id", name="uq_sdk_group_role"),)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)


class RoleScopeAssignment(_IdTime, RBACBase):
    __tablename__ = "role_scope_assignments"
    __table_args__ = (UniqueConstraint("user_id", "role_id", "scope_instance_id", name="uq_sdk_role_scope"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)
    scope_instance_id: Mapped[str] = mapped_column(ForeignKey("scope_instances.id", ondelete="CASCADE"), nullable=False, index=True)


class GroupRoleScopeAssignment(_IdTime, RBACBase):
    __tablename__ = "group_role_scope_assignments"
    __table_args__ = (UniqueConstraint("group_id", "role_id", "scope_instance_id", name="uq_sdk_group_role_scope"),)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)
    scope_instance_id: Mapped[str] = mapped_column(ForeignKey("scope_instances.id", ondelete="CASCADE"), nullable=False, index=True)


class ResourceScopeAction(_IdTime, RBACBase):
    __tablename__ = "resource_scope_actions"
    __table_args__ = (UniqueConstraint("resource_action_id", "scope_id", name="uq_sdk_res_scope_act"),)
    resource_action_id: Mapped[str] = mapped_column(ForeignKey("resource_actions.id", ondelete="CASCADE"), nullable=False)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False)


class RoleScope(_IdTime, RBACBase):
    __tablename__ = "role_scopes"
    __table_args__ = (UniqueConstraint("role_id", "scope_id", name="uq_sdk_role_scope_toggle"),)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False, index=True)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False, index=True)


class Policy(_IdTime, RBACBase):
    __tablename__ = "policies"
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    effect: Mapped[str] = mapped_column(String(10), default="Deny", nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    unconditional: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    allow_without_role: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    resource_id: Mapped[str | None] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"))
    action_id: Mapped[str | None] = mapped_column(ForeignKey("actions.id", ondelete="CASCADE"))
    role_id: Mapped[str | None] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"))
    group_id: Mapped[str | None] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"))
    scope_id: Mapped[str | None] = mapped_column(ForeignKey("scopes.id", ondelete="SET NULL"))
    scope_instance_id: Mapped[str | None] = mapped_column(ForeignKey("scope_instances.id", ondelete="SET NULL"))
    subject_id: Mapped[str | None] = mapped_column(String(180))
    oauth_scopes: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)


class RolePolicy(_IdTime, RBACBase):
    __tablename__ = "role_policies"
    __table_args__ = (UniqueConstraint("role_id", "policy_id", name="uq_sdk_role_policy"),)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), nullable=False, index=True)
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id", ondelete="CASCADE"), nullable=False, index=True)


class ResourceEndpoint(_IdTime, RBACBase):
    __tablename__ = "resource_endpoints"
    __table_args__ = (UniqueConstraint("method", "path", name="uq_sdk_endpoint"),)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    operation: Mapped[str] = mapped_column(String(180), default="", nullable=False)
    resource_action_id: Mapped[str | None] = mapped_column(ForeignKey("resource_actions.id", ondelete="SET NULL"))
    source: Mapped[str] = mapped_column(String(32), default="auto", nullable=False)


class ExternalAccessGrant(_IdTime, RBACBase):
    __tablename__ = "external_access_grants"
    connector: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    principal_type: Mapped[str] = mapped_column(String(32), nullable=False)
    principal_id: Mapped[str] = mapped_column(String(180), nullable=False)
    scope_key: Mapped[str] = mapped_column(String(180), nullable=False)
    resource_boundary: Mapped[str] = mapped_column(String(500), default="*", nullable=False)
    effect: Mapped[str] = mapped_column(String(10), default="Allow", nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)


class AuditEvent(RBACBase):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_sdk_audit_time", "time"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor: Mapped[str] = mapped_column(String(180), nullable=False)
    subject: Mapped[str | None] = mapped_column(String(180))
    policy_id: Mapped[str | None] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(180), nullable=False)
    target: Mapped[str] = mapped_column(String(240), nullable=False)
    result: Mapped[str] = mapped_column(String(24), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class AuthorizationDecision(RBACBase):
    __tablename__ = "authorization_decisions"
    __table_args__ = (Index("ix_sdk_decision_time", "time"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor: Mapped[str | None] = mapped_column(String(180))
    subject: Mapped[str] = mapped_column(String(180), nullable=False, index=True)
    resource: Mapped[str] = mapped_column(String(180), nullable=False)
    action: Mapped[str] = mapped_column(String(180), nullable=False)
    scope: Mapped[str | None] = mapped_column(String(180))
    method: Mapped[str | None] = mapped_column(String(10))
    path: Mapped[str | None] = mapped_column(String(500))
    decision: Mapped[str] = mapped_column(String(10), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    policy_id: Mapped[str | None] = mapped_column(String(36))
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    cache_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
