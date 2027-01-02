from datetime import datetime
from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint, event, text
from sqlalchemy.orm import Mapped, mapped_column, synonym
from app.core.db import TenantBase
from app.models.common import DisplayMixin, IdMixin, TimestampMixin, utcnow


class User(DisplayMixin, TenantBase):
    __tablename__ = "users"
    subject: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    email: Mapped[str | None] = mapped_column(String(320), index=True)
    provider_id: Mapped[str | None] = mapped_column(String(36))
    external_source: Mapped[str | None] = mapped_column(String(40), index=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_in_source: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    provisioned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    provisioned_by_rule_id: Mapped[str | None] = mapped_column(String(36))
    access_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_reason: Mapped[str | None] = mapped_column(Text)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UserIdentity(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "user_identities"
    __table_args__ = (
        UniqueConstraint("issuer", "subject", name="uq_user_identity_issuer_subject"),
        UniqueConstraint("provider_alias", "tenant_id", "external_id", name="uq_user_identity_provider_tenant_external"),
        UniqueConstraint("provider_alias", "tenant_id", "ad_object_guid", name="uq_user_identity_authority_ad_guid"),
        Index(
            "uq_user_identity_provider_ad_guid_notenant",
            "provider_alias",
            "ad_object_guid",
            unique=True,
            postgresql_where=text("tenant_id IS NULL AND provider_alias IS NOT NULL AND ad_object_guid IS NOT NULL"),
            sqlite_where=text("tenant_id IS NULL AND provider_alias IS NOT NULL AND ad_object_guid IS NOT NULL"),
        ),
        Index(
            "uq_user_identity_tenant_ad_guid_noprovider",
            "tenant_id",
            "ad_object_guid",
            unique=True,
            postgresql_where=text("provider_alias IS NULL AND tenant_id IS NOT NULL AND ad_object_guid IS NOT NULL"),
            sqlite_where=text("provider_alias IS NULL AND tenant_id IS NOT NULL AND ad_object_guid IS NOT NULL"),
        ),
        Index(
            "uq_user_identity_issuer_ad_guid_noauth",
            "issuer",
            "ad_object_guid",
            unique=True,
            postgresql_where=text("provider_alias IS NULL AND tenant_id IS NULL AND issuer IS NOT NULL AND ad_object_guid IS NOT NULL"),
            sqlite_where=text("provider_alias IS NULL AND tenant_id IS NULL AND issuer IS NOT NULL AND ad_object_guid IS NOT NULL"),
        ),
        Index(
            "uq_user_identity_legacy_ad_guid_noauth",
            "ad_object_guid",
            unique=True,
            postgresql_where=text("provider_alias IS NULL AND tenant_id IS NULL AND issuer IS NULL AND ad_object_guid IS NOT NULL"),
            sqlite_where=text("provider_alias IS NULL AND tenant_id IS NULL AND issuer IS NULL AND ad_object_guid IS NOT NULL"),
        ),
    )
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    issuer: Mapped[str | None] = mapped_column(String(500))
    subject: Mapped[str | None] = mapped_column(String(180))
    provider_alias: Mapped[str | None] = mapped_column(String(120))
    tenant_id: Mapped[str | None] = mapped_column(String(180), index=True)
    external_id: Mapped[str | None] = mapped_column(String(180))
    ad_object_guid: Mapped[str | None] = mapped_column(String(36), index=True)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Group(DisplayMixin, TenantBase):
    __tablename__ = "groups"
    __table_args__ = (UniqueConstraint("name", name="uq_group_name"),)
    external_id: Mapped[str | None] = mapped_column(String(180), index=True)
    external_source: Mapped[str | None] = mapped_column(String(40), index=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_in_source: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class UserGroup(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "user_groups"
    __table_args__ = (UniqueConstraint("user_id", "group_id", name="uq_user_group"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=False, index=True)


class Role(DisplayMixin, TenantBase):
    __tablename__ = "application_access_roles"
    __table_args__ = (UniqueConstraint("name", name="uq_role_name"),)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    external_source: Mapped[str | None] = mapped_column(String(40))
    external_id: Mapped[str | None] = mapped_column(String(180), index=True)
    scope_access_mode: Mapped[str] = mapped_column(String(16), default="legacy", nullable=False)
    assignment_settings: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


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
    assignable: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true", nullable=False)


class UserRole(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "user_roles"
    __table_args__ = (UniqueConstraint("user_id", "role_id", name="uq_user_role"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("application_access_roles.id", ondelete="CASCADE"), nullable=False, index=True)
    assigned_by: Mapped[str] = mapped_column(String(180), nullable=False)
    is_immutable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    managed_by: Mapped[str] = mapped_column(String(24), default="Manual", nullable=False)
    provisioning_rule_id: Mapped[str | None] = mapped_column(String(36))
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at = synonym("valid_until")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(180))


class RolePermission(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "role_permissions"
    __table_args__ = (UniqueConstraint("role_id", "permission_id", name="uq_role_permission"),)
    role_id: Mapped[str] = mapped_column(ForeignKey("application_access_roles.id", ondelete="CASCADE"), nullable=False, index=True)
    permission_id: Mapped[str] = mapped_column(ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False)


class ScopeType(DisplayMixin, TenantBase):
    __tablename__ = "scope_types"
    __table_args__ = (UniqueConstraint("name", name="uq_scope_type_name"),)
    resolver_key: Mapped[str] = mapped_column(String(180), nullable=False)
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("scope_types.id", ondelete="SET NULL"))
    inherit_permissions: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    hierarchy_order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class Scope(DisplayMixin, TenantBase):
    __tablename__ = "scopes"
    __table_args__ = (UniqueConstraint("name", name="uq_scope_name"),)
    scope_type_id: Mapped[str | None] = mapped_column(ForeignKey("scope_types.id", ondelete="RESTRICT"))
    inherit_permissions: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class ScopeInstance(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "scope_instances"
    __table_args__ = (UniqueConstraint("scope_id", "value", name="uq_scope_instance"),)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(180), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(180))
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("scope_instances.id", ondelete="SET NULL"))
    inherit_from_parent: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class RoleScopeAssignment(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "user_role_assignments"
    __table_args__ = (UniqueConstraint("user_id", "role_id", "scope_instance_id", name="uq_role_scope_assignment"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("application_access_roles.id", ondelete="CASCADE"), nullable=False)
    scope_instance_id: Mapped[str] = mapped_column(ForeignKey("scope_instances.id", ondelete="CASCADE"), nullable=False, index=True)
    is_immutable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    managed_by: Mapped[str] = mapped_column(String(24), default="Manual", nullable=False)
    provisioning_rule_id: Mapped[str | None] = mapped_column(String(36))
    assigned_by: Mapped[str] = mapped_column(String(180), default="system", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at = synonym("valid_until")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(180))


class ProvisioningRule(DisplayMixin, TenantBase):
    __tablename__ = "external_role_mappings"
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False, index=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    identity_provider_alias: Mapped[str | None] = mapped_column(String(120), index=True)
    directory_group: Mapped[str | None] = mapped_column(String(240), index=True)
    attribute_key: Mapped[str | None] = mapped_column(String(180))
    attribute_operator: Mapped[str] = mapped_column(String(20), default="eq", nullable=False)
    attribute_value: Mapped[str | None] = mapped_column(String(500))
    role_id: Mapped[str | None] = mapped_column(ForeignKey("application_access_roles.id", ondelete="RESTRICT"), nullable=True, index=True)
    scope_instance_id: Mapped[str | None] = mapped_column(ForeignKey("scope_instances.id", ondelete="RESTRICT"), index=True)


class GroupRoleScopeAssignment(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "group_role_scope_assignments"
    __table_args__ = (UniqueConstraint("group_id", "role_id", "scope_instance_id", name="uq_group_role_scope_assignment"),)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("application_access_roles.id", ondelete="CASCADE"), nullable=False)
    scope_instance_id: Mapped[str] = mapped_column(ForeignKey("scope_instances.id", ondelete="CASCADE"), nullable=False, index=True)
    assigned_by: Mapped[str] = mapped_column(String(180), default="system", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at = synonym("valid_until")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(180))


class ResourceScopeAction(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "resource_scope_actions"
    __table_args__ = (UniqueConstraint("resource_action_id", "scope_id", name="uq_resource_scope_action"),)
    resource_action_id: Mapped[str] = mapped_column(ForeignKey("resource_actions.id", ondelete="CASCADE"), nullable=False)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False)


class RoleScope(IdMixin, TimestampMixin, TenantBase):
    """Optional scope-wise allowlist for a custom role (empty = unrestricted, preserving current flow)."""

    __tablename__ = "role_scopes"
    __table_args__ = (UniqueConstraint("role_id", "scope_id", name="uq_role_scope"),)
    role_id: Mapped[str] = mapped_column(ForeignKey("application_access_roles.id", ondelete="CASCADE"), nullable=False, index=True)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False, index=True)


class GroupRoleMapping(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "group_role_mappings"
    __table_args__ = (UniqueConstraint("group_id", "role_id", name="uq_group_role_mapping"),)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("application_access_roles.id", ondelete="CASCADE"), nullable=False)
    assigned_by: Mapped[str] = mapped_column(String(180), default="system", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at = synonym("valid_until")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(180))


class Policy(DisplayMixin, TenantBase):
    __tablename__ = "policies"
    effect: Mapped[str] = mapped_column(String(10), default="Deny", nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    unconditional: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    allow_without_role: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    resource_id: Mapped[str | None] = mapped_column(ForeignKey("resources.id", ondelete="CASCADE"))
    action_id: Mapped[str | None] = mapped_column(ForeignKey("actions.id", ondelete="CASCADE"))
    role_id: Mapped[str | None] = mapped_column(ForeignKey("application_access_roles.id", ondelete="CASCADE"))
    group_id: Mapped[str | None] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"))
    scope_id: Mapped[str | None] = mapped_column(ForeignKey("scopes.id", ondelete="RESTRICT"))
    scope_instance_id: Mapped[str | None] = mapped_column(ForeignKey("scope_instances.id", ondelete="RESTRICT"))
    subject_id: Mapped[str | None] = mapped_column(String(180))
    tenant_key: Mapped[str | None] = mapped_column(String(120), index=True)
    oauth_scopes: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    external_capabilities: Mapped[list] = mapped_column(JSON, default=list, nullable=False)


class RolePolicy(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "role_policies"
    __table_args__ = (UniqueConstraint("role_id", "policy_id", name="uq_role_policy"),)
    role_id: Mapped[str] = mapped_column(ForeignKey("application_access_roles.id", ondelete="CASCADE"), nullable=False, index=True)
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id", ondelete="CASCADE"), nullable=False, index=True)
    attached_by: Mapped[str] = mapped_column(String(180), default="system", nullable=False)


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
    source: Mapped[str] = mapped_column(String(32), default="manual", nullable=False, index=True)
    source_ref: Mapped[str | None] = mapped_column(String(240))
    service_name: Mapped[str | None] = mapped_column(String(180))
    sync_status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False, index=True)
    fingerprint: Mapped[str | None] = mapped_column(String(64))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class DiscoverySyncRun(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "discovery_sync_runs"
    source: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    deprecated_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unchanged_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    actor: Mapped[str] = mapped_column(String(180), default="system", nullable=False)
    errors: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class AuthzDiscoveryRun(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "authz_discovery_runs"
    connector: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    source_ref: Mapped[str] = mapped_column(String(240), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="PendingReview", nullable=False)
    total_items: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    new_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    conflict_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unsupported_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    imported_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    actor: Mapped[str] = mapped_column(String(180), default="system", nullable=False)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    errors: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class AuthzDiscoveryItem(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "authz_discovery_items"
    run_id: Mapped[str] = mapped_column(ForeignKey("authz_discovery_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    item_kind: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    external_id: Mapped[str] = mapped_column(String(240), default="", nullable=False)
    name: Mapped[str] = mapped_column(String(240), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="New", nullable=False)
    review_action: Mapped[str] = mapped_column(String(30), default="Pending", nullable=False)
    warning: Mapped[str | None] = mapped_column(Text)


class DirectoryConnection(DisplayMixin, TenantBase):
    __tablename__ = "directory_connections"
    provider_alias: Mapped[str] = mapped_column(String(120), nullable=False)
    encrypted_secret: Mapped[str | None] = mapped_column(Text)


class SyncRun(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "sync_runs"
    connection_id: Mapped[str] = mapped_column(ForeignKey("directory_connections.id", ondelete="CASCADE"), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    sync_mode: Mapped[str] = mapped_column(String(24), default="full", nullable=False)
    imported: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    disabled_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    deleted_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cursor: Mapped[str | None] = mapped_column(String(240))
    errors: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class AuditEvent(IdMixin, TenantBase):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_time_actor", "time", "actor"),)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor: Mapped[str] = mapped_column(String(180), nullable=False)
    subject: Mapped[str | None] = mapped_column(String(180), index=True)
    tenant_key: Mapped[str | None] = mapped_column(String(120), index=True)
    policy_id: Mapped[str | None] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(500), nullable=False)
    target: Mapped[str] = mapped_column(String(500), nullable=False)
    result: Mapped[str] = mapped_column(String(24), nullable=False)
    source: Mapped[str] = mapped_column(String(180), nullable=False)
    category: Mapped[str] = mapped_column(String(40), default="General", nullable=False, index=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class AuthorizationDecision(IdMixin, TenantBase):
    __tablename__ = "authorization_decisions"
    __table_args__ = (Index("ix_decision_time_result", "time", "decision"),)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor: Mapped[str | None] = mapped_column(String(180))
    subject: Mapped[str] = mapped_column(String(180), nullable=False, index=True)
    tenant_key: Mapped[str | None] = mapped_column(String(120), index=True)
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
    enforcement_mode: Mapped[str] = mapped_column(String(24), default="Enforced", nullable=False)


class ExternalConnectorScope(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "external_connector_scopes"
    __table_args__ = (UniqueConstraint("connector", "scope_key", name="uq_connector_scope_key"),)
    connector: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scope_key: Mapped[str] = mapped_column(String(180), nullable=False)
    display_name: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    action_type: Mapped[str] = mapped_column(String(32), default="read", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)


class ExternalAccessGrant(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "external_access_grants"
    __table_args__ = (Index("ix_ext_grant_lookup", "connector", "principal_type", "principal_id"),)
    tenant_key: Mapped[str | None] = mapped_column(String(120), index=True)
    connector: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    principal_type: Mapped[str] = mapped_column(String(32), nullable=False)
    principal_id: Mapped[str] = mapped_column(String(180), nullable=False)
    scope_key: Mapped[str] = mapped_column(String(180), nullable=False)
    resource_boundary: Mapped[str] = mapped_column(String(500), default="*", nullable=False)
    oauth_scopes: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    effect: Mapped[str] = mapped_column(String(10), default="Allow", nullable=False)
    max_ttl_seconds: Mapped[int] = mapped_column(Integer, default=900, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)
    granted_by: Mapped[str] = mapped_column(String(180), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(180))
    revoked_reason: Mapped[str | None] = mapped_column(Text)


class ServiceAccount(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "service_accounts"
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    client_id: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    client_secret_prefix: Mapped[str | None] = mapped_column(String(24))
    client_secret_hash: Mapped[str | None] = mapped_column(String(128))
    tenant_key: Mapped[str | None] = mapped_column(String(120), index=True)
    workload_issuer: Mapped[str | None] = mapped_column(String(500))
    workload_subject: Mapped[str | None] = mapped_column(String(240))
    allowed_audiences: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    oauth_scopes: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Active", nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(180), default="system", nullable=False)


class RevokedToken(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "revoked_tokens"
    jti: Mapped[str] = mapped_column(String(180), unique=True, nullable=False, index=True)
    subject: Mapped[str] = mapped_column(String(180), default="", nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    revoked_by: Mapped[str] = mapped_column(String(180), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LifecycleWebhook(IdMixin, TimestampMixin, TenantBase):
    __tablename__ = "lifecycle_webhooks"
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    events: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    encrypted_secret: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_status: Mapped[str | None] = mapped_column(String(24))
    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_message: Mapped[str | None] = mapped_column(Text)


class LifecycleOutbox(IdMixin, TimestampMixin, TenantBase):
    """Durable PostgreSQL-backed outbox for external IdP and webhook lifecycle operations."""
    __tablename__ = "lifecycle_outbox"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_lifecycle_outbox_idempotency"),
        Index("ix_lifecycle_outbox_status_next", "status", "next_retry_at"),
    )
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    target_system: Mapped[str] = mapped_column(String(60), nullable=False)
    target_ref: Mapped[str] = mapped_column(String(240), default="", nullable=False)
    payload_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(180), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_attempts: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    next_retry_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditArchive(IdMixin, TimestampMixin, TenantBase):
    """Tracks controlled archival of append-only audit records past the 12-month retention period."""
    __tablename__ = "audit_archives"
    __table_args__ = (UniqueConstraint("window_key", name="uq_audit_archives_window_key"),)
    window_key: Mapped[str | None] = mapped_column(String(180), index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_location: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    archived_by: Mapped[str] = mapped_column(String(180), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="Archived", nullable=False)


class AuthzRevision(TenantBase):
    """Single-row monotonic authorization revision updated transactionally on every permission-affecting write."""
    __tablename__ = "authz_revisions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default="current")
    revision: Mapped[int] = mapped_column(BigInteger, nullable=False, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


def _reject_tenant_audit_mutation(mapper, connection, target) -> None:
    raise RuntimeError("Audit records are append-only and cannot be modified or deleted")


event.listen(AuditEvent, "before_update", _reject_tenant_audit_mutation)
event.listen(AuditEvent, "before_delete", _reject_tenant_audit_mutation)
