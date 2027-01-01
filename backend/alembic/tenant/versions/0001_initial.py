"""Initial per-application RBAC schema (frozen, ORM-independent).

Revision ID: tenant_0001
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "tenant_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "actions" not in existing:
        op.create_table(
            "actions",
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("name", name="uq_action_name"),
        )
        op.create_index("ix_actions_name", "actions", ["name"], unique=False)
        op.create_index("ix_actions_status", "actions", ["status"], unique=False)
    if "audit_events" not in existing:
        op.create_table(
            "audit_events",
            sa.Column("time", sa.DateTime(timezone=True), nullable=False),
            sa.Column("actor", sa.String(180), nullable=False),
            sa.Column("action", sa.String(180), nullable=False),
            sa.Column("target", sa.String(180), nullable=False),
            sa.Column("result", sa.String(24), nullable=False),
            sa.Column("source", sa.String(180), nullable=False),
            sa.Column("metadata_json", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
        )
        op.create_index("ix_audit_time_actor", "audit_events", ["time", "actor"], unique=False)
    if "authorization_decisions" not in existing:
        op.create_table(
            "authorization_decisions",
            sa.Column("time", sa.DateTime(timezone=True), nullable=False),
            sa.Column("subject", sa.String(180), nullable=False),
            sa.Column("resource", sa.String(180), nullable=False),
            sa.Column("action", sa.String(180), nullable=False),
            sa.Column("scope", sa.String(180), nullable=True),
            sa.Column("decision", sa.String(10), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("policy_id", sa.String(36), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
        )
        op.create_index("ix_decision_time_result", "authorization_decisions", ["time", "decision"], unique=False)
        op.create_index("ix_authorization_decisions_subject", "authorization_decisions", ["subject"], unique=False)
    if "directory_connections" not in existing:
        op.create_table(
            "directory_connections",
            sa.Column("provider_alias", sa.String(120), nullable=False),
            sa.Column("encrypted_secret", sa.Text(), nullable=True),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_directory_connections_name", "directory_connections", ["name"], unique=False)
        op.create_index("ix_directory_connections_status", "directory_connections", ["status"], unique=False)
    if "groups" not in existing:
        op.create_table(
            "groups",
            sa.Column("external_id", sa.String(180), nullable=True),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("name", name="uq_group_name"),
        )
        op.create_index("ix_groups_external_id", "groups", ["external_id"], unique=False)
        op.create_index("ix_groups_status", "groups", ["status"], unique=False)
        op.create_index("ix_groups_name", "groups", ["name"], unique=False)
    if "resources" not in existing:
        op.create_table(
            "resources",
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("name", name="uq_resource_name"),
        )
        op.create_index("ix_resources_status", "resources", ["status"], unique=False)
        op.create_index("ix_resources_name", "resources", ["name"], unique=False)
    if "roles" not in existing:
        op.create_table(
            "roles",
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("name", name="uq_role_name"),
        )
        op.create_index("ix_roles_status", "roles", ["status"], unique=False)
        op.create_index("ix_roles_name", "roles", ["name"], unique=False)
    if "scope_types" not in existing:
        op.create_table(
            "scope_types",
            sa.Column("resolver_key", sa.String(180), nullable=False),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("name", name="uq_scope_type_name"),
        )
        op.create_index("ix_scope_types_status", "scope_types", ["status"], unique=False)
        op.create_index("ix_scope_types_name", "scope_types", ["name"], unique=False)
    if "users" not in existing:
        op.create_table(
            "users",
            sa.Column("subject", sa.String(180), nullable=False, unique=True),
            sa.Column("email", sa.String(320), nullable=True),
            sa.Column("provider_id", sa.String(36), nullable=True),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_users_email", "users", ["email"], unique=False)
        op.create_index("ix_users_status", "users", ["status"], unique=False)
        op.create_index("ix_users_name", "users", ["name"], unique=False)
    if "group_role_mappings" not in existing:
        op.create_table(
            "group_role_mappings",
            sa.Column("group_id", sa.String(36), sa.ForeignKey("groups.id", ondelete="CASCADE"), nullable=False),
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("group_id", "role_id", name="uq_group_role_mapping"),
        )
        op.create_index("ix_group_role_mappings_group_id", "group_role_mappings", ["group_id"], unique=False)
    if "resource_actions" not in existing:
        op.create_table(
            "resource_actions",
            sa.Column("resource_id", sa.String(36), sa.ForeignKey("resources.id", ondelete="CASCADE"), nullable=False),
            sa.Column("action_id", sa.String(36), sa.ForeignKey("actions.id", ondelete="CASCADE"), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("resource_id", "action_id", name="uq_resource_action"),
        )
        op.create_index("ix_resource_actions_resource_id", "resource_actions", ["resource_id"], unique=False)
    if "scopes" not in existing:
        op.create_table(
            "scopes",
            sa.Column("scope_type_id", sa.String(36), sa.ForeignKey("scope_types.id", ondelete="RESTRICT"), nullable=True),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("name", name="uq_scope_name"),
        )
        op.create_index("ix_scopes_status", "scopes", ["status"], unique=False)
        op.create_index("ix_scopes_name", "scopes", ["name"], unique=False)
    if "sync_runs" not in existing:
        op.create_table(
            "sync_runs",
            sa.Column("connection_id", sa.String(36), sa.ForeignKey("directory_connections.id", ondelete="CASCADE"), nullable=False),
            sa.Column("status", sa.String(30), nullable=False),
            sa.Column("imported", sa.Integer(), nullable=False),
            sa.Column("errors", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "user_groups" not in existing:
        op.create_table(
            "user_groups",
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("group_id", sa.String(36), sa.ForeignKey("groups.id", ondelete="CASCADE"), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("user_id", "group_id", name="uq_user_group"),
        )
        op.create_index("ix_user_groups_group_id", "user_groups", ["group_id"], unique=False)
        op.create_index("ix_user_groups_user_id", "user_groups", ["user_id"], unique=False)
    if "user_roles" not in existing:
        op.create_table(
            "user_roles",
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
            sa.Column("assigned_by", sa.String(180), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("user_id", "role_id", name="uq_user_role"),
        )
        op.create_index("ix_user_roles_role_id", "user_roles", ["role_id"], unique=False)
        op.create_index("ix_user_roles_user_id", "user_roles", ["user_id"], unique=False)
    if "permissions" not in existing:
        op.create_table(
            "permissions",
            sa.Column("resource_action_id", sa.String(36), sa.ForeignKey("resource_actions.id", ondelete="CASCADE"), nullable=True, unique=True),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("name", name="uq_permission_name"),
        )
        op.create_index("ix_permissions_status", "permissions", ["status"], unique=False)
        op.create_index("ix_permissions_name", "permissions", ["name"], unique=False)
    if "resource_endpoints" not in existing:
        op.create_table(
            "resource_endpoints",
            sa.Column("method", sa.String(10), nullable=False),
            sa.Column("path", sa.String(500), nullable=False),
            sa.Column("operation", sa.String(180), nullable=False),
            sa.Column("resource_action_id", sa.String(36), sa.ForeignKey("resource_actions.id", ondelete="SET NULL"), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("method", "path", name="uq_endpoint_method_path"),
        )
        op.create_index("ix_endpoint_resource_action", "resource_endpoints", ["resource_action_id"], unique=False)
    if "resource_scope_actions" not in existing:
        op.create_table(
            "resource_scope_actions",
            sa.Column("resource_action_id", sa.String(36), sa.ForeignKey("resource_actions.id", ondelete="CASCADE"), nullable=False),
            sa.Column("scope_id", sa.String(36), sa.ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("resource_action_id", "scope_id", name="uq_resource_scope_action"),
        )
    if "scope_instances" not in existing:
        op.create_table(
            "scope_instances",
            sa.Column("scope_id", sa.String(36), sa.ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False),
            sa.Column("value", sa.String(180), nullable=False),
            sa.Column("parent_id", sa.String(36), sa.ForeignKey("scope_instances.id", ondelete="SET NULL"), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("scope_id", "value", name="uq_scope_instance"),
        )
        op.create_index("ix_scope_instances_scope_id", "scope_instances", ["scope_id"], unique=False)
    if "policies" not in existing:
        op.create_table(
            "policies",
            sa.Column("effect", sa.String(10), nullable=False),
            sa.Column("priority", sa.Integer(), nullable=False),
            sa.Column("resource_id", sa.String(36), sa.ForeignKey("resources.id", ondelete="CASCADE"), nullable=True),
            sa.Column("action_id", sa.String(36), sa.ForeignKey("actions.id", ondelete="CASCADE"), nullable=True),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_policies_name", "policies", ["name"], unique=False)
        op.create_index("ix_policies_status", "policies", ["status"], unique=False)
    if "role_permissions" not in existing:
        op.create_table(
            "role_permissions",
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
            sa.Column("permission_id", sa.String(36), sa.ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("role_id", "permission_id", name="uq_role_permission"),
        )
        op.create_index("ix_role_permissions_role_id", "role_permissions", ["role_id"], unique=False)
    if "role_scope_assignments" not in existing:
        op.create_table(
            "role_scope_assignments",
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
            sa.Column("scope_instance_id", sa.String(36), sa.ForeignKey("scope_instances.id", ondelete="CASCADE"), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("user_id", "role_id", "scope_instance_id", name="uq_role_scope_assignment"),
        )
        op.create_index("ix_role_scope_assignments_scope_instance_id", "role_scope_assignments", ["scope_instance_id"], unique=False)
        op.create_index("ix_role_scope_assignments_user_id", "role_scope_assignments", ["user_id"], unique=False)
    if "policy_conditions" not in existing:
        op.create_table(
            "policy_conditions",
            sa.Column("policy_id", sa.String(36), sa.ForeignKey("policies.id", ondelete="CASCADE"), nullable=False),
            sa.Column("attribute", sa.String(180), nullable=False),
            sa.Column("operator", sa.String(20), nullable=False),
            sa.Column("expected_value", sa.String(500), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_policy_conditions_policy_id", "policy_conditions", ["policy_id"], unique=False)
    if "role_policies" not in existing:
        op.create_table(
            "role_policies",
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
            sa.Column("policy_id", sa.String(36), sa.ForeignKey("policies.id", ondelete="CASCADE"), nullable=False),
            sa.Column("attached_by", sa.String(180), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("role_id", "policy_id", name="uq_role_policy"),
        )
        op.create_index("ix_role_policies_policy_id", "role_policies", ["policy_id"], unique=False)
        op.create_index("ix_role_policies_role_id", "role_policies", ["role_id"], unique=False)


def downgrade():
    pass
