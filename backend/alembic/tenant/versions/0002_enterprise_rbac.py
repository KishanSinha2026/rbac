"""Enterprise RBAC, hierarchy, policy, discovery, and audit extensions.

Revision ID: tenant_0002
Revises: tenant_0001
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0002"
down_revision = "tenant_0001"
branch_labels = None
depends_on = None


def _add_column_if_missing(inspector, table_name: str, column: sa.Column) -> None:
    if table_name not in inspector.get_table_names():
        return
    existing = {col["name"] for col in inspector.get_columns(table_name)}
    if column.name not in existing:
        op.add_column(table_name, column)


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # Create newly introduced RBAC tables (group_role_scope_assignments, discovery_sync_runs,
    # authz_discovery_runs, authz_discovery_items) safely without touching existing tables.
    existing = set(inspector.get_table_names())
    if "authz_discovery_runs" not in existing:
        op.create_table(
            "authz_discovery_runs",
            sa.Column("connector", sa.String(40), nullable=False),
            sa.Column("source_ref", sa.String(240), nullable=False),
            sa.Column("status", sa.String(30), nullable=False),
            sa.Column("total_items", sa.Integer(), nullable=False),
            sa.Column("new_count", sa.Integer(), nullable=False),
            sa.Column("conflict_count", sa.Integer(), nullable=False),
            sa.Column("unsupported_count", sa.Integer(), nullable=False),
            sa.Column("imported_count", sa.Integer(), nullable=False),
            sa.Column("actor", sa.String(180), nullable=False),
            sa.Column("applied_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("errors", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_authz_discovery_runs_connector", "authz_discovery_runs", ["connector"], unique=False)
    if "discovery_sync_runs" not in existing:
        op.create_table(
            "discovery_sync_runs",
            sa.Column("source", sa.String(40), nullable=False),
            sa.Column("status", sa.String(30), nullable=False),
            sa.Column("discovered", sa.Integer(), nullable=False),
            sa.Column("created_count", sa.Integer(), nullable=False),
            sa.Column("updated_count", sa.Integer(), nullable=False),
            sa.Column("deprecated_count", sa.Integer(), nullable=False),
            sa.Column("unchanged_count", sa.Integer(), nullable=False),
            sa.Column("duration_ms", sa.Integer(), nullable=False),
            sa.Column("actor", sa.String(180), nullable=False),
            sa.Column("errors", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_discovery_sync_runs_source", "discovery_sync_runs", ["source"], unique=False)
    if "authz_discovery_items" not in existing:
        op.create_table(
            "authz_discovery_items",
            sa.Column("run_id", sa.String(36), sa.ForeignKey("authz_discovery_runs.id", ondelete="CASCADE"), nullable=False),
            sa.Column("item_kind", sa.String(32), nullable=False),
            sa.Column("external_id", sa.String(240), nullable=False),
            sa.Column("name", sa.String(240), nullable=False),
            sa.Column("payload", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(30), nullable=False),
            sa.Column("review_action", sa.String(30), nullable=False),
            sa.Column("warning", sa.Text(), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_authz_discovery_items_item_kind", "authz_discovery_items", ["item_kind"], unique=False)
        op.create_index("ix_authz_discovery_items_run_id", "authz_discovery_items", ["run_id"], unique=False)
    if "group_role_scope_assignments" not in existing:
        op.create_table(
            "group_role_scope_assignments",
            sa.Column("group_id", sa.String(36), sa.ForeignKey("groups.id", ondelete="CASCADE"), nullable=False),
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
            sa.Column("scope_instance_id", sa.String(36), sa.ForeignKey("scope_instances.id", ondelete="CASCADE"), nullable=False),
            sa.Column("assigned_by", sa.String(180), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_by", sa.String(180), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("group_id", "role_id", "scope_instance_id", name="uq_group_role_scope_assignment"),
        )
        op.create_index("ix_group_role_scope_assignments_group_id", "group_role_scope_assignments", ["group_id"], unique=False)
        op.create_index("ix_group_role_scope_assignments_scope_instance_id", "group_role_scope_assignments", ["scope_instance_id"], unique=False)

    # Users / Groups / Roles metadata & reconciliation
    for table in ("users", "groups"):
        _add_column_if_missing(inspector, table, sa.Column("external_source", sa.String(40), nullable=True))
        _add_column_if_missing(inspector, table, sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True))
        _add_column_if_missing(inspector, table, sa.Column("deleted_in_source", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_column_if_missing(inspector, "groups", sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()))

    _add_column_if_missing(inspector, "roles", sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_column_if_missing(inspector, "roles", sa.Column("external_source", sa.String(40), nullable=True))
    _add_column_if_missing(inspector, "roles", sa.Column("external_id", sa.String(180), nullable=True))

    # Scope hierarchy & inheritance
    _add_column_if_missing(inspector, "scope_types", sa.Column("parent_id", sa.String(36), nullable=True))
    _add_column_if_missing(inspector, "scope_types", sa.Column("inherit_permissions", sa.Boolean(), nullable=False, server_default=sa.true()))
    _add_column_if_missing(inspector, "scope_types", sa.Column("hierarchy_order", sa.Integer(), nullable=False, server_default="0"))
    _add_column_if_missing(inspector, "scopes", sa.Column("inherit_permissions", sa.Boolean(), nullable=False, server_default=sa.true()))
    _add_column_if_missing(inspector, "scope_instances", sa.Column("display_name", sa.String(180), nullable=True))
    _add_column_if_missing(inspector, "scope_instances", sa.Column("inherit_from_parent", sa.Boolean(), nullable=False, server_default=sa.true()))
    _add_column_if_missing(inspector, "scope_instances", sa.Column("metadata_json", sa.JSON(), nullable=False, server_default="{}"))

    # Enhanced Policy fields
    _add_column_if_missing(inspector, "policies", sa.Column("unconditional", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_column_if_missing(inspector, "policies", sa.Column("allow_without_role", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_column_if_missing(inspector, "policies", sa.Column("role_id", sa.String(36), nullable=True))
    _add_column_if_missing(inspector, "policies", sa.Column("group_id", sa.String(36), nullable=True))
    _add_column_if_missing(inspector, "policies", sa.Column("scope_id", sa.String(36), nullable=True))
    _add_column_if_missing(inspector, "policies", sa.Column("scope_instance_id", sa.String(36), nullable=True))
    _add_column_if_missing(inspector, "policies", sa.Column("subject_id", sa.String(180), nullable=True))

    # Hybrid Resource Discovery fields
    _add_column_if_missing(inspector, "resource_endpoints", sa.Column("source", sa.String(32), nullable=False, server_default="manual"))
    _add_column_if_missing(inspector, "resource_endpoints", sa.Column("source_ref", sa.String(240), nullable=True))
    _add_column_if_missing(inspector, "resource_endpoints", sa.Column("service_name", sa.String(180), nullable=True))
    _add_column_if_missing(inspector, "resource_endpoints", sa.Column("sync_status", sa.String(24), nullable=False, server_default="Active"))
    _add_column_if_missing(inspector, "resource_endpoints", sa.Column("fingerprint", sa.String(64), nullable=True))
    _add_column_if_missing(inspector, "resource_endpoints", sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True))
    _add_column_if_missing(inspector, "resource_endpoints", sa.Column("metadata_json", sa.JSON(), nullable=False, server_default="{}"))

    # Enhanced Directory Sync metrics
    _add_column_if_missing(inspector, "sync_runs", sa.Column("sync_mode", sa.String(24), nullable=False, server_default="full"))
    _add_column_if_missing(inspector, "sync_runs", sa.Column("created_count", sa.Integer(), nullable=False, server_default="0"))
    _add_column_if_missing(inspector, "sync_runs", sa.Column("updated_count", sa.Integer(), nullable=False, server_default="0"))
    _add_column_if_missing(inspector, "sync_runs", sa.Column("disabled_count", sa.Integer(), nullable=False, server_default="0"))
    _add_column_if_missing(inspector, "sync_runs", sa.Column("deleted_count", sa.Integer(), nullable=False, server_default="0"))
    _add_column_if_missing(inspector, "sync_runs", sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"))
    _add_column_if_missing(inspector, "sync_runs", sa.Column("cursor", sa.String(240), nullable=True))

    # Audit & Decision telemetry
    _add_column_if_missing(inspector, "audit_events", sa.Column("category", sa.String(40), nullable=False, server_default="General"))
    _add_column_if_missing(inspector, "audit_events", sa.Column("duration_ms", sa.Integer(), nullable=True))
    _add_column_if_missing(inspector, "audit_events", sa.Column("ip_address", sa.String(64), nullable=True))

    _add_column_if_missing(inspector, "authorization_decisions", sa.Column("method", sa.String(10), nullable=True))
    _add_column_if_missing(inspector, "authorization_decisions", sa.Column("path", sa.String(500), nullable=True))
    _add_column_if_missing(inspector, "authorization_decisions", sa.Column("duration_ms", sa.Integer(), nullable=True))
    _add_column_if_missing(inspector, "authorization_decisions", sa.Column("cache_hit", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_column_if_missing(inspector, "authorization_decisions", sa.Column("enforcement_mode", sa.String(24), nullable=False, server_default="Enforced"))


def downgrade():
    # Intentionally conservative: preserve RBAC data on downgrade.
    pass
