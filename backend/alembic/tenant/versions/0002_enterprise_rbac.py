"""Enterprise RBAC, hierarchy, policy, discovery, and audit extensions.

Revision ID: tenant_0002
Revises: tenant_0001
"""
from alembic import op
import sqlalchemy as sa
from app.core.db import TenantBase
from app.models import tenant  # noqa: F401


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
    TenantBase.metadata.create_all(bind=bind, checkfirst=True)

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
