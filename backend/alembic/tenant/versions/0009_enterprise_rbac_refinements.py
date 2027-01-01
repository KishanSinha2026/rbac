"""Enterprise RBAC refinements: role scope_access_mode, assignment_settings, and assignment lifecycle columns.

Revision ID: tenant_0009
Revises: tenant_0008
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0009"
down_revision = "tenant_0008"
branch_labels = None
depends_on = None


def _add_column_if_missing(inspector, table_name: str, column: sa.Column) -> None:
    if not inspector.has_table(table_name):
        return
    existing = {col["name"] for col in inspector.get_columns(table_name)}
    if column.name not in existing:
        op.add_column(table_name, column)


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # Role-level explicit scope access mode ('global' | 'scoped' | 'none' | 'legacy') and assignment settings JSON
    _add_column_if_missing(inspector, "roles", sa.Column("scope_access_mode", sa.String(16), nullable=False, server_default="legacy"))
    _add_column_if_missing(inspector, "roles", sa.Column("assignment_settings", sa.JSON(), nullable=False, server_default="{}"))

    # Assignment lifecycle metadata: status, optional expiration, soft revocation, and assigner tracking
    _add_column_if_missing(inspector, "user_roles", sa.Column("status", sa.String(24), nullable=False, server_default="Active"))
    _add_column_if_missing(inspector, "user_roles", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
    _add_column_if_missing(inspector, "user_roles", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
    _add_column_if_missing(inspector, "user_roles", sa.Column("revoked_by", sa.String(180), nullable=True))

    for tbl in ("role_scope_assignments", "group_role_mappings", "group_role_scope_assignments"):
        _add_column_if_missing(inspector, tbl, sa.Column("assigned_by", sa.String(180), nullable=False, server_default="system"))
        _add_column_if_missing(inspector, tbl, sa.Column("status", sa.String(24), nullable=False, server_default="Active"))
        _add_column_if_missing(inspector, tbl, sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
        _add_column_if_missing(inspector, tbl, sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
        _add_column_if_missing(inspector, tbl, sa.Column("revoked_by", sa.String(180), nullable=True))


def downgrade():
    # Backward-compatible migration: preserve role configuration and assignment audit history.
    pass
