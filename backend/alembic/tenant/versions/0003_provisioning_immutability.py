"""First-time user provisioning rules and immutable role-scope assignments.

Revision ID: tenant_0003
Revises: tenant_0002
"""
from alembic import op
import sqlalchemy as sa
from app.core.db import TenantBase
from app.models import tenant  # noqa: F401


revision = "tenant_0003"
down_revision = "tenant_0002"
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

    # Create provisioning_rules table safely without touching existing tables.
    TenantBase.metadata.create_all(bind=bind, checkfirst=True)

    # User provisioning & revocation columns
    _add_column_if_missing(inspector, "users", sa.Column("provisioned_at", sa.DateTime(timezone=True), nullable=True))
    _add_column_if_missing(inspector, "users", sa.Column("provisioned_by_rule_id", sa.String(36), nullable=True))
    _add_column_if_missing(inspector, "users", sa.Column("access_revoked", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_column_if_missing(inspector, "users", sa.Column("revoked_reason", sa.Text(), nullable=True))
    _add_column_if_missing(inspector, "users", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))

    # Assignment immutability columns
    for table in ("user_roles", "role_scope_assignments"):
        _add_column_if_missing(inspector, table, sa.Column("is_immutable", sa.Boolean(), nullable=False, server_default=sa.false()))
        _add_column_if_missing(inspector, table, sa.Column("managed_by", sa.String(24), nullable=False, server_default="Manual"))
        _add_column_if_missing(inspector, table, sa.Column("provisioning_rule_id", sa.String(36), nullable=True))


def downgrade():
    # Intentionally conservative: preserve provisioning & immutability audit data.
    pass
