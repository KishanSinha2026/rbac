"""Application encrypted credentials, Vault access, and RBAC access key.

Revision ID: central_0003
Revises: central_0002
"""
from alembic import op
import sqlalchemy as sa


revision = "central_0003"
down_revision = "central_0002"
branch_labels = None
depends_on = None


def _add_column_if_missing(inspector, table_name: str, column: sa.Column) -> None:
    if table_name not in inspector.get_table_names():
        return
    existing = {col["name"] for col in inspector.get_columns(table_name)}
    if column.name not in existing:
        op.add_column(table_name, column)


def upgrade():
    inspector = sa.inspect(op.get_bind())
    _add_column_if_missing(inspector, "applications", sa.Column("auth_method", sa.String(40), nullable=False, server_default="None"))
    _add_column_if_missing(inspector, "applications", sa.Column("encrypted_credentials", sa.Text(), nullable=True))
    _add_column_if_missing(inspector, "applications", sa.Column("vault_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_column_if_missing(inspector, "applications", sa.Column("vault_config", sa.JSON(), nullable=False, server_default="{}"))
    _add_column_if_missing(inspector, "applications", sa.Column("encrypted_vault_secret", sa.Text(), nullable=True))
    _add_column_if_missing(inspector, "applications", sa.Column("access_key_prefix", sa.String(24), nullable=True))
    _add_column_if_missing(inspector, "applications", sa.Column("access_key_hash", sa.String(128), nullable=True))
    _add_column_if_missing(inspector, "applications", sa.Column("access_key_created_at", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    # Intentionally conservative: preserve encrypted credential columns on downgrade.
    pass
