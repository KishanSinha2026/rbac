"""Enterprise single-application schema extensions.

Revision ID: central_0002
Revises: central_0001
"""
from alembic import op
import sqlalchemy as sa
from app.core.db import CentralBase
from app.models import central  # noqa: F401


revision = "central_0002"
down_revision = "central_0001"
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

    # Create any newly added central tables safely without touching existing tables.
    CentralBase.metadata.create_all(bind=bind, checkfirst=True)

    # Application singleton & validation fields
    _add_column_if_missing(inspector, "applications", sa.Column("is_primary", sa.Boolean(), nullable=False, server_default=sa.true()))
    _add_column_if_missing(inspector, "applications", sa.Column("enforcement_mode", sa.String(24), nullable=False, server_default="Disabled"))
    _add_column_if_missing(inspector, "applications", sa.Column("last_validated_at", sa.DateTime(timezone=True), nullable=True))
    _add_column_if_missing(inspector, "applications", sa.Column("last_validation_status", sa.String(24), nullable=True))
    _add_column_if_missing(inspector, "applications", sa.Column("last_validation_message", sa.Text(), nullable=True))

    # Identity provider enterprise fields
    _add_column_if_missing(inspector, "identity_providers", sa.Column("protocol", sa.String(32), nullable=False, server_default="OIDC"))
    _add_column_if_missing(inspector, "identity_providers", sa.Column("deployment_mode", sa.String(24), nullable=False, server_default="local"))
    _add_column_if_missing(inspector, "identity_providers", sa.Column("is_primary", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_column_if_missing(inspector, "identity_providers", sa.Column("encrypted_bind_password", sa.Text(), nullable=True))
    _add_column_if_missing(inspector, "identity_providers", sa.Column("encrypted_api_token", sa.Text(), nullable=True))
    _add_column_if_missing(inspector, "identity_providers", sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True))
    _add_column_if_missing(inspector, "identity_providers", sa.Column("last_test_status", sa.String(24), nullable=True))
    _add_column_if_missing(inspector, "identity_providers", sa.Column("last_test_message", sa.Text(), nullable=True))


def downgrade():
    # Intentionally conservative: preserve enterprise data on downgrade.
    pass
