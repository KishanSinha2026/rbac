"""Enterprise single-application schema extensions.

Revision ID: central_0002
Revises: central_0001
"""
from alembic import op
import sqlalchemy as sa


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
    existing = set(inspector.get_table_names())
    if "auth_security_policies" not in existing:
        op.create_table(
            "auth_security_policies",
            sa.Column("key", sa.String(80), nullable=False, unique=True),
            sa.Column("deployment_mode", sa.String(24), nullable=False),
            sa.Column("ad_managed", sa.Boolean(), nullable=False),
            sa.Column("policy_json", sa.JSON(), nullable=False),
            sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_sync_status", sa.String(24), nullable=True),
            sa.Column("last_sync_message", sa.Text(), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "gateway_connector_configs" not in existing:
        op.create_table(
            "gateway_connector_configs",
            sa.Column("connector_type", sa.String(40), nullable=False, unique=True),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("base_url", sa.String(500), nullable=False),
            sa.Column("encrypted_api_key", sa.Text(), nullable=True),
            sa.Column("verify_tls", sa.Boolean(), nullable=False),
            sa.Column("config_json", sa.JSON(), nullable=False),
            sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_test_status", sa.String(24), nullable=True),
            sa.Column("last_test_message", sa.Text(), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )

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
