"""External connection configs for GitHub, Jira, Confluence, and AWS."""
from alembic import op
import sqlalchemy as sa


revision = "central_0005"
down_revision = "central_0004"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    if "external_connection_configs" not in inspector.get_table_names():
        op.create_table(
            "external_connection_configs",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("provider", sa.String(40), nullable=False, unique=True),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("base_url", sa.String(500), nullable=False, server_default=""),
            sa.Column("verify_tls", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("config_json", sa.JSON(), nullable=False, server_default="{}"),
            sa.Column("encrypted_secrets", sa.Text(), nullable=True),
            sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_test_status", sa.String(24), nullable=True),
            sa.Column("last_test_message", sa.Text(), nullable=True),
            sa.Column("last_test_details", sa.JSON(), nullable=False, server_default="{}"),
        )


def downgrade():
    # Preserve encrypted connection configurations on downgrade.
    pass
