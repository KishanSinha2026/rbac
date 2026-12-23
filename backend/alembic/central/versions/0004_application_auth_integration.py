"""Application SSO contract and integration validation evidence."""
from alembic import op
import sqlalchemy as sa

revision = "central_0004"
down_revision = "central_0003"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    columns = {column["name"] for column in inspector.get_columns("applications")}
    if "auth_config" not in columns:
        op.add_column("applications", sa.Column("auth_config", sa.JSON(), nullable=False, server_default="{}"))
    if "encrypted_auth_client_secret" not in columns:
        op.add_column("applications", sa.Column("encrypted_auth_client_secret", sa.Text(), nullable=True))
    if "authorization_config" not in columns:
        op.add_column("applications", sa.Column("authorization_config", sa.JSON(), nullable=False, server_default="{}"))
    if "validation_results" not in columns:
        op.add_column("applications", sa.Column("validation_results", sa.JSON(), nullable=False, server_default="{}"))


def downgrade():
    # Preserve integration configuration and validation evidence.
    pass
