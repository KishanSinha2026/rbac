"""Drop unused legacy multi-app tables (application_identity_providers, integration_configs)."""
from alembic import op
import sqlalchemy as sa


revision = "central_0006"
down_revision = "central_0005"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    existing = set(inspector.get_table_names())
    if "application_identity_providers" in existing:
        op.drop_table("application_identity_providers")
    if "integration_configs" in existing:
        op.drop_table("integration_configs")


def downgrade():
    # Intentionally conservative: legacy multi-app tables are not recreated on downgrade.
    pass
