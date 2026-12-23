"""Verified issuer/subject and directory identity correlation."""
from alembic import op
import sqlalchemy as sa
from app.core.db import TenantBase
from app.models import tenant  # noqa: F401

revision = "tenant_0004"
down_revision = "tenant_0003"
branch_labels = None
depends_on = None


def upgrade():
    TenantBase.metadata.create_all(bind=op.get_bind(), checkfirst=True)


def downgrade():
    # Preserve verified identity links and auditability.
    pass
