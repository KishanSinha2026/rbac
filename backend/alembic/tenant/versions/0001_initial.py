"""Initial per-application RBAC schema.

Revision ID: tenant_0001
Revises:
"""
from alembic import op
from app.core.db import TenantBase
from app.models import tenant

revision = "tenant_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    TenantBase.metadata.create_all(bind=op.get_bind())


def downgrade():
    TenantBase.metadata.drop_all(bind=op.get_bind())
