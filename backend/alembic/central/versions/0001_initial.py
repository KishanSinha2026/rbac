"""Initial central platform schema.

Revision ID: central_0001
Revises:
"""
from alembic import op
from app.core.db import CentralBase
from app.models import central

revision = "central_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    CentralBase.metadata.create_all(bind=op.get_bind())


def downgrade():
    CentralBase.metadata.drop_all(bind=op.get_bind())
