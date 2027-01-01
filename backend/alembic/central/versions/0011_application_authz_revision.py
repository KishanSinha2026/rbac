"""Add durable authz_revision column to applications table.

Revision ID: central_0011
Revises: central_0010
"""
from alembic import op
import sqlalchemy as sa


revision = "central_0011"
down_revision = "central_0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "applications" not in set(insp.get_table_names()):
        return
    cols = {c["name"] for c in insp.get_columns("applications")}
    if "authz_revision" not in cols:
        op.add_column("applications", sa.Column("authz_revision", sa.BigInteger(), nullable=False, server_default="1"))


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "applications" not in set(insp.get_table_names()):
        return
    cols = {c["name"] for c in insp.get_columns("applications")}
    if "authz_revision" in cols:
        op.drop_column("applications", "authz_revision")
