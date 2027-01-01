"""Create durable authz_revisions table for transactional cache consistency.

Revision ID: tenant_0014
Revises: tenant_0013
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0014"
down_revision = "tenant_0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "authz_revisions" not in set(insp.get_table_names()):
        op.create_table(
            "authz_revisions",
            sa.Column("id", sa.String(length=32), primary_key=True),
            sa.Column("revision", sa.BigInteger(), nullable=False, server_default="1"),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        )
        op.execute(sa.text("INSERT INTO authz_revisions (id, revision, updated_at) VALUES ('current', 1, CURRENT_TIMESTAMP)"))


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "authz_revisions" in set(insp.get_table_names()):
        op.drop_table("authz_revisions")
