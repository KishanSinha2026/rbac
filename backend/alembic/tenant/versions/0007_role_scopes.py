"""Add optional role_scopes table for scope-wise custom role toggles.

Revision ID: tenant_0007
Revises: tenant_0006
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0007"
down_revision = "tenant_0006"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if sa.inspect(bind).has_table("role_scopes"):
        return
    op.create_table(
        "role_scopes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scope_id", sa.String(36), sa.ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False),
        sa.UniqueConstraint("role_id", "scope_id", name="uq_role_scope"),
    )
    op.create_index("ix_role_scopes_role_id", "role_scopes", ["role_id"])
    op.create_index("ix_role_scopes_scope_id", "role_scopes", ["scope_id"])


def downgrade():
    bind = op.get_bind()
    if sa.inspect(bind).has_table("role_scopes"):
        op.drop_index("ix_role_scopes_scope_id", table_name="role_scopes")
        op.drop_index("ix_role_scopes_role_id", table_name="role_scopes")
        op.drop_table("role_scopes")
