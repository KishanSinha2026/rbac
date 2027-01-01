"""Drop unused break_glass_requests table after removing Break-Glass & Impersonation feature.

Revision ID: tenant_0010
Revises: tenant_0009
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0010"
down_revision = "tenant_0009"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    if inspector.has_table("break_glass_requests"):
        op.drop_table("break_glass_requests")


def downgrade():
    inspector = sa.inspect(op.get_bind())
    if inspector.has_table("break_glass_requests"):
        return
    op.create_table(
        "break_glass_requests",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("tenant_key", sa.String(120), nullable=True),
        sa.Column("kind", sa.String(24), nullable=False, server_default="break_glass"),
        sa.Column("requester_subject", sa.String(180), nullable=False),
        sa.Column("target_subject", sa.String(180), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("scope_value", sa.String(180), nullable=False, server_default=""),
        sa.Column("requested_role_id", sa.String(36), nullable=True),
        sa.Column("requested_scopes", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("duration_minutes", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("status", sa.String(24), nullable=False, server_default="Pending"),
        sa.Column("approver_subject", sa.String(180), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(180), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
    )
    op.create_index("ix_break_glass_requests_tenant_key", "break_glass_requests", ["tenant_key"])
    op.create_index("ix_break_glass_requests_requester_subject", "break_glass_requests", ["requester_subject"])
    op.create_index("ix_break_glass_requests_target_subject", "break_glass_requests", ["target_subject"])
    op.create_index("ix_break_glass_requests_status", "break_glass_requests", ["status"])
