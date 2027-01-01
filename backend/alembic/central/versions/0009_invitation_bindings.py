"""Add identity-binding, inviter-authority, and recovery fields to user_invitations.

Revision ID: central_0009
Revises: central_0008
"""
from alembic import op
import sqlalchemy as sa


revision = "central_0009"
down_revision = "central_0008"
branch_labels = None
depends_on = None


_NEW_COLUMNS = (
    ("expected_issuer", sa.Column("expected_issuer", sa.String(length=500), nullable=True)),
    ("expected_tenant_id", sa.Column("expected_tenant_id", sa.String(length=180), nullable=True)),
    ("expected_subject", sa.Column("expected_subject", sa.String(length=180), nullable=True)),
    ("invited_by_issuer", sa.Column("invited_by_issuer", sa.String(length=500), nullable=True)),
    ("invited_by_is_platform_admin", sa.Column("invited_by_is_platform_admin", sa.Boolean(), nullable=False, server_default=sa.text("false"))),
    ("accepted_issuer", sa.Column("accepted_issuer", sa.String(length=500), nullable=True)),
    ("accepted_tenant_id", sa.Column("accepted_tenant_id", sa.String(length=180), nullable=True)),
    ("last_error", sa.Column("last_error", sa.Text(), nullable=True)),
)


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "user_invitations" not in set(insp.get_table_names()):
        return
    cols = {c["name"] for c in insp.get_columns("user_invitations")}
    for name, col in _NEW_COLUMNS:
        if name not in cols:
            op.add_column("user_invitations", col)


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "user_invitations" not in set(insp.get_table_names()):
        return
    cols = {c["name"] for c in insp.get_columns("user_invitations")}
    for name, _ in reversed(_NEW_COLUMNS):
        if name in cols:
            op.drop_column("user_invitations", name)
