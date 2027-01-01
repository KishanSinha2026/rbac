"""Add issuer binding and (issuer, subject) uniqueness to platform_users.

Revision ID: central_0010
Revises: central_0009
"""
from alembic import op
import sqlalchemy as sa


revision = "central_0010"
down_revision = "central_0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "platform_users" not in set(insp.get_table_names()):
        return

    cols = {c["name"] for c in insp.get_columns("platform_users")}
    if "issuer" not in cols:
        op.add_column("platform_users", sa.Column("issuer", sa.String(length=500), nullable=True))

    indexes = {i["name"] for i in insp.get_indexes("platform_users")}
    if "ix_platform_users_issuer" not in indexes:
        op.create_index("ix_platform_users_issuer", "platform_users", ["issuer"])
    if "ix_platform_users_subject" not in indexes:
        op.create_index("ix_platform_users_subject", "platform_users", ["subject"])

    uqs = {u["name"] for u in insp.get_unique_constraints("platform_users")}
    if "platform_users_subject_key" in uqs:
        op.drop_constraint("platform_users_subject_key", "platform_users", type_="unique")
    if "uq_platform_user_issuer_subject" not in uqs:
        op.create_unique_constraint("uq_platform_user_issuer_subject", "platform_users", ["issuer", "subject"])


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "platform_users" not in set(insp.get_table_names()):
        return

    uqs = {u["name"] for u in insp.get_unique_constraints("platform_users")}
    if "uq_platform_user_issuer_subject" in uqs:
        op.drop_constraint("uq_platform_user_issuer_subject", "platform_users", type_="unique")
    indexes = {i["name"] for i in insp.get_indexes("platform_users")}
    if "ix_platform_users_issuer" in indexes:
        op.drop_index("ix_platform_users_issuer", table_name="platform_users")
    cols = {c["name"] for c in insp.get_columns("platform_users")}
    if "issuer" in cols:
        op.drop_column("platform_users", "issuer")
