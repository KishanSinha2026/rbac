"""Add tenant_id column and (provider_alias, tenant_id, external_id) uniqueness to user_identities.

Revision ID: tenant_0013
Revises: tenant_0012
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0013"
down_revision = "tenant_0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "user_identities" not in set(insp.get_table_names()):
        return

    cols = {c["name"] for c in insp.get_columns("user_identities")}
    if "tenant_id" not in cols:
        op.add_column("user_identities", sa.Column("tenant_id", sa.String(length=180), nullable=True))

    indexes = {i["name"] for i in insp.get_indexes("user_identities")}
    if "ix_user_identities_tenant_id" not in indexes:
        op.create_index("ix_user_identities_tenant_id", "user_identities", ["tenant_id"])

    uqs = {u["name"] for u in insp.get_unique_constraints("user_identities")}
    if "uq_user_identity_provider_external" in uqs:
        op.drop_constraint("uq_user_identity_provider_external", "user_identities", type_="unique")
    if "uq_user_identity_provider_tenant_external" not in uqs:
        op.create_unique_constraint(
            "uq_user_identity_provider_tenant_external",
            "user_identities",
            ["provider_alias", "tenant_id", "external_id"],
        )
    # Enforce uniqueness for rows without tenant_id on PostgreSQL as well (NULLs are otherwise distinct).
    if bind.dialect.name == "postgresql":
        indexes = {i["name"] for i in insp.get_indexes("user_identities")}
        if "uq_user_identity_provider_ext_notenant" not in indexes:
            op.execute(
                "CREATE UNIQUE INDEX uq_user_identity_provider_ext_notenant "
                "ON user_identities (provider_alias, external_id) "
                "WHERE tenant_id IS NULL AND provider_alias IS NOT NULL AND external_id IS NOT NULL"
            )


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "user_identities" not in set(insp.get_table_names()):
        return

    uqs = {u["name"] for u in insp.get_unique_constraints("user_identities")}
    if "uq_user_identity_provider_tenant_external" in uqs:
        op.drop_constraint("uq_user_identity_provider_tenant_external", "user_identities", type_="unique")
    indexes = {i["name"] for i in insp.get_indexes("user_identities")}
    if "ix_user_identities_tenant_id" in indexes:
        op.drop_index("ix_user_identities_tenant_id", table_name="user_identities")
    cols = {c["name"] for c in insp.get_columns("user_identities")}
    if "tenant_id" in cols:
        op.drop_column("user_identities", "tenant_id")
