"""Complete partial unique indexes for nullable AD identity authority fields.

Closes remaining nullable combinations on user_identities.ad_object_guid:
- Adds uq_user_identity_tenant_ad_guid_noprovider (provider_alias IS NULL, tenant_id IS NOT NULL)
- Narrows uq_user_identity_legacy_ad_guid_noauth to also require issuer IS NULL
- Adds uq_user_identity_issuer_ad_guid_noauth (provider_alias IS NULL, tenant_id IS NULL, issuer IS NOT NULL)
- Mirrors all four partial unique indexes on SQLite as well as PostgreSQL.

Revision ID: tenant_0019
Revises: tenant_0018
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0019"
down_revision = "tenant_0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "user_identities" not in insp.get_table_names():
        return

    # Ensure SQLite also receives uq_user_identity_provider_ad_guid_notenant (PG already created it in tenant_0018).
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_identity_provider_ad_guid_notenant "
        "ON user_identities (provider_alias, ad_object_guid) "
        "WHERE tenant_id IS NULL AND provider_alias IS NOT NULL AND ad_object_guid IS NOT NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_identity_tenant_ad_guid_noprovider "
        "ON user_identities (tenant_id, ad_object_guid) "
        "WHERE provider_alias IS NULL AND tenant_id IS NOT NULL AND ad_object_guid IS NOT NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_identity_issuer_ad_guid_noauth "
        "ON user_identities (issuer, ad_object_guid) "
        "WHERE provider_alias IS NULL AND tenant_id IS NULL AND issuer IS NOT NULL AND ad_object_guid IS NOT NULL"
    )
    # Rebuild legacy index to narrow predicate to issuer IS NULL (preserves all existing rows).
    op.execute("DROP INDEX IF EXISTS uq_user_identity_legacy_ad_guid_noauth")
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_identity_legacy_ad_guid_noauth "
        "ON user_identities (ad_object_guid) "
        "WHERE provider_alias IS NULL AND tenant_id IS NULL AND issuer IS NULL AND ad_object_guid IS NOT NULL"
    )


def downgrade() -> None:
    bind = op.get_bind()
    op.execute("DROP INDEX IF EXISTS uq_user_identity_legacy_ad_guid_noauth")
    op.execute("DROP INDEX IF EXISTS uq_user_identity_issuer_ad_guid_noauth")
    op.execute("DROP INDEX IF EXISTS uq_user_identity_tenant_ad_guid_noprovider")
    if bind.dialect.name == "postgresql":
        op.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_identity_legacy_ad_guid_noauth "
            "ON user_identities (ad_object_guid) "
            "WHERE provider_alias IS NULL AND tenant_id IS NULL AND ad_object_guid IS NOT NULL"
        )
    else:
        op.execute("DROP INDEX IF EXISTS uq_user_identity_provider_ad_guid_notenant")
