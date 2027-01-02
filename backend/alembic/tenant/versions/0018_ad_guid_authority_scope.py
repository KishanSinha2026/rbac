"""Scope user_identities.ad_object_guid uniqueness to directory authority (provider_alias, tenant_id, ad_object_guid).

Preserves all existing users, identity links, group memberships, roles, and assignments.
Replaces global unique(ad_object_guid) with:
- UNIQUE (provider_alias, tenant_id, ad_object_guid)
- Partial unique index for non-null provider_alias with NULL tenant_id
- Partial unique index for legacy rows with NULL provider_alias and NULL tenant_id

Revision ID: tenant_0018
Revises: tenant_0017
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0018"
down_revision = "tenant_0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "user_identities" not in insp.get_table_names():
        return

    # 1. Drop legacy global unique constraint on ad_object_guid (PostgreSQL and SQLite).
    existing_uqs = insp.get_unique_constraints("user_identities")
    global_uq_names = [
        uq["name"] for uq in existing_uqs
        if uq.get("name") and uq.get("column_names") == ["ad_object_guid"]
    ]
    if bind.dialect.name == "postgresql":
        for name in global_uq_names:
            op.execute(f'ALTER TABLE user_identities DROP CONSTRAINT IF EXISTS "{name}"')
        op.execute('ALTER TABLE user_identities DROP CONSTRAINT IF EXISTS user_identities_ad_object_guid_key')
        op.execute("CREATE INDEX IF NOT EXISTS ix_user_identities_ad_object_guid ON user_identities (ad_object_guid)")
        op.execute(
            "DO $$ BEGIN "
            "IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_user_identity_authority_ad_guid') THEN "
            "ALTER TABLE user_identities ADD CONSTRAINT uq_user_identity_authority_ad_guid "
            "UNIQUE (provider_alias, tenant_id, ad_object_guid); "
            "END IF; END $$;"
        )
        op.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_identity_provider_ad_guid_notenant "
            "ON user_identities (provider_alias, ad_object_guid) "
            "WHERE tenant_id IS NULL AND provider_alias IS NOT NULL AND ad_object_guid IS NOT NULL"
        )
        op.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_identity_legacy_ad_guid_noauth "
            "ON user_identities (ad_object_guid) "
            "WHERE provider_alias IS NULL AND tenant_id IS NULL AND ad_object_guid IS NOT NULL"
        )
    else:
        with op.batch_alter_table("user_identities") as batch_op:
            for name in global_uq_names:
                batch_op.drop_constraint(name, type_="unique")
            batch_op.create_unique_constraint(
                "uq_user_identity_authority_ad_guid",
                ["provider_alias", "tenant_id", "ad_object_guid"],
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP INDEX IF EXISTS uq_user_identity_legacy_ad_guid_noauth")
        op.execute("DROP INDEX IF EXISTS uq_user_identity_provider_ad_guid_notenant")
        op.execute("ALTER TABLE user_identities DROP CONSTRAINT IF EXISTS uq_user_identity_authority_ad_guid")
    else:
        with op.batch_alter_table("user_identities") as batch_op:
            batch_op.drop_constraint("uq_user_identity_authority_ad_guid", type_="unique")
