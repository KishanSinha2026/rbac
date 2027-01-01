"""Verified issuer/subject and directory identity correlation (frozen, ORM-independent)."""
from alembic import op
import sqlalchemy as sa

revision = "tenant_0004"
down_revision = "tenant_0003"
branch_labels = None
depends_on = None


def upgrade():
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "user_identities" not in existing:
        op.create_table(
            "user_identities",
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("issuer", sa.String(500), nullable=True),
            sa.Column("subject", sa.String(180), nullable=True),
            sa.Column("provider_alias", sa.String(120), nullable=True),
            sa.Column("external_id", sa.String(180), nullable=True),
            sa.Column("ad_object_guid", sa.String(36), nullable=True, unique=True),
            sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("issuer", "subject", name="uq_user_identity_issuer_subject"),
            sa.UniqueConstraint("provider_alias", "external_id", name="uq_user_identity_provider_external"),
        )
        op.create_index("ix_user_identities_user_id", "user_identities", ["user_id"], unique=False)


def downgrade():
    pass
