"""Add TRUNCATE trigger on platform_audit_logs and durable IdP revocation / platform outbox / central archive tables."""
from alembic import op
import sqlalchemy as sa

revision = "central_0013"
down_revision = "central_0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    if "platform_audit_archives" not in existing:
        op.create_table(
            "platform_audit_archives",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("window_key", sa.String(180), nullable=True),
            sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
            sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
            sa.Column("record_count", sa.BigInteger(), nullable=False, server_default="0"),
            sa.Column("sha256_checksum", sa.String(64), nullable=False),
            sa.Column("storage_location", sa.String(500), nullable=False, server_default=""),
            sa.Column("archived_by", sa.String(180), nullable=False),
            sa.Column("status", sa.String(24), nullable=False, server_default="Archived"),
            sa.UniqueConstraint("window_key", name="uq_platform_audit_archives_window_key"),
        )
        op.create_index("ix_platform_audit_archives_window_key", "platform_audit_archives", ["window_key"], unique=False)

    if "revoked_identity_providers" not in existing:
        op.create_table(
            "revoked_identity_providers",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("provider_id", sa.String(36), nullable=False),
            sa.Column("alias", sa.String(120), nullable=False),
            sa.Column("issuer", sa.String(500), nullable=True),
            sa.Column("protocol", sa.String(32), nullable=False, server_default="OIDC"),
            sa.Column("application_id", sa.String(36), nullable=True),
            sa.Column("deleted_by", sa.String(180), nullable=False),
            sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("reason", sa.String(240), nullable=False, server_default="deleted"),
        )
        op.create_index("ix_revoked_idp_provider_id", "revoked_identity_providers", ["provider_id"], unique=False)
        op.create_index("ix_revoked_idp_alias", "revoked_identity_providers", ["alias"], unique=False)
        op.create_index("ix_revoked_idp_issuer", "revoked_identity_providers", ["issuer"], unique=False)
        op.create_index("ix_revoked_idp_app_id", "revoked_identity_providers", ["application_id"], unique=False)

    if "platform_lifecycle_outbox" not in existing:
        op.create_table(
            "platform_lifecycle_outbox",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("event_type", sa.String(80), nullable=False),
            sa.Column("target_system", sa.String(60), nullable=False),
            sa.Column("target_ref", sa.String(240), nullable=False, server_default=""),
            sa.Column("payload_json", sa.JSON(), nullable=False, server_default="{}"),
            sa.Column("idempotency_key", sa.String(180), nullable=False),
            sa.Column("status", sa.String(24), nullable=False, server_default="Pending"),
            sa.Column("attempts", sa.BigInteger(), nullable=False, server_default="0"),
            sa.Column("max_attempts", sa.BigInteger(), nullable=False, server_default="5"),
            sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
            sa.UniqueConstraint("idempotency_key", name="uq_platform_lifecycle_outbox_idempotency"),
        )
        op.create_index("ix_platform_lifecycle_outbox_event_type", "platform_lifecycle_outbox", ["event_type"], unique=False)
        op.create_index("ix_platform_lifecycle_outbox_status_next", "platform_lifecycle_outbox", ["status", "next_retry_at"], unique=False)

    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_platform_audit_no_truncate ON platform_audit_logs;")
        op.execute("""
            CREATE TRIGGER trg_platform_audit_no_truncate
            BEFORE TRUNCATE ON platform_audit_logs
            FOR EACH STATEMENT EXECUTE FUNCTION nexyom_prevent_audit_mutation();
        """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_platform_audit_no_truncate ON platform_audit_logs;")
    op.drop_table("platform_lifecycle_outbox")
    op.drop_table("revoked_identity_providers")
    op.drop_table("platform_audit_archives")
