"""Add durable lifecycle_outbox and audit_archives tables.

Revision ID: tenant_0012
Revises: tenant_0011
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0012"
down_revision = "tenant_0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    if "lifecycle_outbox" not in existing:
        op.create_table(
            "lifecycle_outbox",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("event_type", sa.String(length=80), nullable=False),
            sa.Column("target_system", sa.String(length=60), nullable=False),
            sa.Column("target_ref", sa.String(length=240), nullable=False, server_default=""),
            sa.Column("payload_json", sa.JSON(), nullable=False, server_default="{}"),
            sa.Column("idempotency_key", sa.String(length=180), nullable=False),
            sa.Column("status", sa.String(length=24), nullable=False, server_default="Pending"),
            sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="5"),
            sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
            sa.UniqueConstraint("idempotency_key", name="uq_lifecycle_outbox_idempotency"),
        )
        op.create_index("ix_lifecycle_outbox_event_type", "lifecycle_outbox", ["event_type"])
        op.create_index("ix_lifecycle_outbox_status_next", "lifecycle_outbox", ["status", "next_retry_at"])

    if "audit_archives" not in existing:
        op.create_table(
            "audit_archives",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
            sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
            sa.Column("record_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("sha256_checksum", sa.String(length=64), nullable=False),
            sa.Column("storage_location", sa.String(length=500), nullable=False, server_default=""),
            sa.Column("archived_by", sa.String(length=180), nullable=False),
            sa.Column("status", sa.String(length=24), nullable=False, server_default="Archived"),
        )


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())
    if "audit_archives" in existing:
        op.drop_table("audit_archives")
    if "lifecycle_outbox" in existing:
        op.drop_table("lifecycle_outbox")
