"""Widen platform_audit_logs action/target columns and add PostgreSQL append-only trigger."""
from alembic import op
import sqlalchemy as sa


revision = "central_0007"
down_revision = "central_0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.alter_column("platform_audit_logs", "action", type_=sa.String(length=500), existing_type=sa.String(length=180), existing_nullable=False)
    op.alter_column("platform_audit_logs", "target", type_=sa.String(length=500), existing_type=sa.String(length=180), existing_nullable=False)
    if bind.dialect.name == "postgresql":
        op.execute("""
            CREATE OR REPLACE FUNCTION nexyom_prevent_audit_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'Audit records are append-only and cannot be modified or deleted';
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("DROP TRIGGER IF EXISTS trg_platform_audit_append_only ON platform_audit_logs;")
        op.execute("""
            CREATE TRIGGER trg_platform_audit_append_only
            BEFORE UPDATE OR DELETE ON platform_audit_logs
            FOR EACH ROW EXECUTE FUNCTION nexyom_prevent_audit_mutation();
        """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_platform_audit_append_only ON platform_audit_logs;")
    op.alter_column("platform_audit_logs", "target", type_=sa.String(length=180), existing_type=sa.String(length=500), existing_nullable=False)
    op.alter_column("platform_audit_logs", "action", type_=sa.String(length=180), existing_type=sa.String(length=500), existing_nullable=False)
