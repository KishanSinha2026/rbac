"""Add TRUNCATE trigger on audit_events and deterministic window_key uniqueness on audit_archives."""
from alembic import op
import sqlalchemy as sa

revision = "tenant_0016"
down_revision = "tenant_0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = {c["name"] for c in insp.get_columns("audit_archives")}
    if "window_key" not in cols:
        op.add_column("audit_archives", sa.Column("window_key", sa.String(180), nullable=True))
    existing_uqs = {uq["name"] for uq in insp.get_unique_constraints("audit_archives")}
    existing_idxs = {idx["name"] for idx in insp.get_indexes("audit_archives")}
    if "uq_audit_archives_window_key" not in existing_uqs and bind.dialect.name == "postgresql":
        op.create_unique_constraint("uq_audit_archives_window_key", "audit_archives", ["window_key"])
    if "ix_audit_archives_window_key" not in existing_idxs:
        op.create_index("ix_audit_archives_window_key", "audit_archives", ["window_key"], unique=False)

    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_truncate ON audit_events;")
        op.execute("""
            CREATE TRIGGER trg_audit_events_no_truncate
            BEFORE TRUNCATE ON audit_events
            FOR EACH STATEMENT EXECUTE FUNCTION nexyom_prevent_audit_mutation();
        """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_truncate ON audit_events;")
        op.execute("ALTER TABLE audit_archives DROP CONSTRAINT IF EXISTS uq_audit_archives_window_key;")
    op.drop_index("ix_audit_archives_window_key", table_name="audit_archives")
    op.drop_column("audit_archives", "window_key")
