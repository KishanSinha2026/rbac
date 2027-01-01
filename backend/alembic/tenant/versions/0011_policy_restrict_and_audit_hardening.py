"""Switch policy scope FKs to RESTRICT, widen audit_events action/target, and add append-only trigger."""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0011"
down_revision = "tenant_0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.alter_column("audit_events", "action", type_=sa.String(length=500), existing_type=sa.String(length=180), existing_nullable=False)
    op.alter_column("audit_events", "target", type_=sa.String(length=500), existing_type=sa.String(length=180), existing_nullable=False)

    if bind.dialect.name == "postgresql":
        # Ensure RESTRICT foreign keys exist on policies.scope_id and policies.scope_instance_id.
        insp = sa.inspect(bind)
        has_scope_fk = False
        has_inst_fk = False
        for fk in insp.get_foreign_keys("policies"):
            cols = fk.get("constrained_columns") or []
            name = fk.get("name")
            if name and cols == ["scope_id"]:
                has_scope_fk = True
                op.drop_constraint(name, "policies", type_="foreignkey")
                op.create_foreign_key(name, "policies", "scopes", ["scope_id"], ["id"], ondelete="RESTRICT")
            elif name and cols == ["scope_instance_id"]:
                has_inst_fk = True
                op.drop_constraint(name, "policies", type_="foreignkey")
                op.create_foreign_key(name, "policies", "scope_instances", ["scope_instance_id"], ["id"], ondelete="RESTRICT")
        if not has_scope_fk:
            op.create_foreign_key("fk_policies_scope_id_scopes", "policies", "scopes", ["scope_id"], ["id"], ondelete="RESTRICT")
        if not has_inst_fk:
            op.create_foreign_key("fk_policies_scope_instance_id_scope_instances", "policies", "scope_instances", ["scope_instance_id"], ["id"], ondelete="RESTRICT")

        op.execute("""
            CREATE OR REPLACE FUNCTION nexyom_prevent_audit_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'Audit records are append-only and cannot be modified or deleted';
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events;")
        op.execute("""
            CREATE TRIGGER trg_audit_events_append_only
            BEFORE UPDATE OR DELETE ON audit_events
            FOR EACH ROW EXECUTE FUNCTION nexyom_prevent_audit_mutation();
        """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events;")
        insp = sa.inspect(bind)
        for fk in insp.get_foreign_keys("policies"):
            cols = fk.get("constrained_columns") or []
            name = fk.get("name")
            if name and cols == ["scope_id"]:
                op.drop_constraint(name, "policies", type_="foreignkey")
                op.create_foreign_key(name, "policies", "scopes", ["scope_id"], ["id"], ondelete="SET NULL")
            elif name and cols == ["scope_instance_id"]:
                op.drop_constraint(name, "policies", type_="foreignkey")
                op.create_foreign_key(name, "policies", "scope_instances", ["scope_instance_id"], ["id"], ondelete="SET NULL")
    op.alter_column("audit_events", "target", type_=sa.String(length=180), existing_type=sa.String(length=500), existing_nullable=False)
    op.alter_column("audit_events", "action", type_=sa.String(length=180), existing_type=sa.String(length=500), existing_nullable=False)
