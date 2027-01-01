"""First-time user provisioning rules and immutable role-scope assignments.

Revision ID: tenant_0003
Revises: tenant_0002
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0003"
down_revision = "tenant_0002"
branch_labels = None
depends_on = None


def _add_column_if_missing(inspector, table_name: str, column: sa.Column) -> None:
    if table_name not in inspector.get_table_names():
        return
    existing = {col["name"] for col in inspector.get_columns(table_name)}
    if column.name not in existing:
        op.add_column(table_name, column)


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # Create provisioning_rules table safely without touching existing tables.
    existing = set(inspector.get_table_names())
    if "provisioning_rules" not in existing:
        op.create_table(
            "provisioning_rules",
            sa.Column("priority", sa.Integer(), nullable=False),
            sa.Column("is_default", sa.Boolean(), nullable=False),
            sa.Column("identity_provider_alias", sa.String(120), nullable=True),
            sa.Column("directory_group", sa.String(240), nullable=True),
            sa.Column("attribute_key", sa.String(180), nullable=True),
            sa.Column("attribute_operator", sa.String(20), nullable=False),
            sa.Column("attribute_value", sa.String(500), nullable=True),
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False),
            sa.Column("scope_instance_id", sa.String(36), sa.ForeignKey("scope_instances.id", ondelete="RESTRICT"), nullable=True),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_provisioning_rules_identity_provider_alias", "provisioning_rules", ["identity_provider_alias"], unique=False)
        op.create_index("ix_provisioning_rules_directory_group", "provisioning_rules", ["directory_group"], unique=False)
        op.create_index("ix_provisioning_rules_scope_instance_id", "provisioning_rules", ["scope_instance_id"], unique=False)
        op.create_index("ix_provisioning_rules_role_id", "provisioning_rules", ["role_id"], unique=False)
        op.create_index("ix_provisioning_rules_priority", "provisioning_rules", ["priority"], unique=False)
        op.create_index("ix_provisioning_rules_name", "provisioning_rules", ["name"], unique=False)
        op.create_index("ix_provisioning_rules_status", "provisioning_rules", ["status"], unique=False)

    # User provisioning & revocation columns
    _add_column_if_missing(inspector, "users", sa.Column("provisioned_at", sa.DateTime(timezone=True), nullable=True))
    _add_column_if_missing(inspector, "users", sa.Column("provisioned_by_rule_id", sa.String(36), nullable=True))
    _add_column_if_missing(inspector, "users", sa.Column("access_revoked", sa.Boolean(), nullable=False, server_default=sa.false()))
    _add_column_if_missing(inspector, "users", sa.Column("revoked_reason", sa.Text(), nullable=True))
    _add_column_if_missing(inspector, "users", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))

    # Assignment immutability columns
    for table in ("user_roles", "role_scope_assignments"):
        _add_column_if_missing(inspector, table, sa.Column("is_immutable", sa.Boolean(), nullable=False, server_default=sa.false()))
        _add_column_if_missing(inspector, table, sa.Column("managed_by", sa.String(24), nullable=False, server_default="Manual"))
        _add_column_if_missing(inspector, table, sa.Column("provisioning_rule_id", sa.String(36), nullable=True))


def downgrade():
    # Intentionally conservative: preserve provisioning & immutability audit data.
    pass
