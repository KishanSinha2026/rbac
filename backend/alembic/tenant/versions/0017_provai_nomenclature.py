"""Align tenant RBAC table and column nomenclature with provAI RBAC specification.

Renames:
- roles -> application_access_roles
- role_scope_assignments -> user_role_assignments
- provisioning_rules -> external_role_mappings
- expires_at -> valid_until on assignment tables (plus adds valid_from)

Additions:
- permissions.assignable (Boolean, default true)
- external_role_mappings.role_id made nullable (supports allowlist-only IdP login groups)

Revision ID: tenant_0017
Revises: tenant_0016
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0017"
down_revision = "tenant_0016"
branch_labels = None
depends_on = None


TABLE_RENAMES = (
    ("roles", "application_access_roles"),
    ("role_scope_assignments", "user_role_assignments"),
    ("provisioning_rules", "external_role_mappings"),
)

TIME_BOUND_TABLES = (
    "user_roles",
    "user_role_assignments",
    "group_role_mappings",
    "group_role_scope_assignments",
)


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing_tables = set(insp.get_table_names())

    # 1. Rename tables (PostgreSQL updates FK references and preserves attached triggers automatically).
    for old_name, new_name in TABLE_RENAMES:
        if old_name in existing_tables and new_name not in existing_tables:
            op.rename_table(old_name, new_name)
            existing_tables.discard(old_name)
            existing_tables.add(new_name)

    # 2. Add permissions.assignable flag (defaults to True for all existing permissions).
    if "permissions" in existing_tables:
        perm_cols = {c["name"] for c in insp.get_columns("permissions")}
        if "assignable" not in perm_cols:
            op.add_column(
                "permissions",
                sa.Column("assignable", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            )

    # 3. Allow nullable role_id on external_role_mappings for allowlist-only IdP groups (e.g. login gate with no role).
    if "external_role_mappings" in existing_tables:
        with op.batch_alter_table("external_role_mappings") as batch_op:
            batch_op.alter_column("role_id", existing_type=sa.String(length=36), nullable=True)

    # 4. Rename expires_at -> valid_until and add valid_from on all assignment tables.
    for table_name in TIME_BOUND_TABLES:
        if table_name not in existing_tables:
            continue
        cols = {c["name"] for c in insp.get_columns(table_name)}
        if "expires_at" in cols and "valid_until" not in cols:
            op.alter_column(
                table_name,
                "expires_at",
                new_column_name="valid_until",
                existing_type=sa.DateTime(timezone=True),
                existing_nullable=True,
            )
            cols.discard("expires_at")
            cols.add("valid_until")
        if "valid_from" not in cols:
            op.add_column(
                table_name,
                sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
            )

    # 5. Re-create authz_revision triggers under the renamed table names on PostgreSQL.
    if bind.dialect.name == "postgresql":
        for old_name, new_name in TABLE_RENAMES:
            if new_name not in existing_tables:
                continue
            op.execute(f"DROP TRIGGER IF EXISTS trg_{old_name}_bump_authz_rev ON {new_name};")
            op.execute(f"DROP TRIGGER IF EXISTS trg_{new_name}_bump_authz_rev ON {new_name};")
            op.execute(f"""
                CREATE TRIGGER trg_{new_name}_bump_authz_rev
                AFTER INSERT OR UPDATE OR DELETE ON {new_name}
                FOR EACH STATEMENT
                EXECUTE FUNCTION nexyom_bump_authz_revision();
            """)


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing_tables = set(insp.get_table_names())

    # 1. Restore old trigger names on PostgreSQL.
    if bind.dialect.name == "postgresql":
        for old_name, new_name in TABLE_RENAMES:
            if new_name not in existing_tables:
                continue
            op.execute(f"DROP TRIGGER IF EXISTS trg_{new_name}_bump_authz_rev ON {new_name};")

    # 2. Revert valid_from and rename valid_until -> expires_at.
    for table_name in TIME_BOUND_TABLES:
        if table_name not in existing_tables:
            continue
        cols = {c["name"] for c in insp.get_columns(table_name)}
        if "valid_from" in cols:
            op.drop_column(table_name, "valid_from")
        if "valid_until" in cols and "expires_at" not in cols:
            op.alter_column(
                table_name,
                "valid_until",
                new_column_name="expires_at",
                existing_type=sa.DateTime(timezone=True),
                existing_nullable=True,
            )

    # 3. Revert external_role_mappings.role_id nullability (only safe if no NULL rows exist).
    if "external_role_mappings" in existing_tables:
        with op.batch_alter_table("external_role_mappings") as batch_op:
            batch_op.alter_column("role_id", existing_type=sa.String(length=36), nullable=False)

    # 4. Drop permissions.assignable.
    if "permissions" in existing_tables:
        perm_cols = {c["name"] for c in insp.get_columns("permissions")}
        if "assignable" in perm_cols:
            op.drop_column("permissions", "assignable")

    # 5. Rename tables back to original names.
    for old_name, new_name in reversed(TABLE_RENAMES):
        if new_name in existing_tables and old_name not in existing_tables:
            op.rename_table(new_name, old_name)
            existing_tables.discard(new_name)
            existing_tables.add(old_name)

    if bind.dialect.name == "postgresql":
        for old_name, _ in TABLE_RENAMES:
            if old_name not in existing_tables:
                continue
            op.execute(f"DROP TRIGGER IF EXISTS trg_{old_name}_bump_authz_rev ON {old_name};")
            op.execute(f"""
                CREATE TRIGGER trg_{old_name}_bump_authz_rev
                AFTER INSERT OR UPDATE OR DELETE ON {old_name}
                FOR EACH STATEMENT
                EXECUTE FUNCTION nexyom_bump_authz_revision();
            """)
