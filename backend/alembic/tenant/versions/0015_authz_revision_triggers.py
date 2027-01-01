"""Add PostgreSQL triggers to bump authz_revisions on every authz-affecting mutation (including direct SQL, bulk DML, and cascades).

Revision ID: tenant_0015
Revises: tenant_0014
"""
from alembic import op


revision = "tenant_0015"
down_revision = "tenant_0014"
branch_labels = None
depends_on = None


AUTHZ_TABLES = (
    "users",
    "user_identities",
    "groups",
    "user_groups",
    "roles",
    "resources",
    "actions",
    "resource_actions",
    "permissions",
    "user_roles",
    "role_permissions",
    "scopes",
    "scope_types",
    "scope_instances",
    "role_scope_assignments",
    "group_role_mappings",
    "group_role_scope_assignments",
    "role_scopes",
    "policies",
    "role_policies",
    "policy_conditions",
    "resource_endpoints",
    "provisioning_rules",
    "external_access_grants",
    "service_accounts",
    "revoked_tokens",
)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    op.execute("""
        CREATE OR REPLACE FUNCTION nexyom_bump_authz_revision()
        RETURNS TRIGGER AS $$
        BEGIN
            -- Deduplicate within the current transaction (reverts automatically on ROLLBACK/SAVEPOINT rollback).
            IF current_setting('nexyom.authz_rev_bumped', true) = '1' THEN
                RETURN NULL;
            END IF;
            INSERT INTO authz_revisions (id, revision, updated_at)
            VALUES ('current', 2, CURRENT_TIMESTAMP)
            ON CONFLICT (id) DO UPDATE
            SET revision = authz_revisions.revision + 1,
                updated_at = CURRENT_TIMESTAMP;
            PERFORM set_config('nexyom.authz_rev_bumped', '1', true);
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
    """)

    for table in AUTHZ_TABLES:
        trg = f"trg_{table}_bump_authz_rev"
        op.execute(f"DROP TRIGGER IF EXISTS {trg} ON {table};")
        op.execute(f"""
            CREATE TRIGGER {trg}
            AFTER INSERT OR UPDATE OR DELETE ON {table}
            FOR EACH STATEMENT
            EXECUTE FUNCTION nexyom_bump_authz_revision();
        """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    for table in AUTHZ_TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_bump_authz_rev ON {table};")
    op.execute("DROP FUNCTION IF EXISTS nexyom_bump_authz_revision();")
