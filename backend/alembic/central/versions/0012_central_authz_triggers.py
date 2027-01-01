"""Add PostgreSQL triggers for central applications and shared identity providers.

Revision ID: central_0012
Revises: central_0011
"""
from alembic import op


revision = "central_0012"
down_revision = "central_0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    # 1. BEFORE UPDATE trigger on applications: increments authz_revision ONLY when authz-relevant columns change
    #    (never recurses when authz_revision itself is updated by IdP triggers).
    op.execute("""
        CREATE OR REPLACE FUNCTION nexyom_app_before_update_rev()
        RETURNS TRIGGER AS $$
        BEGIN
            IF OLD.enforcement_mode IS DISTINCT FROM NEW.enforcement_mode
               OR OLD.status IS DISTINCT FROM NEW.status
               OR OLD.authorization_config::text IS DISTINCT FROM NEW.authorization_config::text
               OR OLD.auth_config::text IS DISTINCT FROM NEW.auth_config::text THEN
                NEW.authz_revision := COALESCE(OLD.authz_revision, 1) + 1;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("DROP TRIGGER IF EXISTS trg_applications_bump_authz_rev ON applications;")
    op.execute("""
        CREATE TRIGGER trg_applications_bump_authz_rev
        BEFORE UPDATE ON applications
        FOR EACH ROW
        EXECUTE FUNCTION nexyom_app_before_update_rev();
    """)

    # 2. Identity provider trigger: shared IdPs (application_id IS NULL) invalidate ALL applications;
    #    dedicated IdPs invalidate their owning application and any explicitly linked applications.
    op.execute("""
        CREATE OR REPLACE FUNCTION nexyom_idp_bump_apps_rev()
        RETURNS TRIGGER AS $$
        DECLARE
            target_idp_id TEXT;
            target_app_id TEXT;
            tx_key TEXT;
        BEGIN
            IF TG_OP = 'DELETE' THEN
                target_idp_id := OLD.id;
                target_app_id := OLD.application_id;
            ELSE
                target_idp_id := NEW.id;
                target_app_id := NEW.application_id;
            END IF;

            IF target_app_id IS NULL THEN
                tx_key := 'nexyom.idp_rev_all';
                IF current_setting(tx_key, true) IS DISTINCT FROM '1' THEN
                    UPDATE applications SET authz_revision = COALESCE(authz_revision, 1) + 1;
                    PERFORM set_config(tx_key, '1', true);
                END IF;
            ELSE
                UPDATE applications
                SET authz_revision = COALESCE(authz_revision, 1) + 1
                WHERE id = target_app_id
                   OR id IN (
                       SELECT application_id FROM application_identity_providers
                       WHERE identity_provider_id = target_idp_id
                   );
            END IF;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("DROP TRIGGER IF EXISTS trg_identity_providers_bump_authz_rev ON identity_providers;")
    op.execute("""
        CREATE TRIGGER trg_identity_providers_bump_authz_rev
        AFTER INSERT OR UPDATE OR DELETE ON identity_providers
        FOR EACH ROW
        EXECUTE FUNCTION nexyom_idp_bump_apps_rev();
    """)

    # 3. Application-IdP link trigger: invalidates ONLY the affected application.
    op.execute("""
        CREATE OR REPLACE FUNCTION nexyom_app_idp_link_bump_rev()
        RETURNS TRIGGER AS $$
        DECLARE
            target_app_id TEXT;
        BEGIN
            target_app_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.application_id ELSE NEW.application_id END;
            UPDATE applications
            SET authz_revision = COALESCE(authz_revision, 1) + 1
            WHERE id = target_app_id;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("DROP TRIGGER IF EXISTS trg_app_idp_links_bump_authz_rev ON application_identity_providers;")
    op.execute("""
        CREATE TRIGGER trg_app_idp_links_bump_authz_rev
        AFTER INSERT OR UPDATE OR DELETE ON application_identity_providers
        FOR EACH ROW
        EXECUTE FUNCTION nexyom_app_idp_link_bump_rev();
    """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute("DROP TRIGGER IF EXISTS trg_app_idp_links_bump_authz_rev ON application_identity_providers;")
    op.execute("DROP FUNCTION IF EXISTS nexyom_app_idp_link_bump_rev();")
    op.execute("DROP TRIGGER IF EXISTS trg_identity_providers_bump_authz_rev ON identity_providers;")
    op.execute("DROP FUNCTION IF EXISTS nexyom_idp_bump_apps_rev();")
    op.execute("DROP TRIGGER IF EXISTS trg_applications_bump_authz_rev ON applications;")
    op.execute("DROP FUNCTION IF EXISTS nexyom_app_before_update_rev();")
