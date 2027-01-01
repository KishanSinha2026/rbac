-- Least-privilege runtime PostgreSQL role template for Nexyom RBAC API.
-- Run as a database owner/superuser AFTER Alembic migrations complete so the API runtime
-- account cannot UPDATE, DELETE, TRUNCATE, ALTER, or disable triggers on append-only audit tables.
--
-- Replace :'runtime_password' with a strong secret from your secret manager.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexyom_app_runtime') THEN
        CREATE ROLE nexyom_app_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO nexyom_app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO nexyom_app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO nexyom_app_runtime;

-- Enforce append-only least privilege on central and tenant audit tables.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'audit_events') THEN
        REVOKE UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES ON TABLE audit_events FROM nexyom_app_runtime;
        GRANT SELECT, INSERT ON TABLE audit_events TO nexyom_app_runtime;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'platform_audit_logs') THEN
        REVOKE UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES ON TABLE platform_audit_logs FROM nexyom_app_runtime;
        GRANT SELECT, INSERT ON TABLE platform_audit_logs TO nexyom_app_runtime;
    END IF;
END
$$;
