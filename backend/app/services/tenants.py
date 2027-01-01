from contextlib import contextmanager
from functools import lru_cache
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import Session, sessionmaker
from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from fastapi import HTTPException
from app.core.config import get_settings
from app.core.db import CentralSession, TenantBase
from app.core.security import decrypt, encrypt
from app.models.central import Application, ApplicationDatabase


def _apply_restricted_runtime_grants(db_url: str, runtime_role: str) -> None:
    """Apply least-privilege append-only grants to a newly migrated database for runtime_role."""
    import re as _re
    if not runtime_role or not _re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,62}", runtime_role):
        return
    eng = create_engine(db_url, isolation_level="AUTOCOMMIT")
    try:
        with eng.connect() as conn:
            exists = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": runtime_role}).scalar()
            if not exists:
                return
            conn.execute(text(f'GRANT USAGE ON SCHEMA public TO "{runtime_role}"'))
            conn.execute(text(f'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{runtime_role}"'))
            conn.execute(text(f'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "{runtime_role}"'))
            for audit_tbl in ("audit_events", "platform_audit_logs"):
                has_tbl = conn.execute(
                    text("SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = :t"),
                    {"t": audit_tbl},
                ).scalar()
                if has_tbl:
                    conn.execute(text(f'REVOKE UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES ON TABLE "{audit_tbl}" FROM "{runtime_role}"'))
                    conn.execute(text(f'GRANT SELECT, INSERT ON TABLE "{audit_tbl}" TO "{runtime_role}"'))
    finally:
        eng.dispose()


def _tenant_migration_url(name: str) -> str:
    """Use dedicated migration credentials when configured so runtime tenant creds stay restricted."""
    settings = get_settings()
    user = getattr(settings, "migration_db_user", "") or settings.tenant_database_user
    password = getattr(settings, "migration_db_password", "") or settings.tenant_database_password
    return URL.create(
        "postgresql+psycopg",
        username=user,
        password=password,
        host=settings.tenant_database_host,
        port=settings.tenant_database_port,
        database=name,
    ).render_as_string(hide_password=False)


def tenant_url(name: str) -> str:
    settings = get_settings()
    return URL.create(
        "postgresql+psycopg",
        username=settings.tenant_database_user,
        password=settings.tenant_database_password,
        host=settings.tenant_database_host,
        port=settings.tenant_database_port,
        database=name,
    ).render_as_string(hide_password=False)


@lru_cache(maxsize=128)
def tenant_session_factory(url: str) -> sessionmaker[Session]:
    engine = create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=5)
    return sessionmaker(engine, expire_on_commit=False)


def get_primary_application(central: Session) -> Application | None:
    """Return the configured singleton application, preserving any existing registered app."""
    app = central.scalar(select(Application).where(Application.is_primary.is_(True)).order_by(Application.created_at.asc()))
    if app:
        return app
    return central.scalar(select(Application).order_by(Application.created_at.asc()))


def ensure_primary_application(central: Session, actor_subject: str = "system") -> Application:
    """Ensure the single-application record exists and binds to the unified database."""
    settings = get_settings()
    if not settings.single_application_mode:
        raise HTTPException(
            status_code=400,
            detail="Primary-application singleton fallback is disabled in multi-application mode",
        )
    app = get_primary_application(central)
    if app:
        if not app.is_primary:
            app.is_primary = True
            central.commit()
        return app
    app = Application(
        name=settings.default_app_name,
        slug=settings.default_app_slug,
        description="Primary enterprise application protected by Nexyom Access.",
        status="Draft",
        type="Internal",
        owner_subject=actor_subject,
        is_primary=True,
        enforcement_mode=settings.enforcement_mode,
        config={
            "url": "",
            "clientId": settings.keycloak_ui_client_id if not settings.is_on_premises else (settings.entra_client_id or settings.okta_client_id or settings.oidc_client_id),
            "environment": "Production" if settings.environment == "production" else "Development",
            "backendBaseUrl": "",
            "backendFramework": "FastAPI",
            "integrationMethod": "Middleware",
            "healthCheckEndpoint": "/health/live",
        },
        tags=[],
    )
    central.add(app)
    central.flush()
    _bind_unified_database(app, central)
    central.commit()
    return app


def resolve_tenant_migration_head(config: Config | None = None) -> str:
    """Resolve the single Alembic tenant migration head dynamically, failing safely on missing or multiple heads."""
    from pathlib import Path
    if config is None:
        ini_path = Path(__file__).resolve().parents[2] / "alembic" / "tenant.ini"
        cfg = Config(str(ini_path))
    else:
        cfg = config
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    if not heads:
        raise RuntimeError("No tenant Alembic migration head found")
    if len(heads) > 1:
        raise RuntimeError(f"Multiple tenant Alembic migration heads detected: {', '.join(sorted(heads))}")
    return heads[0]


def get_applied_db_revision(url: str, version_table: str = "alembic_version") -> str | None:
    """Inspect the actual applied Alembic revision inside the target PostgreSQL database."""
    eng = create_engine(url, pool_pre_ping=True)
    try:
        with eng.connect() as conn:
            return MigrationContext.configure(conn, opts={"version_table": version_table}).get_current_revision()
    finally:
        eng.dispose()


def _bind_unified_database(app: Application, db: Session) -> ApplicationDatabase:
    """Bind the primary application to the unified PostgreSQL database without dynamic CREATE DATABASE."""
    settings = get_settings()
    existing = db.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app.id))
    if existing:
        return existing
    parsed = make_url(settings.central_database_url)
    db_name = parsed.database or "nexyom_platform"
    actual_rev = None
    try:
        # Read actual applied revision directly from the active session connection (never spawns a new engine).
        actual_rev = MigrationContext.configure(db.connection(), opts={"version_table": "alembic_version_tenant"}).get_current_revision()
    except Exception:
        actual_rev = None
    if not actual_rev:
        try:
            actual_rev = resolve_tenant_migration_head()
        except Exception:
            actual_rev = None
    record = ApplicationDatabase(
        application_id=app.id,
        database_name=db_name,
        encrypted_url=encrypt(settings.central_database_url),
        migration_revision=actual_rev or "Unknown",
        status="Ready" if actual_rev else "Pending",
    )
    db.add(record)
    db.flush()
    return record


def _verify_runtime_db_access(runtime_url: str, runtime_role: str, *, expect_restricted: bool) -> None:
    """Verify runtime connectivity and confirm audit_events is protected against mutation."""
    eng = create_engine(runtime_url, pool_pre_ping=True)
    try:
        with eng.connect() as conn:
            conn.execute(text("SELECT 1")).scalar()
            if expect_restricted:
                can_update = conn.execute(text("SELECT has_table_privilege(:r, 'public.audit_events', 'UPDATE')"), {"r": runtime_role}).scalar()
                can_delete = conn.execute(text("SELECT has_table_privilege(:r, 'public.audit_events', 'DELETE')"), {"r": runtime_role}).scalar()
                if can_update or can_delete:
                    raise RuntimeError(f"Runtime role '{runtime_role}' still has mutable privileges on public.audit_events")
    finally:
        eng.dispose()


def provision_pending_database(app_id: str, db: Session) -> dict:
    """Idempotently provision, migrate, grant, and verify a Pending/Failed application database.

    NEVER drops an existing database if migration or retry fails.
    """
    from pathlib import Path
    import re

    settings = get_settings()
    record = db.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app_id))
    if not record:
        raise HTTPException(status_code=404, detail="Application database request not found")
    name = record.database_name
    if len(name) > 63 or not re.fullmatch(r"nexyom_app_[0-9a-f]{32}", name):
        raise ValueError("Invalid database name")
    if not settings.postgres_admin_url:
        raise RuntimeError("POSTGRES_ADMIN_URL is required by the privileged provisioner worker")

    admin_engine = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as conn:
            exists = conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :name"), {"name": name}).scalar()
            if not exists:
                conn.execute(text(f'CREATE DATABASE "{name}"'))
    finally:
        admin_engine.dispose()

    runtime_url = tenant_url(name)
    migration_url = _tenant_migration_url(name)
    ini_path = Path(__file__).resolve().parents[2] / "alembic" / "tenant.ini"
    config = Config(str(ini_path))
    config.set_main_option("sqlalchemy.url", migration_url.replace("%", "%%"))
    expected_head = resolve_tenant_migration_head(config)

    try:
        command.upgrade(config, "head")
        mig_user = getattr(settings, "migration_db_user", "") or ""
        is_restricted = bool(mig_user and settings.tenant_database_user and settings.tenant_database_user != mig_user)
        if is_restricted:
            _apply_restricted_runtime_grants(migration_url, settings.tenant_database_user)
        applied_rev = get_applied_db_revision(migration_url, version_table="alembic_version") or expected_head
        _verify_runtime_db_access(runtime_url, settings.tenant_database_user, expect_restricted=is_restricted)
    except Exception:
        # Never drop an existing database on failure; mark Failed so retries remain safe and non-destructive.
        record.status = "Failed"
        db.commit()
        raise

    record.encrypted_url = encrypt(runtime_url)
    record.migration_revision = applied_rev
    record.status = "Ready" if applied_rev == expected_head else "Pending"
    db.commit()
    return {"applicationId": app_id, "databaseName": name, "revision": applied_rev, "status": record.status}


def provision_database(app: Application, db: Session, *, force_isolated: bool = False) -> ApplicationDatabase:
    """Provision an isolated PostgreSQL database for an application and run tenant Alembic migrations.

    Precedence:
    1. Existing ApplicationDatabase bindings are always preserved as-is.
    2. single_application_mode=True always binds to the unified database and never invokes CREATE DATABASE
       (even if allow_dynamic_tenant_provisioning=True or force_isolated=True).
    3. allow_dynamic_tenant_provisioning=False in multi-application mode blocks CREATE DATABASE with HTTP 403
       (even if force_isolated=True).
    4. Multi-application mode with dynamic provisioning enabled creates an isolated PostgreSQL database
       and runs tenant Alembic migrations.
    """
    existing = db.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app.id))
    if existing:
        return existing

    settings = get_settings()
    if settings.single_application_mode:
        return _bind_unified_database(app, db)
    if not settings.allow_dynamic_tenant_provisioning:
        raise HTTPException(status_code=403, detail="Dynamic tenant database provisioning is disabled")

    from pathlib import Path
    import re
    name = f"nexyom_app_{app.id.replace('-', '')}"
    if len(name) > 63 or not re.fullmatch(r"nexyom_app_[0-9a-f]{32}", name):
        raise ValueError("Invalid database name")
    runtime_url = tenant_url(name)
    # When running inside the restricted API container (no POSTGRES_ADMIN_URL), enqueue Pending
    # for the isolated privileged provisioner worker instead of requiring superuser creds in FastAPI.
    if not settings.postgres_admin_url:
        record = ApplicationDatabase(
            application_id=app.id,
            database_name=name,
            encrypted_url=encrypt(runtime_url),
            migration_revision="Pending",
            status="Pending",
        )
        db.add(record)
        db.flush()
        return record
    admin_engine = create_engine(settings.postgres_admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as conn:
            exists = conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :name"), {"name": name}).scalar()
            if not exists:
                conn.execute(text(f'CREATE DATABASE "{name}"'))
    finally:
        admin_engine.dispose()
    migration_url = _tenant_migration_url(name)
    ini_path = Path(__file__).resolve().parents[2] / "alembic" / "tenant.ini"
    config = Config(str(ini_path))
    config.set_main_option("sqlalchemy.url", migration_url.replace("%", "%%"))
    expected_head = resolve_tenant_migration_head(config)
    try:
        command.upgrade(config, "head")
        mig_user = getattr(settings, "migration_db_user", "") or ""
        is_restricted = bool(mig_user and settings.tenant_database_user and settings.tenant_database_user != mig_user)
        if is_restricted:
            _apply_restricted_runtime_grants(migration_url, settings.tenant_database_user)
        applied_rev = get_applied_db_revision(migration_url, version_table="alembic_version") or expected_head
        if is_restricted:
            _verify_runtime_db_access(runtime_url, settings.tenant_database_user, expect_restricted=True)
    except Exception:
        # Never drop an existing database on migration/retry failure; preserve it for safe recovery.
        failed_record = ApplicationDatabase(
            application_id=app.id,
            database_name=name,
            encrypted_url=encrypt(runtime_url),
            migration_revision="Failed",
            status="Failed",
        )
        db.add(failed_record)
        db.flush()
        raise
    record = ApplicationDatabase(
        application_id=app.id,
        database_name=name,
        encrypted_url=encrypt(runtime_url),
        migration_revision=applied_rev,
        status="Ready" if applied_rev == expected_head else "Pending",
    )
    db.add(record)
    db.flush()
    return record


def resolve_app_id(app_id: str | None, central: Session, *, require_explicit: bool | None = None) -> str:
    """Resolve an explicit application ID or slug, or default to primary ONLY in single-application mode."""
    cleaned = str(app_id or "").strip()
    if cleaned and cleaned not in {"global", "default", "primary"}:
        if central is None:
            return cleaned
        app = central.get(Application, cleaned)
        if app:
            return app.id
        by_slug = central.scalar(select(Application).where(Application.slug == cleaned))
        if by_slug:
            return by_slug.id
        # Return raw ID so downstream tenant_db checks return a clean 404 (never silently fall back to primary!)
        return cleaned
    enforce_explicit = (not get_settings().single_application_mode) if require_explicit is None else require_explicit
    if enforce_explicit:
        raise HTTPException(status_code=400, detail="Explicit application identifier is required in multi-application mode")
    app = ensure_primary_application(central)
    return app.id


def resolve_request_app_id(
    request,
    central: Session,
    explicit_app_id: str | None = None,
    actor_subject: str = "system",
    *,
    allow_primary_fallback: bool | None = None,
) -> str:
    """Resolve target application ID from explicit param, X-Nexyom-App-Id header, and query appId.

    Rejects conflicting application identifiers (HTTP 400). In multi-application mode when
    allow_primary_fallback is False, rejects missing identifiers (HTTP 400) instead of falling back to primary.
    """
    candidates: list[str] = []
    if explicit_app_id and str(explicit_app_id).strip() and str(explicit_app_id).strip() not in {"global", "default", "primary"}:
        candidates.append(str(explicit_app_id).strip())
    if request is not None:
        hdrs = getattr(request, "headers", None)
        if hdrs is not None:
            h_val = str(hdrs.get("X-Nexyom-App-Id") or "").strip()
            if h_val and h_val not in {"global", "default", "primary"}:
                candidates.append(h_val)
        if getattr(request, "scope", None) and "query_string" in request.scope:
            q_val = str(request.query_params.get("appId") or "").strip()
            if q_val and q_val not in {"global", "default", "primary"}:
                candidates.append(q_val)
    if candidates:
        resolved = [resolve_app_id(c, central) for c in candidates]
        distinct = set(resolved)
        if len(distinct) > 1:
            raise HTTPException(status_code=400, detail="Conflicting application identifiers supplied")
        return resolved[0]
    fallback_allowed = get_settings().single_application_mode if allow_primary_fallback is None else allow_primary_fallback
    if not fallback_allowed:
        raise HTTPException(status_code=400, detail="Explicit application identifier is required in multi-application mode")
    return ensure_primary_application(central, actor_subject).id


def upgrade_application_database(app: Application, central: Session) -> dict:
    """Apply pending tenant Alembic migrations to one application's PostgreSQL database."""
    from pathlib import Path
    database = central.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app.id))
    if not database:
        database = provision_database(app, central)
        central.commit()
        return {"applicationId": app.id, "databaseName": database.database_name, "revision": database.migration_revision, "status": database.status}
    settings = get_settings()
    central_db_name = make_url(settings.central_database_url).database
    stored_url = decrypt(database.encrypted_url)
    parsed = make_url(stored_url)
    target_url = (getattr(settings, "migration_database_url", "") or settings.central_database_url) if parsed.database == central_db_name else _tenant_migration_url(database.database_name)
    version_table = "alembic_version_tenant" if parsed.database == central_db_name else "alembic_version"
    ini_path = Path(__file__).resolve().parents[2] / "alembic" / "tenant.ini"
    config = Config(str(ini_path))
    config.set_main_option("sqlalchemy.url", target_url.replace("%", "%%"))
    expected_head = resolve_tenant_migration_head(config)
    command.upgrade(config, "head")
    mig_user = getattr(settings, "migration_db_user", "") or ""
    if mig_user and settings.tenant_database_user and settings.tenant_database_user != mig_user:
        _apply_restricted_runtime_grants(target_url, settings.tenant_database_user)
    applied_rev = get_applied_db_revision(target_url, version_table=version_table) or expected_head
    database.migration_revision = applied_rev
    database.status = "Ready" if applied_rev == expected_head else "Pending"
    central.commit()
    return {"applicationId": app.id, "databaseName": database.database_name, "revision": applied_rev, "expectedHead": expected_head, "status": database.status}


def upgrade_all_application_databases(central: Session) -> list[dict]:
    """Apply pending tenant Alembic migrations across all registered applications."""
    apps = central.scalars(select(Application).order_by(Application.created_at.asc())).all()
    results = []
    seen_dbs: set[str] = set()
    for app in apps:
        db_rec = central.scalar(select(ApplicationDatabase).where(ApplicationDatabase.application_id == app.id))
        if db_rec and db_rec.database_name in seen_dbs:
            results.append({"applicationId": app.id, "databaseName": db_rec.database_name, "revision": db_rec.migration_revision, "status": "SharedSkipped"})
            continue
        res = upgrade_application_database(app, central)
        seen_dbs.add(res["databaseName"])
        results.append(res)
    return results


@contextmanager
def tenant_db(app_id: str | None, central: Session, *, require_explicit: bool | None = None):
    settings = get_settings()
    if not app_id or app_id in {"global", "default", "primary"}:
        enforce_explicit = (not settings.single_application_mode) if require_explicit is None else require_explicit
        if enforce_explicit:
            raise HTTPException(status_code=400, detail="Explicit application identifier is required in multi-application mode")
        application = ensure_primary_application(central)
        app_id = application.id
    else:
        application = central.get(Application, app_id)
        if not application:
            application = central.scalar(select(Application).where(Application.slug == app_id))
            if application:
                app_id = application.id
    if not application or application.status not in {"Active", "Draft"}:
        raise HTTPException(status_code=404, detail="Application not found or inactive")

    database = central.scalar(
        select(ApplicationDatabase).where(
            ApplicationDatabase.application_id == app_id,
            ApplicationDatabase.status == "Ready",
        )
    )

    if not database:
        if settings.single_application_mode:
            with CentralSession() as session:
                yield session
            return
        raise HTTPException(status_code=503, detail="Application database unavailable")
    try:
        stored_url = make_url(decrypt(database.encrypted_url))
        central_db_name = make_url(settings.central_database_url).database
        if database.database_name != stored_url.database:
            raise HTTPException(status_code=503, detail="Application database configuration invalid")
        # Support migrated legacy single-app DB sharing central DB seamlessly.
        if stored_url.database == central_db_name:
            with CentralSession() as session:
                yield session
            return
        url = tenant_url(database.database_name)
        with tenant_session_factory(url)() as session:
            yield session
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Authorization data unavailable") from exc
