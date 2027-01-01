FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN groupadd --system nexyom && useradd --system --gid nexyom --create-home nexyom

COPY pyproject.toml ./
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
RUN pip install --no-cache-dir --timeout 120 --retries 5 . \
    && mkdir -p /data/audit_archives \
    && chown -R nexyom:nexyom /app /data/audit_archives

USER nexyom
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/live', timeout=3)"

CMD ["sh", "-c", "CENTRAL_DATABASE_URL=\"${MIGRATION_DATABASE_URL:-$CENTRAL_DATABASE_URL}\" TENANT_DATABASE_USER=\"${MIGRATION_DB_USER:-$TENANT_DATABASE_USER}\" TENANT_DATABASE_PASSWORD=\"${MIGRATION_DB_PASSWORD:-$TENANT_DATABASE_PASSWORD}\" alembic -c alembic.ini upgrade head && CENTRAL_DATABASE_URL=\"${MIGRATION_DATABASE_URL:-$CENTRAL_DATABASE_URL}\" TENANT_DATABASE_USER=\"${MIGRATION_DB_USER:-$TENANT_DATABASE_USER}\" TENANT_DATABASE_PASSWORD=\"${MIGRATION_DB_PASSWORD:-$TENANT_DATABASE_PASSWORD}\" python -c 'from app.core.db import CentralSession; from app.services.tenants import upgrade_all_application_databases; db = CentralSession(); upgrade_all_application_databases(db); db.close()' && unset MIGRATION_DATABASE_URL MIGRATION_DB_USER MIGRATION_DB_PASSWORD && if [ \"${ALLOW_DYNAMIC_TENANT_PROVISIONING:-false}\" != \"true\" ]; then unset POSTGRES_ADMIN_URL; fi && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]
