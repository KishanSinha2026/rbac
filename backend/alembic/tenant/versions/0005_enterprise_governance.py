"""Enterprise governance extensions: external grants, service accounts, break-glass, role-policies, webhooks, revoked tokens."""
from alembic import op
import sqlalchemy as sa
from app.core.db import TenantBase
from app.models import tenant  # noqa: F401


revision = "tenant_0005"
down_revision = "tenant_0004"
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
    TenantBase.metadata.create_all(bind=bind, checkfirst=True)
    inspector = sa.inspect(bind)

    # Policy extensions: tenant boundary, OAuth scopes, external capabilities
    _add_column_if_missing(inspector, "policies", sa.Column("tenant_key", sa.String(120), nullable=True))
    _add_column_if_missing(inspector, "policies", sa.Column("oauth_scopes", sa.JSON(), nullable=False, server_default="[]"))
    _add_column_if_missing(inspector, "policies", sa.Column("external_capabilities", sa.JSON(), nullable=False, server_default="[]"))

    # Audit & Decision traceability: separate actor vs subject, tenant_key, policy_id
    _add_column_if_missing(inspector, "audit_events", sa.Column("subject", sa.String(180), nullable=True))
    _add_column_if_missing(inspector, "audit_events", sa.Column("tenant_key", sa.String(120), nullable=True))
    _add_column_if_missing(inspector, "audit_events", sa.Column("policy_id", sa.String(36), nullable=True))
    _add_column_if_missing(inspector, "authorization_decisions", sa.Column("actor", sa.String(180), nullable=True))
    _add_column_if_missing(inspector, "authorization_decisions", sa.Column("tenant_key", sa.String(120), nullable=True))


def downgrade():
    # Preserve governance grants, break-glass history, revocation records, and audit data.
    pass
