"""Enterprise governance extensions: external grants, service accounts, break-glass, role-policies, webhooks, revoked tokens."""
from alembic import op
import sqlalchemy as sa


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
    inspector = sa.inspect(bind)
    existing = set(inspector.get_table_names())
    if "external_access_grants" not in existing:
        op.create_table(
            "external_access_grants",
            sa.Column("tenant_key", sa.String(120), nullable=True),
            sa.Column("connector", sa.String(64), nullable=False),
            sa.Column("principal_type", sa.String(32), nullable=False),
            sa.Column("principal_id", sa.String(180), nullable=False),
            sa.Column("scope_key", sa.String(180), nullable=False),
            sa.Column("resource_boundary", sa.String(500), nullable=False),
            sa.Column("oauth_scopes", sa.JSON(), nullable=False),
            sa.Column("effect", sa.String(10), nullable=False),
            sa.Column("max_ttl_seconds", sa.Integer(), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("granted_by", sa.String(180), nullable=False),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_by", sa.String(180), nullable=True),
            sa.Column("revoked_reason", sa.Text(), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_external_access_grants_connector", "external_access_grants", ["connector"], unique=False)
        op.create_index("ix_external_access_grants_tenant_key", "external_access_grants", ["tenant_key"], unique=False)
        op.create_index("ix_ext_grant_lookup", "external_access_grants", ["connector", "principal_type", "principal_id"], unique=False)
    if "external_connector_scopes" not in existing:
        op.create_table(
            "external_connector_scopes",
            sa.Column("connector", sa.String(64), nullable=False),
            sa.Column("scope_key", sa.String(180), nullable=False),
            sa.Column("display_name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("action_type", sa.String(32), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("connector", "scope_key", name="uq_connector_scope_key"),
        )
        op.create_index("ix_external_connector_scopes_connector", "external_connector_scopes", ["connector"], unique=False)
    if "lifecycle_webhooks" not in existing:
        op.create_table(
            "lifecycle_webhooks",
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("url", sa.String(500), nullable=False),
            sa.Column("events", sa.JSON(), nullable=False),
            sa.Column("encrypted_secret", sa.Text(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("last_status", sa.String(24), nullable=True),
            sa.Column("last_sent_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_message", sa.Text(), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "revoked_tokens" not in existing:
        op.create_table(
            "revoked_tokens",
            sa.Column("jti", sa.String(180), nullable=False, unique=True),
            sa.Column("subject", sa.String(180), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("revoked_by", sa.String(180), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_revoked_tokens_jti", "revoked_tokens", ["jti"], unique=True)
    if "service_accounts" not in existing:
        op.create_table(
            "service_accounts",
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("client_id", sa.String(120), nullable=False, unique=True),
            sa.Column("client_secret_prefix", sa.String(24), nullable=True),
            sa.Column("client_secret_hash", sa.String(128), nullable=True),
            sa.Column("tenant_key", sa.String(120), nullable=True),
            sa.Column("workload_issuer", sa.String(500), nullable=True),
            sa.Column("workload_subject", sa.String(240), nullable=True),
            sa.Column("allowed_audiences", sa.JSON(), nullable=False),
            sa.Column("oauth_scopes", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_by", sa.String(180), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_service_accounts_tenant_key", "service_accounts", ["tenant_key"], unique=False)
    if "role_policies" not in existing:
        op.create_table(
            "role_policies",
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
            sa.Column("policy_id", sa.String(36), sa.ForeignKey("policies.id", ondelete="CASCADE"), nullable=False),
            sa.Column("attached_by", sa.String(180), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("role_id", "policy_id", name="uq_role_policy"),
        )
        op.create_index("ix_role_policies_policy_id", "role_policies", ["policy_id"], unique=False)
        op.create_index("ix_role_policies_role_id", "role_policies", ["role_id"], unique=False)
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
