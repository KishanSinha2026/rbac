"""Ensure governance tables exist across unified and per-application tenant databases.

Revision ID: tenant_0008
Revises: tenant_0007
"""
from alembic import op
import sqlalchemy as sa


revision = "tenant_0008"
down_revision = "tenant_0007"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if not inspector.has_table("role_policies"):
        op.create_table(
            "role_policies",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), nullable=False),
            sa.Column("policy_id", sa.String(36), sa.ForeignKey("policies.id", ondelete="CASCADE"), nullable=False),
            sa.Column("attached_by", sa.String(180), nullable=False, server_default="system"),
            sa.UniqueConstraint("role_id", "policy_id", name="uq_role_policy"),
        )
        op.create_index("ix_role_policies_role_id", "role_policies", ["role_id"])
        op.create_index("ix_role_policies_policy_id", "role_policies", ["policy_id"])

    if not inspector.has_table("service_accounts"):
        op.create_table(
            "service_accounts",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False, server_default=""),
            sa.Column("client_id", sa.String(120), nullable=False, unique=True),
            sa.Column("client_secret_prefix", sa.String(24), nullable=True),
            sa.Column("client_secret_hash", sa.String(128), nullable=True),
            sa.Column("tenant_key", sa.String(120), nullable=True),
            sa.Column("workload_issuer", sa.String(500), nullable=True),
            sa.Column("workload_subject", sa.String(240), nullable=True),
            sa.Column("allowed_audiences", sa.JSON(), nullable=False, server_default="[]"),
            sa.Column("oauth_scopes", sa.JSON(), nullable=False, server_default="[]"),
            sa.Column("status", sa.String(24), nullable=False, server_default="Active"),
            sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_by", sa.String(180), nullable=False, server_default="system"),
        )
        op.create_index("ix_service_accounts_tenant_key", "service_accounts", ["tenant_key"])

    if not inspector.has_table("break_glass_requests"):
        op.create_table(
            "break_glass_requests",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("tenant_key", sa.String(120), nullable=True),
            sa.Column("kind", sa.String(24), nullable=False, server_default="break_glass"),
            sa.Column("requester_subject", sa.String(180), nullable=False),
            sa.Column("target_subject", sa.String(180), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("scope_value", sa.String(180), nullable=False, server_default=""),
            sa.Column("requested_role_id", sa.String(36), nullable=True),
            sa.Column("requested_scopes", sa.JSON(), nullable=False, server_default="[]"),
            sa.Column("duration_minutes", sa.Integer(), nullable=False, server_default="30"),
            sa.Column("status", sa.String(24), nullable=False, server_default="Pending"),
            sa.Column("approver_subject", sa.String(180), nullable=True),
            sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_by", sa.String(180), nullable=True),
            sa.Column("decision_note", sa.Text(), nullable=True),
        )
        op.create_index("ix_break_glass_requests_tenant_key", "break_glass_requests", ["tenant_key"])
        op.create_index("ix_break_glass_requests_requester_subject", "break_glass_requests", ["requester_subject"])
        op.create_index("ix_break_glass_requests_target_subject", "break_glass_requests", ["target_subject"])
        op.create_index("ix_break_glass_requests_status", "break_glass_requests", ["status"])

    if not inspector.has_table("revoked_tokens"):
        op.create_table(
            "revoked_tokens",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("jti", sa.String(180), nullable=False, unique=True),
            sa.Column("subject", sa.String(180), nullable=False, server_default=""),
            sa.Column("reason", sa.Text(), nullable=False, server_default=""),
            sa.Column("revoked_by", sa.String(180), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_revoked_tokens_jti", "revoked_tokens", ["jti"])

    if not inspector.has_table("lifecycle_webhooks"):
        op.create_table(
            "lifecycle_webhooks",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("url", sa.String(500), nullable=False),
            sa.Column("events", sa.JSON(), nullable=False, server_default="[]"),
            sa.Column("encrypted_secret", sa.Text(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("last_status", sa.String(24), nullable=True),
            sa.Column("last_sent_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_message", sa.Text(), nullable=True),
        )

    if not inspector.has_table("external_connector_scopes"):
        op.create_table(
            "external_connector_scopes",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("connector", sa.String(64), nullable=False),
            sa.Column("scope_key", sa.String(180), nullable=False),
            sa.Column("display_name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False, server_default=""),
            sa.Column("action_type", sa.String(32), nullable=False, server_default="read"),
            sa.Column("status", sa.String(24), nullable=False, server_default="Active"),
            sa.UniqueConstraint("connector", "scope_key", name="uq_connector_scope_key"),
        )
        op.create_index("ix_external_connector_scopes_connector", "external_connector_scopes", ["connector"])

    if not inspector.has_table("external_access_grants"):
        op.create_table(
            "external_access_grants",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("tenant_key", sa.String(120), nullable=True),
            sa.Column("connector", sa.String(64), nullable=False),
            sa.Column("principal_type", sa.String(32), nullable=False),
            sa.Column("principal_id", sa.String(180), nullable=False),
            sa.Column("scope_key", sa.String(180), nullable=False),
            sa.Column("resource_boundary", sa.String(500), nullable=False, server_default="*"),
            sa.Column("oauth_scopes", sa.JSON(), nullable=False, server_default="[]"),
            sa.Column("effect", sa.String(10), nullable=False, server_default="Allow"),
            sa.Column("max_ttl_seconds", sa.Integer(), nullable=False, server_default="900"),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("status", sa.String(24), nullable=False, server_default="Active"),
            sa.Column("granted_by", sa.String(180), nullable=False),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_by", sa.String(180), nullable=True),
            sa.Column("revoked_reason", sa.Text(), nullable=True),
        )
        op.create_index("ix_external_access_grants_tenant_key", "external_access_grants", ["tenant_key"])
        op.create_index("ix_external_access_grants_connector", "external_access_grants", ["connector"])
        op.create_index("ix_ext_grant_lookup", "external_access_grants", ["connector", "principal_type", "principal_id"])


def downgrade():
    # Preserve governance, revocation, and policy-link records.
    pass
