"""Add multi-application support, IdP reuse, capability flags, and user invitations.

Revision ID: central_0008
Revises: central_0007
"""
from alembic import op
import sqlalchemy as sa


revision = "central_0008"
down_revision = "central_0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    app_cols = {c["name"] for c in insp.get_columns("applications")}
    if "onboarding_state" not in app_cols:
        op.add_column("applications", sa.Column("onboarding_state", sa.JSON(), nullable=False, server_default="{}"))

    idp_cols = {c["name"] for c in insp.get_columns("identity_providers")}
    if "default_for_console" not in idp_cols:
        op.add_column("identity_providers", sa.Column("default_for_console", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    if "supports_auth" not in idp_cols:
        op.add_column("identity_providers", sa.Column("supports_auth", sa.Boolean(), nullable=False, server_default=sa.text("true")))
    if "supports_directory_sync" not in idp_cols:
        op.add_column("identity_providers", sa.Column("supports_directory_sync", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    if "supports_provisioning" not in idp_cols:
        op.add_column("identity_providers", sa.Column("supports_provisioning", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    if "application_id" not in idp_cols:
        op.add_column("identity_providers", sa.Column("application_id", sa.String(length=36), sa.ForeignKey("applications.id", ondelete="SET NULL"), nullable=True))
        op.create_index("ix_identity_providers_application_id", "identity_providers", ["application_id"])

    existing_tables = set(insp.get_table_names())
    if "application_identity_providers" not in existing_tables:
        op.create_table(
            "application_identity_providers",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("application_id", sa.String(length=36), sa.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False),
            sa.Column("identity_provider_id", sa.String(length=36), sa.ForeignKey("identity_providers.id", ondelete="CASCADE"), nullable=False),
            sa.Column("usage", sa.String(length=40), nullable=False, server_default="auth"),
            sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.text("false")),
            sa.Column("config_override", sa.JSON(), nullable=False, server_default="{}"),
            sa.UniqueConstraint("application_id", "identity_provider_id", name="uq_app_idp_link"),
        )
        op.create_index("ix_application_identity_providers_application_id", "application_identity_providers", ["application_id"])
        op.create_index("ix_application_identity_providers_identity_provider_id", "application_identity_providers", ["identity_provider_id"])

    if "user_invitations" not in existing_tables:
        op.create_table(
            "user_invitations",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("email", sa.String(length=320), nullable=False),
            sa.Column("display_name", sa.String(length=180), nullable=False, server_default=""),
            sa.Column("application_id", sa.String(length=36), sa.ForeignKey("applications.id", ondelete="CASCADE"), nullable=True),
            sa.Column("role_id", sa.String(length=36), nullable=True),
            sa.Column("scope_instance_id", sa.String(length=36), nullable=True),
            sa.Column("token_hash", sa.String(length=128), nullable=False, unique=True),
            sa.Column("status", sa.String(length=24), nullable=False, server_default="Pending"),
            sa.Column("invited_by", sa.String(length=180), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("accepted_subject", sa.String(length=180), nullable=True),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_user_invitations_email", "user_invitations", ["email"])
        op.create_index("ix_user_invitations_application_id", "user_invitations", ["application_id"])
        op.create_index("ix_user_invitations_token_hash", "user_invitations", ["token_hash"], unique=True)


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing_tables = set(insp.get_table_names())
    if "user_invitations" in existing_tables:
        op.drop_table("user_invitations")
    if "application_identity_providers" in existing_tables:
        op.drop_table("application_identity_providers")
    idp_cols = {c["name"] for c in insp.get_columns("identity_providers")}
    for col in ("application_id", "supports_provisioning", "supports_directory_sync", "supports_auth", "default_for_console"):
        if col in idp_cols:
            op.drop_column("identity_providers", col)
    app_cols = {c["name"] for c in insp.get_columns("applications")}
    if "onboarding_state" in app_cols:
        op.drop_column("applications", "onboarding_state")
