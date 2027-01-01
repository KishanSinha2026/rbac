"""Initial central platform schema (frozen, ORM-independent).

Revision ID: central_0001
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "central_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "applications" not in existing:
        op.create_table(
            "applications",
            sa.Column("slug", sa.String(100), nullable=False, unique=True),
            sa.Column("owner_subject", sa.String(180), nullable=False),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_applications_status", "applications", ["status"], unique=False)
        op.create_index("ix_applications_owner_subject", "applications", ["owner_subject"], unique=False)
        op.create_index("ix_applications_name", "applications", ["name"], unique=False)
    if "platform_audit_logs" not in existing:
        op.create_table(
            "platform_audit_logs",
            sa.Column("time", sa.DateTime(timezone=True), nullable=False),
            sa.Column("actor_subject", sa.String(180), nullable=False),
            sa.Column("action", sa.String(180), nullable=False),
            sa.Column("target", sa.String(180), nullable=False),
            sa.Column("result", sa.String(30), nullable=False),
            sa.Column("metadata_json", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
        )
        op.create_index("ix_platform_audit_time_actor", "platform_audit_logs", ["time", "actor_subject"], unique=False)
    if "platform_roles" not in existing:
        op.create_table(
            "platform_roles",
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("name", name="uq_platform_role_name"),
        )
        op.create_index("ix_platform_roles_status", "platform_roles", ["status"], unique=False)
        op.create_index("ix_platform_roles_name", "platform_roles", ["name"], unique=False)
    if "platform_settings" not in existing:
        op.create_table(
            "platform_settings",
            sa.Column("key", sa.String(120), nullable=False, unique=True),
            sa.Column("value", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "platform_users" not in existing:
        op.create_table(
            "platform_users",
            sa.Column("subject", sa.String(180), nullable=False, unique=True),
            sa.Column("email", sa.String(320), nullable=True),
            sa.Column("display_name", sa.String(180), nullable=True),
            sa.Column("active", sa.Boolean(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_platform_users_email", "platform_users", ["email"], unique=False)
    if "application_databases" not in existing:
        op.create_table(
            "application_databases",
            sa.Column("application_id", sa.String(36), sa.ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, unique=True),
            sa.Column("database_name", sa.String(63), nullable=False, unique=True),
            sa.Column("encrypted_url", sa.Text(), nullable=False),
            sa.Column("migration_revision", sa.String(80), nullable=True),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "identity_providers" not in existing:
        op.create_table(
            "identity_providers",
            sa.Column("alias", sa.String(120), nullable=False, unique=True),
            sa.Column("encrypted_secret", sa.Text(), nullable=True),
            sa.Column("name", sa.String(180), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("status", sa.String(24), nullable=False),
            sa.Column("type", sa.String(80), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("tags", sa.JSON(), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_identity_providers_status", "identity_providers", ["status"], unique=False)
        op.create_index("ix_identity_providers_name", "identity_providers", ["name"], unique=False)
    if "platform_role_assignments" not in existing:
        op.create_table(
            "platform_role_assignments",
            sa.Column("user_id", sa.String(36), sa.ForeignKey("platform_users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("role_id", sa.String(36), sa.ForeignKey("platform_roles.id", ondelete="CASCADE"), nullable=False),
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("user_id", "role_id", name="uq_platform_role_assignment"),
        )
        op.create_index("ix_platform_role_assignments_user_id", "platform_role_assignments", ["user_id"], unique=False)


def downgrade():
    pass
