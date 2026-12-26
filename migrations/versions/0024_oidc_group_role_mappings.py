"""Add deny-by-default OIDC provider-scoped role mappings; never seed grants."""
from alembic import op
import sqlalchemy as sa

revision = "0024_oidc_group_roles"
down_revision = "0023_mail_failure_policy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if sa.inspect(bind).has_table("oidc_group_role_mappings"):
        return
    op.create_table(
        "oidc_group_role_mappings",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("provider_id", sa.String(64), sa.ForeignKey("identity_providers.id", ondelete="CASCADE"), nullable=False),
        sa.Column("group_value", sa.String(255), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("provider_id", "group_value", name="uq_oidc_mapping_provider_group"),
        sa.CheckConstraint("role IN ('signature_user', 'administrator')", name="ck_oidc_mapping_supported_role"),
    )
    op.create_index("ix_oidc_group_role_mappings_provider_id", "oidc_group_role_mappings", ["provider_id"])


def downgrade() -> None:
    if sa.inspect(op.get_bind()).has_table("oidc_group_role_mappings"):
        op.drop_index("ix_oidc_group_role_mappings_provider_id", table_name="oidc_group_role_mappings")
        op.drop_table("oidc_group_role_mappings")
