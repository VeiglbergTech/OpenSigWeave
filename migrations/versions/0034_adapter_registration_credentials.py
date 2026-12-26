"""Add adapter registration tokens and per-adapter credentials tables."""
from alembic import op
import sqlalchemy as sa

revision = "0034_adapter_registration"
down_revision = "0033_fixed_local_session"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "adapter_registration_tokens",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("token_prefix", sa.String(length=16), nullable=False, index=True),
        sa.Column("token_salt", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("adapter_id", sa.String(length=64), nullable=False, index=True),
        sa.Column("adapter_type", sa.String(length=32), nullable=False, server_default="mailcow_rspamd"),
        sa.Column("action", sa.String(length=16), nullable=False, server_default="install"),
        sa.Column("target_root", sa.String(length=512), nullable=False),
        sa.Column("config_revision", sa.String(length=64), nullable=False),
        sa.Column("replaces_credential_id", sa.String(length=32), nullable=True),
        sa.Column("created_by", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "adapter_credentials",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("adapter_id", sa.String(length=64), nullable=False, index=True),
        sa.Column("adapter_type", sa.String(length=32), nullable=False, server_default="mailcow_rspamd"),
        sa.Column("target_root", sa.String(length=512), nullable=False),
        sa.Column("secret_prefix", sa.String(length=16), nullable=False, index=True),
        sa.Column("secret_salt", sa.String(length=32), nullable=False),
        sa.Column("secret_hash", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="active"),
        sa.Column(
            "scopes",
            sa.String(length=255),
            nullable=False,
            server_default="adapter:status,adapter:policy,adapter:signatures,adapter:config,adapter:manifest,adapter:compatibility,adapter:self_revoke",
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.String(length=120), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status IN ('active', 'revoked')", name="ck_adapter_credential_status"),
    )


def downgrade():
    op.drop_table("adapter_credentials")
    op.drop_table("adapter_registration_tokens")
