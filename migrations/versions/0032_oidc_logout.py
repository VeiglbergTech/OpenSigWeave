"""Add provider-scoped OIDC logout correlation and replay protection."""
from alembic import op
import sqlalchemy as sa

revision = "0032_oidc_logout"
down_revision = "0031_session_effective_ceiling"
branch_labels = None
depends_on = None

def upgrade():
    for table in ("browser_sessions", "pending_browser_authentications"):
        op.add_column(table, sa.Column("oidc_subject_hash", sa.String(64), nullable=True))
        op.add_column(table, sa.Column("oidc_sid_hash", sa.String(64), nullable=True))
    op.create_table("oidc_logout_replays",
                    sa.Column("token_hash", sa.String(64), primary_key=True),
                    sa.Column("expires_at", sa.Integer(), nullable=False))
    op.create_index("ix_oidc_logout_replays_expires_at", "oidc_logout_replays", ["expires_at"])

def downgrade():
    op.drop_table("oidc_logout_replays")
    for table in ("pending_browser_authentications", "browser_sessions"):
        with op.batch_alter_table(table) as batch:
            batch.drop_column("oidc_sid_hash")
            batch.drop_column("oidc_subject_hash")
