"""Persistent two-option browser session configuration; upgrade defaults to one hour."""
from alembic import op
import sqlalchemy as sa

revision = "0025_browser_sessions"
down_revision = "0024_oidc_group_roles"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "browser_session_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("duration_seconds", sa.Integer(), nullable=False, server_default="3600"),
        sa.Column("offer_remember_me", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.CheckConstraint("duration_seconds IN (900,1800,3600,28800,86400,604800,2592000)",
                           name="ck_browser_session_duration"),
    )
    op.create_table(
        "browser_sessions",
        sa.Column("session_hash", sa.String(64), primary_key=True),
        sa.Column("expires_at", sa.Integer(), nullable=False),
    )
    op.create_index("ix_browser_sessions_expires_at", "browser_sessions", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_browser_sessions_expires_at", table_name="browser_sessions")
    op.drop_table("browser_sessions")
    op.drop_table("browser_session_settings")
