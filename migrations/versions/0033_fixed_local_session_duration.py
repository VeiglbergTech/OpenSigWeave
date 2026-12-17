"""Fix local administrator session to one hour without Remember me."""
from alembic import op

revision = "0033_fixed_local_session"
down_revision = "0032_oidc_logout"
branch_labels = None
depends_on = None


def upgrade():
    # Keep every previously applied ceiling, including earlier short settings.
    op.execute("""
        UPDATE browser_sessions SET effective_expires_at = CASE
            WHEN COALESCE(effective_expires_at, expires_at) < issued_at + 3600
                THEN COALESCE(effective_expires_at, expires_at)
            ELSE issued_at + 3600 END
        WHERE auth_source = 'local' AND issued_at IS NOT NULL
    """)
    op.execute("DELETE FROM pending_browser_authentications WHERE auth_source = 'local'")
    op.execute("""
        UPDATE browser_session_settings SET duration_seconds = 3600,
            offer_remember_me = false, remember_duration_seconds = 28800
        WHERE id = 1
    """)


def downgrade():
    # Retain the one-hour policy and reduced ceilings; never resurrect time.
    pass
