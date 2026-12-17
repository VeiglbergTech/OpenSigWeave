"""Fix local administrator standard duration without prolonging issued sessions."""
from alembic import op

revision = "0033_fixed_local_session"
down_revision = "0032_oidc_logout"
branch_labels = None
depends_on = None


def upgrade():
    # Keep every previously applied ceiling, including earlier short settings.
    # An invalid extension is disabled instead of silently granting more time.
    op.execute("""
        UPDATE browser_sessions SET effective_expires_at = CASE
            WHEN COALESCE(effective_expires_at, expires_at) < issued_at + 3600
                THEN COALESCE(effective_expires_at, expires_at)
            ELSE issued_at + 3600 END
        WHERE auth_source = 'local' AND issued_at IS NOT NULL
          AND (session_type IS NULL OR session_type <> 'remember'
               OR NOT EXISTS (
                   SELECT 1 FROM browser_session_settings
                   WHERE id = 1 AND offer_remember_me = true
                     AND remember_duration_seconds > 3600))
    """)
    op.execute("""
        UPDATE browser_session_settings SET duration_seconds = 3600,
            offer_remember_me = CASE WHEN remember_duration_seconds > 3600
                THEN offer_remember_me ELSE false END,
            remember_duration_seconds = CASE WHEN remember_duration_seconds > 3600
                THEN remember_duration_seconds ELSE 28800 END
        WHERE id = 1
    """)


def downgrade():
    # Intentionally retain the one-hour policy and reduced ceilings.
    # Restoring a former, longer lifetime would resurrect revoked time.
    pass
