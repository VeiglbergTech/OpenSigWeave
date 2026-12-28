"""Persist reductions in browser session lifetime without changing signed expiry."""
from alembic import op
import sqlalchemy as sa

revision = "0031_session_effective_ceiling"
down_revision = "0030_idp_browser_sessions"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("browser_sessions", sa.Column("effective_expires_at", sa.Integer(), nullable=True))
    op.execute("UPDATE browser_sessions SET effective_expires_at = expires_at")

def downgrade():
    # Older code cannot enforce reduced ceilings independently of signed cookies.
    # Revoke affected sessions rather than resurrecting their former lifetime.
    op.execute("DELETE FROM browser_sessions WHERE effective_expires_at < expires_at")
    with op.batch_alter_table("browser_sessions") as batch:
        batch.drop_column("effective_expires_at")
