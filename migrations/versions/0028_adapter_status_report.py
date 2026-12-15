"""Add bounded host-reported adapter status without changing desired settings."""
from alembic import op
import sqlalchemy as sa

revision = "0028_adapter_status"
down_revision = "0027_adapter_bootstrap"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("system_setup", sa.Column("adapter_status_report", sa.JSON(), nullable=True))


def downgrade() -> None:
    # Derived diagnostics are disposable; no host configuration is changed.
    op.drop_column("system_setup", "adapter_status_report")
