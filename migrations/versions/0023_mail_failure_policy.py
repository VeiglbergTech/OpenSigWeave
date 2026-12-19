"""Persist administrator's desired Enabled/Disabled mailserver Failure Policy.

The Mailcow host remains authoritative until the operator explicitly applies
the generated setup instructions. Legacy managed hosts defaulted to Enabled;
existing local host configuration is never changed by this migration.
"""
from alembic import op
import sqlalchemy as sa

revision = "0023_mail_failure_policy"
down_revision = "0022_domain_signature_required"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "system_setup",
        sa.Column("failure_policy", sa.String(16), nullable=False,
                  server_default="enabled"),
    )


def downgrade() -> None:
    op.drop_column("system_setup", "failure_policy")
