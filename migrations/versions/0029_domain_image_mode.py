"""Add domain-local image delivery mode; CID is the default."""
from alembic import op
import sqlalchemy as sa

revision = "0029_domain_image_mode"
down_revision = "0028_adapter_status"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "domains",
        sa.Column("inline_image_mode", sa.String(8),
                  sa.CheckConstraint("inline_image_mode IN ('cid', 'external')", name="ck_domain_inline_image_mode"),
                  nullable=False, server_default="cid"),
    )


def downgrade():
    op.drop_column("domains", "inline_image_mode")
