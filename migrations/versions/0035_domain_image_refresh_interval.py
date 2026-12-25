"""Store the refresh interval for URL-imported images per domain."""
from alembic import op
import sqlalchemy as sa

revision = "0035_domain_image_refresh"
down_revision = "0034_adapter_registration"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "domains",
        sa.Column(
            "image_refresh_interval_minutes", sa.Integer(),
            sa.CheckConstraint("image_refresh_interval_minutes > 0", name="ck_domain_image_refresh_interval"),
            nullable=False, server_default="15",
        ),
    )


def downgrade():
    op.drop_column("domains", "image_refresh_interval_minutes")
