"""Persist non-secret Mailcow bootstrap settings without changing host state."""
from alembic import op
import sqlalchemy as sa

revision = "0027_adapter_bootstrap"
down_revision = "0026_additive_roles"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("system_setup", sa.Column("adapter_bootstrap", sa.JSON(), nullable=True))


def downgrade() -> None:
    # The old UI cannot represent the independent release pin. Refuse silent
    # loss of an approved configuration; operators can explicitly clear it.
    table = sa.table("system_setup", sa.column("adapter_bootstrap", sa.JSON()))
    bind = op.get_bind()
    rows = bind.execute(sa.select(table.c.adapter_bootstrap)).scalars()
    if any(value is not None for value in rows):
        raise RuntimeError("Clear saved adapter bootstrap settings before downgrading")
    op.drop_column("system_setup", "adapter_bootstrap")
