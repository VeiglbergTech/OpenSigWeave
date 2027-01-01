"""Per-IdP browser-session policies, fixed issued bounds and pending-login storage.

The former global row becomes the local policy and seeds existing Web Interface
providers. Pre-upgrade session rows are never extended. All changes are additive.
"""
from alembic import op
import sqlalchemy as sa

revision = "0030_idp_browser_sessions"
down_revision = "0029_domain_image_mode"
branch_labels = None
depends_on = None

DURATIONS = (900, 1800, 3600, 28800, 86400, 604800, 2592000)

def upgrade():
    bind = op.get_bind()
    with op.batch_alter_table("browser_session_settings") as batch:
        batch.add_column(sa.Column("remember_duration_seconds", sa.Integer(), nullable=False, server_default="28800"))
    with op.batch_alter_table("browser_sessions") as batch:
        batch.add_column(sa.Column("issued_at", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("auth_source", sa.String(16), nullable=True))
        batch.add_column(sa.Column("auth_provider_id", sa.String(64), nullable=True))
        batch.add_column(sa.Column("session_type", sa.String(16), nullable=True))
    op.create_table("idp_browser_session_policies",
        sa.Column("provider_id", sa.String(64), sa.ForeignKey("identity_providers.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("duration_seconds", sa.Integer(), nullable=False, server_default="3600"),
        sa.Column("offer_remember_me", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("remember_duration_seconds", sa.Integer(), nullable=False, server_default="28800"),
        sa.CheckConstraint("duration_seconds IN (900,1800,3600,28800,86400,604800,2592000)", name="ck_idp_session_duration"),
        sa.CheckConstraint("remember_duration_seconds IN (900,1800,3600,28800,86400,604800,2592000)", name="ck_idp_remember_duration"),
        sa.CheckConstraint("(NOT offer_remember_me) OR (remember_duration_seconds > duration_seconds)", name="ck_idp_remember_longer"),
    )
    op.create_table("pending_browser_authentications",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column("sealed_identity", sa.String(), nullable=False),
        sa.Column("expires_at", sa.Integer(), nullable=False),
        sa.Column("auth_source", sa.String(16), nullable=False),
        sa.Column("auth_provider_id", sa.String(64), nullable=True),
    )
    op.create_index("ix_pending_browser_authentications_expires_at",
                    "pending_browser_authentications", ["expires_at"])
    legacy = bind.execute(sa.text(
        "SELECT duration_seconds, offer_remember_me FROM browser_session_settings WHERE id=1"
    )).one_or_none()
    duration = legacy[0] if legacy and legacy[0] in DURATIONS else 3600
    remembered = next((v for v in DURATIONS if v > duration), duration)
    offered = bool(legacy[1]) and remembered > duration if legacy else False
    bind.execute(sa.text(
        "UPDATE browser_session_settings SET remember_duration_seconds=:remember WHERE id=1"
    ), {"remember": remembered})
    providers = bind.execute(sa.text("SELECT id FROM identity_providers")).scalars().all()
    for pid in providers:
        bind.execute(sa.text(
            "INSERT INTO idp_browser_session_policies "
            "(provider_id,duration_seconds,offer_remember_me,remember_duration_seconds) "
            "VALUES (:id,:duration,:offered,:remember)"
        ), {"id": pid, "duration": duration, "offered": offered, "remember": remembered})


def downgrade():
    bind = op.get_bind()
    # Existing multi-IdP policies cannot be faithfully represented by one
    # historic row. Require an explicit compatible manual reconciliation.
    policies = bind.execute(sa.text(
        "SELECT duration_seconds, offer_remember_me FROM idp_browser_session_policies"
    )).all()
    local = bind.execute(sa.text(
        "SELECT duration_seconds, offer_remember_me FROM browser_session_settings WHERE id=1"
    )).one_or_none()
    if policies and (local is None or any(tuple(p) != tuple(local) for p in policies)):
        raise RuntimeError("Cannot downgrade differing per-provider browser session policies")
    if bind.execute(sa.text("SELECT count(*) FROM pending_browser_authentications")).scalar():
        raise RuntimeError("Cannot downgrade while pending authentications exist")
    if bind.execute(sa.text(
        "SELECT count(*) FROM browser_sessions WHERE session_type='remember'"
    )).scalar():
        raise RuntimeError("Cannot downgrade while extended browser sessions exist")
    op.drop_index("ix_pending_browser_authentications_expires_at", table_name="pending_browser_authentications")
    op.drop_table("pending_browser_authentications")
    op.drop_table("idp_browser_session_policies")
    with op.batch_alter_table("browser_sessions") as batch:
        batch.drop_column("session_type")
        batch.drop_column("auth_provider_id")
        batch.drop_column("auth_source")
        batch.drop_column("issued_at")
    with op.batch_alter_table("browser_session_settings") as batch:
        batch.drop_column("remember_duration_seconds")
