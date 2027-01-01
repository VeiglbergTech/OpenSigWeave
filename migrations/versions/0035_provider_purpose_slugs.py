"""Scope identity-provider slugs to web login and user provisioning."""
from alembic import op
import sqlalchemy as sa

revision = "0035_provider_purpose_slugs"
down_revision = "0034_adapter_registration"
branch_labels = None
depends_on = None


def upgrade():
    # Purely additive: IDs, assignments, sessions and .idp directories keep
    # their existing key. No table rebuild, so SQLite cannot cascade children.
    op.add_column("identity_providers", sa.Column("web_slug", sa.String(64), nullable=True))
    op.add_column("identity_providers", sa.Column("provisioning_slug", sa.String(64), nullable=True))
    # Every existing provider keeps each purpose it could already serve.
    op.execute(sa.text("UPDATE identity_providers SET web_slug = id"))
    op.execute(sa.text(
        "UPDATE identity_providers SET provisioning_slug = id WHERE provider_type <> 'oidc'"))
    op.create_index("uq_identity_providers_web_slug", "identity_providers",
                    ["web_slug"], unique=True)
    op.create_index("uq_identity_providers_provisioning_slug", "identity_providers",
                    ["provisioning_slug"], unique=True)


def downgrade():
    # The previous release routes callbacks by ID and cannot represent a slug
    # that differs from it. Refuse before changing any schema.
    renamed = op.get_bind().execute(sa.text(
        "SELECT count(*) FROM identity_providers "
        "WHERE COALESCE(web_slug, id) <> id OR COALESCE(provisioning_slug, id) <> id"
    )).scalar()
    if renamed:
        raise RuntimeError("Cannot downgrade while providers share a slug across purposes")
    op.drop_index("uq_identity_providers_provisioning_slug", table_name="identity_providers")
    op.drop_index("uq_identity_providers_web_slug", table_name="identity_providers")
    op.drop_column("identity_providers", "provisioning_slug")
    op.drop_column("identity_providers", "web_slug")
