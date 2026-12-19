"""Add additive five-role IdP mappings and independent mail provisioning grants.

The migration never seeds roles or provisioning access and preserves existing
OIDC administrator/signature_user mappings, IDs and activation flags.
"""
from alembic import op
import sqlalchemy as sa

revision = "0026_additive_roles"
down_revision = "0025_browser_sessions"
branch_labels = None
depends_on = None

ROLE_CHECK = ("role IN ('signature_user', 'administrator', "
              "'signature_administrator', 'auditor', 'backup_administrator')")


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if inspector.has_table("oidc_group_role_mappings"):
        uniques = {item["name"] for item in inspector.get_unique_constraints("oidc_group_role_mappings")}
        checks = {item["name"]: item.get("sqltext", "") or ""
                  for item in inspector.get_check_constraints("oidc_group_role_mappings")}
        old_unique = "uq_oidc_mapping_provider_group" in uniques
        new_unique = "uq_oidc_mapping_provider_group_role" in uniques
        check_exists = "ck_oidc_mapping_supported_role" in checks
        check_needs_update = (
            not check_exists or "backup_administrator" not in
            checks.get("ck_oidc_mapping_supported_role", "")
        )
        if old_unique or not new_unique or check_needs_update:
            with op.batch_alter_table("oidc_group_role_mappings") as batch:
                if old_unique:
                    batch.drop_constraint("uq_oidc_mapping_provider_group", type_="unique")
                if not new_unique:
                    batch.create_unique_constraint(
                        "uq_oidc_mapping_provider_group_role",
                        ["provider_id", "group_value", "role"],
                    )
                if check_needs_update:
                    if check_exists:
                        batch.drop_constraint("ck_oidc_mapping_supported_role", type_="check")
                    batch.create_check_constraint("ck_oidc_mapping_supported_role", ROLE_CHECK)

    if not sa.inspect(bind).has_table("idp_provisioning_groups"):
        op.create_table(
            "idp_provisioning_groups",
            sa.Column("id", sa.String(32), primary_key=True),
            sa.Column("provider_id", sa.String(64),
                      sa.ForeignKey("identity_providers.id", ondelete="CASCADE"), nullable=False),
            sa.Column("group_value", sa.String(255), nullable=False),
            sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                      server_default=sa.func.now()),
            sa.UniqueConstraint("provider_id", "group_value",
                                name="uq_idp_provisioning_provider_group"),
        )
        op.create_index("ix_idp_provisioning_groups_provider_id",
                        "idp_provisioning_groups", ["provider_id"])


def downgrade() -> None:
    bind = op.get_bind()
    # Perform every data-loss preflight before changing any schema. SQLite
    # deployments cannot rely on transactional DDL to undo half a downgrade.
    if sa.inspect(bind).has_table("idp_provisioning_groups"):
        count = bind.execute(sa.text("SELECT count(*) FROM idp_provisioning_groups")).scalar()
        if count:
            raise RuntimeError("Cannot downgrade RBAC with configured provisioning groups")
    if sa.inspect(bind).has_table("oidc_group_role_mappings"):
        # Never silently discard newly assigned privileges during rollback.
        invalid = bind.execute(sa.text(
            "SELECT count(*) FROM oidc_group_role_mappings "
            "WHERE role NOT IN ('administrator','signature_user')"
        )).scalar()
        duplicates = bind.execute(sa.text(
            "SELECT count(*) FROM (SELECT provider_id, group_value FROM "
            "oidc_group_role_mappings GROUP BY provider_id,group_value "
            "HAVING count(*) > 1) x"
        )).scalar()
        if invalid or duplicates:
            raise RuntimeError("Cannot downgrade RBAC with new roles or multi-role mappings")
        with op.batch_alter_table("oidc_group_role_mappings") as batch:
            batch.drop_constraint("uq_oidc_mapping_provider_group_role", type_="unique")
            batch.drop_constraint("ck_oidc_mapping_supported_role", type_="check")
            batch.create_unique_constraint("uq_oidc_mapping_provider_group",
                                           ["provider_id", "group_value"])
            batch.create_check_constraint("ck_oidc_mapping_supported_role",
                                          "role IN ('signature_user', 'administrator')")
    if sa.inspect(bind).has_table("idp_provisioning_groups"):
        op.drop_index("ix_idp_provisioning_groups_provider_id", table_name="idp_provisioning_groups")
        op.drop_table("idp_provisioning_groups")
