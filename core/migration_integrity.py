"""Read-only, bounded-scope Alembic lineage and durable-data integrity checks.

This does not back up the database, repair corruption, mutate schema or assert
that signature assets exist on the host. It checks revision ancestry, selected
persisted facts and referential integrity before and after a managed upgrade.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import column, inspect, select, table as sql_table, text
from sqlalchemy.engine import Connection

# The fields below are deliberately unaffected by historical data-conversion
# migrations, including 0014's signature-mode retirement. Only existing tables
# are included at the source revision; new tables may appear after upgrade.
PRESERVED_FACTS: dict[str, tuple[str, ...]] = {
    "domains": ("id", "domain_name", "template_html"),
    "user_overrides": ("id", "user_email", "html_content"),
    "signatures": ("id", "name", "domain_id"),
    "signature_versions": (
        "id", "signature_id", "version_number", "relative_path", "sha256", "size_bytes",
    ),
    "signature_rules": ("id", "name", "priority", "is_enabled"),
    "identity_attribute_cache": ("email", "first_name", "last_name"),
    "identity_providers": ("id", "display_name", "provider_type", "is_enabled"),
    "signature_schedules": (
        "id", "name", "domain_id", "target_type", "starts_at", "ends_at", "priority",
    ),
    "backup_locations": ("id", "name", "type", "password_ciphertext"),
    "backup_rules": ("id", "name", "location_id", "schedule_kind"),
    "backup_runs": ("id", "rule_name", "location_id", "status", "file_key"),
    "branding_settings": ("id", "app_name", "app_color", "logo_png", "favicon_data"),
    "local_admin": ("id", "email", "password_hash"),
    "system_setup": ("id", "mail_server", "monitoring_enabled", "controller_url"),
    "oidc_group_role_mappings": ("id", "provider_id", "group_value", "role", "is_enabled"),
    "browser_session_settings": ("id", "duration_seconds", "offer_remember_me"),
    "browser_sessions": ("session_hash", "expires_at"),
}
# The historical 0014 compatibility conversion adds members and removes
# unreferenced generated groups. Their identity/row-count is not a stable
# pre/post invariant; verified signature/version/rule identities are.
ORPHAN_RELATIONS = (
    ("signature_versions", "signature_id", "signatures", "id"),
    ("signature_domains", "signature_id", "signatures", "id"),
    ("signature_domains", "domain_id", "domains", "id"),
    ("signature_group_members", "signature_id", "signatures", "id"),
    ("signature_group_members", "group_id", "signature_groups", "id"),
    ("signature_group_domains", "group_id", "signature_groups", "id"),
    ("signature_group_domains", "domain_id", "domains", "id"),
    ("group_selection_state", "group_id", "signature_groups", "id"),
    ("signature_rule_conditions", "rule_id", "signature_rules", "id"),
    ("backup_rules", "location_id", "backup_locations", "id"),
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_VERSION = re.compile(r"^[0-9][A-Za-z0-9_]{3,63}$")


class MigrationIntegrityError(ValueError):
    """No secrets, stored HTML, or user profile values in failure messages."""


def linear_revision_chain(script: ScriptDirectory) -> tuple[str, ...]:
    """Reject multiple heads, forks and unrecognized revisions before upgrading."""
    heads = script.get_heads()
    if len(heads) != 1:
        raise MigrationIntegrityError("MIGRATION_HISTORY_NOT_LINEAR")
    revisions = list(script.walk_revisions())
    if not revisions or revisions[0].revision != heads[0]:
        raise MigrationIntegrityError("MIGRATION_HISTORY_INCOMPLETE")
    for index, rev in enumerate(revisions):
        expected = revisions[index + 1].revision if index + 1 < len(revisions) else None
        if rev.down_revision != expected:
            raise MigrationIntegrityError("MIGRATION_HISTORY_NOT_LINEAR")
    return tuple(rev.revision for rev in revisions)


def current_revision(connection: Connection, chain: tuple[str, ...]) -> str:
    values = MigrationContext.configure(connection).get_current_heads()
    if len(values) != 1 or not values[0] or values[0] not in chain:
        raise MigrationIntegrityError("DATABASE_REVISION_UNKNOWN_OR_UNSTAMPED")
    return values[0]


def _canonical(value: Any) -> Any:
    if isinstance(value, bytes):
        # A digest, not the original potentially sensitive BLOB, is retained.
        return {"sha256": hashlib.sha256(value).hexdigest(), "bytes": len(value)}
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, (dict, list, tuple)):
        return json.loads(json.dumps(value, sort_keys=True, ensure_ascii=True))
    return value


def _digest_rows(connection: Connection, table: str, columns: tuple[str, ...]) -> dict[str, Any]:
    # Use SQLAlchemy's identifier quoting rather than generating SQL strings.
    # This also makes the fixed-table whitelist safe against future refactors.
    source = sql_table(table, *(column(name) for name in columns))
    query = select(*(source.c[name] for name in columns)).order_by(
        source.c[columns[0]]
    )
    checksum = hashlib.sha256()
    count = 0
    for row in connection.execute(query):
        serialized = json.dumps(
            [_canonical(value) for value in row],
            ensure_ascii=True, sort_keys=True, separators=(",", ":"), default=str,
        ).encode("utf-8")
        checksum.update(len(serialized).to_bytes(8, "big"))
        checksum.update(serialized)
        count += 1
    return {"count": count, "sha256": checksum.hexdigest(), "columns": list(columns)}


def _verify_relations(connection: Connection, present: set[str]) -> None:
    for source, source_key, target, target_key in ORPHAN_RELATIONS:
        if source not in present or target not in present:
            continue
        src = sql_table(source, column(source_key))
        dst = sql_table(target, column(target_key))
        statement = (
            select(src.c[source_key])
            .select_from(src.outerjoin(dst, src.c[source_key] == dst.c[target_key]))
            .where(src.c[source_key].is_not(None), dst.c[target_key].is_(None))
            .limit(1)
        )
        if connection.execute(statement).first() is not None:
            raise MigrationIntegrityError(f"ORPHAN_REFERENCE:{source}.{source_key}")


def _verify_version_metadata(connection: Connection, present: set[str]) -> None:
    if "signature_versions" not in present:
        return
    for relative_path, digest, size in connection.execute(
        text("SELECT relative_path, sha256, size_bytes FROM signature_versions")
    ):
        # The catalog stores file references, not file content. Verify that
        # records cannot point outside the managed storage root.
        if (not isinstance(relative_path, str) or
                len(relative_path) > 255 or
                not relative_path or
                relative_path.startswith("/") or
                "\\" in relative_path or
                "\x00" in relative_path or
                any(part in {"", ".", ".."} for part in relative_path.split("/"))):
            raise MigrationIntegrityError("UNSAFE_SIGNATURE_VERSION_PATH")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise MigrationIntegrityError("INVALID_SIGNATURE_VERSION_SHA256")
        if not isinstance(size, int) or size < 0:
            raise MigrationIntegrityError("INVALID_SIGNATURE_VERSION_SIZE")


def snapshot(connection: Connection, script: ScriptDirectory, *,
             expected_current: str | None = None) -> dict[str, Any]:
    """Build read-only integrity evidence from an existing, known Alembic state."""
    chain = linear_revision_chain(script)
    revision = current_revision(connection, chain)
    if expected_current is not None and revision != expected_current:
        raise MigrationIntegrityError("DATABASE_REVISION_CHANGED")
    inspector = inspect(connection)
    present = set(inspector.get_table_names())
    if not {"domains", "user_overrides", "alembic_version"}.issubset(present):
        raise MigrationIntegrityError("BASE_SCHEMA_MISSING")
    _verify_relations(connection, present)
    _verify_version_metadata(connection, present)
    result = {}
    for table, columns in PRESERVED_FACTS.items():
        if table not in present:
            continue
        actual = {col["name"] for col in inspector.get_columns(table)}
        if not set(columns).issubset(actual):
            raise MigrationIntegrityError(f"INCOMPLETE_PRESERVED_SCHEMA:{table}")
        result[table] = _digest_rows(connection, table, columns)
    return {
        "format": "opensigweave-migration-integrity-v1",
        "source_revision": revision,
        "target_revision": chain[0],
        "tables": result,
    }


def verify(connection: Connection, script: ScriptDirectory, before: dict[str, Any]) -> dict[str, Any]:
    """Verify immutable records have not changed during an additive upgrade."""
    if not isinstance(before, dict) or before.get("format") != "opensigweave-migration-integrity-v1":
        raise MigrationIntegrityError("INVALID_MIGRATION_SNAPSHOT")
    tables = before.get("tables")
    if not isinstance(tables, dict) or not tables or any(
        name not in PRESERVED_FACTS for name in tables
    ):
        raise MigrationIntegrityError("INVALID_MIGRATION_SNAPSHOT")
    chain = linear_revision_chain(script)
    if before.get("target_revision") != chain[0]:
        raise MigrationIntegrityError("MIGRATION_TARGET_CHANGED")
    old_revision = before.get("source_revision")
    if old_revision not in chain:
        raise MigrationIntegrityError("MIGRATION_SOURCE_UNKNOWN")
    after = snapshot(connection, script, expected_current=chain[0])
    for name, previous in tables.items():
        if name not in after["tables"] or after["tables"][name] != previous:
            raise MigrationIntegrityError(f"MIGRATION_PRESERVATION_MISMATCH:{name}")
    return {
        "format": before["format"],
        "source_revision": old_revision,
        "target_revision": chain[0],
        "verified_tables": sorted(tables),
        "status": "verified",
    }
