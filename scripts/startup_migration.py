#!/usr/bin/env python3
"""Fail-stop startup guard: only initialize empty DBs or start at Alembic head.

All upgrades of existing databases must go through the managed updater, its
backup selection, exclusive lock, integrity proof and recovery journal.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect

from core.migration_integrity import MigrationIntegrityError, linear_revision_chain

KNOWN_APPLICATION_TABLES = frozenset({
    "domains", "user_overrides", "signatures", "signature_versions",
    "signature_rules", "signature_groups", "system_setup", "backup_locations",
    "identity_providers", "alembic_version",
})


def startup_state(connection, script: ScriptDirectory) -> str:
    chain = linear_revision_chain(script)
    existing = set(inspect(connection).get_table_names())
    # No app tables means a genuinely new installation, not an already adopted
    # legacy SQLite or PostgreSQL DB. Other, unrelated tables are not ours.
    if not existing.intersection(KNOWN_APPLICATION_TABLES):
        return "fresh"
    # Existing app rows without version history must never be treated as fresh.
    if "alembic_version" not in existing:
        raise MigrationIntegrityError("UNSTAMPED_EXISTING_DATABASE")
    recorded = MigrationContext.configure(connection).get_current_heads()
    if len(recorded) != 1 or recorded[0] not in chain:
        raise MigrationIntegrityError("DATABASE_REVISION_UNKNOWN_OR_UNSTAMPED")
    if recorded[0] != chain[0]:
        raise MigrationIntegrityError("MANAGED_UPDATE_REQUIRED")
    if not {"domains", "user_overrides"}.issubset(existing):
        raise MigrationIntegrityError("BASE_SCHEMA_MISSING")
    return "ready"


def main() -> int:
    from database import DATABASE_URL
    engine = create_engine(DATABASE_URL, pool_pre_ping=True)
    try:
        script = ScriptDirectory(str(ROOT / "migrations"))
        with engine.connect() as connection:
            if connection.dialect.name == "postgresql":
                from sqlalchemy import text
                connection.execute(text("SET TRANSACTION READ ONLY"))
            elif connection.dialect.name == "sqlite":
                connection.exec_driver_sql("PRAGMA query_only=ON")
            else:
                raise MigrationIntegrityError("UNSUPPORTED_DATABASE_DIALECT")
            state = startup_state(connection, script)
        print(f"OSW_DB_STARTUP:{state}")
        return 0
    except MigrationIntegrityError as exc:
        print(f"OSW_DB_STARTUP_FAIL:{exc}; use the managed updater and verified recovery", file=sys.stderr)
        return 8
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
