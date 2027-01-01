#!/usr/bin/env python3
"""Read-only Release-2 migration preflight and post-upgrade verification.

Run inside the application container, with an already stopped application.
Never automatically downgrade or modify database rows.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, text

from core.migration_integrity import MigrationIntegrityError, snapshot, verify

PREFIX = "OSW_MIGRATION_INTEGRITY:"
MAX_SNAPSHOT_BYTES = 32768


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only migration integrity check")
    parser.add_argument("command", choices=("snapshot", "verify"))
    parser.add_argument("--expected-current")
    parser.add_argument("--snapshot-json")
    args = parser.parse_args(argv)
    if args.command == "snapshot" and args.snapshot_json is not None:
        parser.error("--snapshot-json is for verification only")
    if args.command == "verify" and args.snapshot_json is None:
        parser.error("--snapshot-json is required for verification")
    from database import DATABASE_URL

    engine = create_engine(DATABASE_URL, pool_pre_ping=True)
    try:
        script = ScriptDirectory(str(ROOT / "migrations"))
        with engine.connect() as connection:
            # Prevent accidental SQL writes even if the scanner changes later.
            if connection.dialect.name == "postgresql":
                connection.execute(text("SET TRANSACTION READ ONLY"))
            elif connection.dialect.name == "sqlite":
                connection.exec_driver_sql("PRAGMA query_only=ON")
            else:
                raise MigrationIntegrityError("UNSUPPORTED_DATABASE_DIALECT")
            if args.command == "snapshot":
                result = snapshot(connection, script, expected_current=args.expected_current)
            else:
                if len(args.snapshot_json.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
                    raise MigrationIntegrityError("MIGRATION_SNAPSHOT_TOO_LARGE")
                try:
                    supplied = json.loads(args.snapshot_json)
                except (TypeError, ValueError) as exc:
                    raise MigrationIntegrityError("INVALID_MIGRATION_SNAPSHOT") from exc
                result = verify(connection, script, supplied)
        print(PREFIX + json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    except MigrationIntegrityError as exc:
        # Machine-readable codes only. No DATABASE_URL, content, or secrets.
        print(f"MIGRATION_INTEGRITY_FAIL:{exc}", file=sys.stderr)
        return 8
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
