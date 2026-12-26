"""Startup cannot silently migrate already-installed application data."""
from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from alembic.script import ScriptDirectory
from sqlalchemy import create_engine

from core.migration_integrity import MigrationIntegrityError
from scripts.startup_migration import startup_state

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ScriptDirectory(str(ROOT / "migrations"))


class StartupMigrationGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="osw-db-startup-")
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "database.db"
        self.url = "sqlite:///" + str(self.path)
        self.engine = create_engine(self.url)
        self.addCleanup(self.engine.dispose)

    def state(self) -> str:
        with self.engine.connect() as connection:
            return startup_state(connection, SCRIPT)

    def migrate(self, version: str) -> None:
        env = {**os.environ, "DATABASE_URL": self.url}
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "-c", str(ROOT / "deploy/alembic.ini"),
             "upgrade", version],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_initialization_allowed_only_for_empty_database(self):
        self.assertEqual(self.state(), "fresh")
        self.migrate("head")
        self.assertEqual(self.state(), "ready")

    def test_existing_outdated_database_must_use_managed_update(self):
        self.migrate("0013_branding_schedules")
        with self.assertRaises(MigrationIntegrityError) as raised:
            self.state()
        self.assertEqual(str(raised.exception), "MANAGED_UPDATE_REQUIRED")
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(
                connection.execute("SELECT version_num FROM alembic_version").fetchone(),
                ("0013_branding_schedules",),
            )

    def test_existing_unstamped_legacy_tables_are_not_a_fresh_installation(self):
        with sqlite3.connect(self.path) as connection:
            connection.execute("CREATE TABLE domains (id INTEGER PRIMARY KEY, domain_name TEXT)")
            connection.execute("INSERT INTO domains VALUES (1, 'keep.example.test')")
        with self.assertRaises(MigrationIntegrityError) as raised:
            self.state()
        self.assertEqual(str(raised.exception), "UNSTAMPED_EXISTING_DATABASE")
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(
                connection.execute("SELECT domain_name FROM domains").fetchone(),
                ("keep.example.test",),
            )

    def test_future_or_unknown_revision_refused_before_any_migration(self):
        self.migrate("head")
        with sqlite3.connect(self.path) as connection:
            connection.execute("UPDATE alembic_version SET version_num = '9999_unknown'")
        with self.assertRaises(MigrationIntegrityError) as raised:
            self.state()
        self.assertEqual(str(raised.exception), "DATABASE_REVISION_UNKNOWN_OR_UNSTAMPED")


if __name__ == "__main__":
    unittest.main()
