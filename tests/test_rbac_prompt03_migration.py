"""Migration regression: old group grants and external session policy survive.

Runs Alembic in a temporary SQLite installation; does not touch production.
"""
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class AdditiveRoleMigrationTests(unittest.TestCase):
    def _alembic(self, database_path, *arguments):
        environment = os.environ.copy()
        environment["DATABASE_URL"] = f"sqlite:///{database_path}"
        return subprocess.run(
            [sys.executable, "-m", "alembic", "-c", str(ROOT / "deploy/alembic.ini"), *arguments],
            cwd=ROOT, env=environment, capture_output=True, text=True, check=False,
        )

    def test_existing_mapping_preserved_and_provider_group_supports_multiple_roles(self):
        with tempfile.TemporaryDirectory(prefix="osw-rbac-migration-") as root:
            database_path = pathlib.Path(root) / "upgrade.db"
            result = self._alembic(database_path, "upgrade", "0025_browser_sessions")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            with sqlite3.connect(database_path) as db:
                db.execute(
                    "INSERT INTO identity_providers(id,display_name,provider_type,is_enabled) "
                    "VALUES ('provider-one','Provider One','oidc',1)"
                )
                db.execute(
                    "INSERT INTO oidc_group_role_mappings(id,provider_id,group_value,role,is_enabled) "
                    "VALUES (?,?,?,?,?)",
                    ("a" * 32, "provider-one", "Engineering", "administrator", 0),
                )
                db.execute(
                    "INSERT INTO browser_session_settings(id,duration_seconds,offer_remember_me) "
                    "VALUES (1, 28800, 1)"
                )
                db.commit()

            result = self._alembic(database_path, "upgrade", "head")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            with sqlite3.connect(database_path) as db:
                self.assertEqual(db.execute(
                    "SELECT id,provider_id,group_value,role,is_enabled "
                    "FROM oidc_group_role_mappings"
                ).fetchall(), [("a" * 32, "provider-one", "Engineering", "administrator", 0)])
                self.assertEqual(db.execute(
                    "SELECT duration_seconds,offer_remember_me FROM browser_session_settings"
                ).fetchone(), (3600, 0))
                self.assertEqual(db.execute(
                    "SELECT duration_seconds,offer_remember_me,remember_duration_seconds "
                    "FROM idp_browser_session_policies WHERE provider_id='provider-one'"
                ).fetchone(), (28800, 1, 86400))
                self.assertEqual(db.execute(
                    "SELECT count(*) FROM idp_provisioning_groups"
                ).fetchone(), (0,))
                # Same remote group gets another role; identical triplets are forbidden.
                db.execute(
                    "INSERT INTO oidc_group_role_mappings(id,provider_id,group_value,role,is_enabled) "
                    "VALUES (?,?,?,?,?)",
                    ("b" * 32, "provider-one", "Engineering", "signature_user", 1),
                )
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(
                        "INSERT INTO oidc_group_role_mappings(id,provider_id,group_value,role,is_enabled) "
                        "VALUES (?,?,?,?,?)",
                        ("c" * 32, "provider-one", "Engineering", "signature_user", 1),
                    )
                db.commit()

            # The fixed local policy differs from the seeded external policy;
            # rollback must not silently collapse these into one global policy.
            rejected = self._alembic(database_path, "downgrade", "0025_browser_sessions")
            self.assertNotEqual(rejected.returncode, 0)
            with sqlite3.connect(database_path) as db:
                self.assertEqual(db.execute("SELECT version_num FROM alembic_version").fetchone(),
                                 ("0030_idp_browser_sessions",))
                self.assertEqual(db.execute(
                    "SELECT count(*) FROM oidc_group_role_mappings"
                ).fetchone(), (2,))
                # Explicit reconciliation allows testing the separate multi-role
                # downgrade guard without bypassing the session-policy guard.
                db.execute("UPDATE idp_browser_session_policies SET duration_seconds=3600, "
                           "offer_remember_me=0 WHERE provider_id='provider-one'")
                db.commit()
            rejected = self._alembic(database_path, "downgrade", "0025_browser_sessions")
            self.assertNotEqual(rejected.returncode, 0)
            with sqlite3.connect(database_path) as db:
                self.assertEqual(db.execute("SELECT version_num FROM alembic_version").fetchone(),
                                 ("0026_additive_roles",))
                self.assertEqual(db.execute(
                    "SELECT count(*) FROM oidc_group_role_mappings"
                ).fetchone(), (2,))


if __name__ == "__main__":
    unittest.main()
