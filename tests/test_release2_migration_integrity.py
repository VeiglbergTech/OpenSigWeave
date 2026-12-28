"""Realistic Release-2 Alembic upgrade fixtures and read-only integrity tests.

Disposable SQLite fixtures exercise legacy migration semantics only. PostgreSQL
locking and transactional concurrency have their own integration tests.
"""
from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, text

from core.migration_integrity import (
    MigrationIntegrityError,
    current_revision,
    linear_revision_chain,
    snapshot,
    verify,
)

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ScriptDirectory(str(ROOT / "migrations"))


class MigrationIntegrityFixtureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="osw-release2-upgrade-")
        self.addCleanup(self.temp.cleanup)
        self.database_path = Path(self.temp.name) / "old-installation.db"
        self.url = "sqlite:///" + str(self.database_path)
        self.environment = {**os.environ, "DATABASE_URL": self.url}
        self.engine = create_engine(self.url)
        self.addCleanup(self.engine.dispose)

    def migrate(self, revision: str) -> None:
        process = subprocess.run(
            [sys.executable, "-m", "alembic", "-c", str(ROOT / "deploy/alembic.ini"),
             "upgrade", revision],
            cwd=ROOT, env=self.environment, text=True, capture_output=True,
            check=False, timeout=120,
        )
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)

    def seed_pre_0014_data(self) -> None:
        # Keep a versioned external asset reference, a personal HTML override,
        # explicit rules, an active schedule, a provider, rotation history,
        # group scope, and application branding. These rows predate the final
        # Release-2 schema; empty freshly generated databases cannot prove them.
        with sqlite3.connect(self.database_path) as c:
            # Revision 0012 introduced the source-preserving HTML columns,
            # so data created by an 0013-era application must populate them.
            c.execute("INSERT INTO domains "
                      "(id, domain_name, is_active, template_html, template_html_source) "
                      "VALUES (101, 'legacy.example.test', 1, "
                      "'<p>Legacy branding</p>', '<p>Legacy branding</p>')")
            c.execute("INSERT INTO user_overrides "
                      "(id, user_email, html_content, html_content_source, is_disabled) "
                      "VALUES (202, 'user@legacy.example.test', "
                      "'<p>Stay intact</p>', '<p>Stay intact</p>', 0)")
            c.execute(
                "INSERT INTO signatures (id, name, domain_id, scope, mode, is_active) "
                "VALUES ('s_legacy_001', 'Legacy sales', 101, 'DOMAIN', 'AUTO', 1)"
            )
            c.execute(
                "INSERT INTO signature_versions "
                "(id, signature_id, version_number, relative_path, sha256, size_bytes) "
                "VALUES (?, ?, 1, ?, ?, 18)",
                ("v_legacy_001", "s_legacy_001",
                 "Legacy sales/v_legacy_001/signature.html", "a" * 64),
            )
            c.execute(
                "INSERT INTO signature_rules (id, name, priority, action_mode, signature_id, is_enabled) "
                "VALUES ('r_legacy_001', 'Use old signature', 50, 'PROFESSIONAL', "
                "'s_legacy_001', 1)"
            )
            c.execute(
                "INSERT INTO signature_rule_conditions (id, rule_id, kind, key, value) "
                "VALUES (150, 'r_legacy_001', 'sender_equals', '', 'user@legacy.example.test')"
            )
            c.execute(
                "INSERT INTO identity_attribute_cache "
                "(email, first_name, last_name, groups, claims, attributes) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("user@legacy.example.test", "Legacy", "User", '["team"]', "{}", "{}"),
            )
            c.execute(
                "INSERT INTO identity_providers (id, display_name, provider_type, is_enabled) "
                "VALUES ('idp_legacy', 'Directory provider', 'ldap', 1)"
            )
            c.execute(
                "INSERT INTO signature_groups "
                "(id, name, slug, selection_policy, is_active) "
                "VALUES ('group_legacy_1', 'Sales pool', 'salespool', "
                "'WEIGHTED_RANDOM_NO_REPEAT', 1)"
            )
            c.execute(
                "INSERT INTO signature_group_members (group_id, signature_id, weight, is_enabled) "
                "VALUES ('group_legacy_1', 's_legacy_001', 3, 1)"
            )
            c.execute(
                "INSERT INTO signature_group_domains (group_id, domain_id) "
                "VALUES ('group_legacy_1', 101)"
            )
            c.execute(
                "INSERT INTO group_selection_state "
                "(principal_id, group_id, last_signature_id) "
                "VALUES ('authentik:stable-legacy', 'group_legacy_1', 's_legacy_001')"
            )
            c.execute(
                "INSERT INTO signature_schedules "
                "(id, name, domain_id, target_type, signature_id, starts_at, "
                "ends_at, priority, is_enabled) "
                "VALUES ('sched_legacy_1', 'Holiday', 101, 'SIGNATURE', 's_legacy_001', "
                "'2026-12-01', '2027-01-01', 15, 1)"
            )
            c.execute(
                "INSERT INTO branding_settings (id, app_name, app_color, logo_png, favicon_data) "
                "VALUES (1, 'Legacy Company', '#123456', ?, ?)",
                (b"\x89PNG\r\n\x1a\nlegacy", b"icon\x00bytes"),
            )
            # Preserve the old signature-variant mapping through the
            # 0014 mode-to-group migration.
            c.execute(
                "INSERT INTO signature_variants "
                "(id, signature_id, pool_name, weight, is_enabled) "
                "VALUES ('old_var_1', 's_legacy_001', 'AUTO', 2, 1)"
            )

    def seed_pre_0021_data(self) -> None:
        with sqlite3.connect(self.database_path) as c:
            c.execute(
                "INSERT INTO backup_locations "
                "(id, name, type, is_enabled, password_ciphertext) "
                "VALUES ('loc_legacy_1', 'Legacy NAS', 'smb', 1, 'encrypted-fixture-only')"
            )
            c.execute(
                "INSERT INTO backup_rules "
                "(id, name, location_id, schedule_kind, retention_count) "
                "VALUES ('rule_backup_1', 'Nightly', 'loc_legacy_1', 'daily', 7)"
            )
            c.execute(
                "INSERT INTO backup_runs "
                "(id, rule_id, rule_name, location_id, location_name, trigger, "
                "status, file_key) "
                "VALUES ('run_backup_1', 'rule_backup_1', 'Nightly', 'loc_legacy_1', "
                "'Legacy NAS', 'scheduled', 'completed', 'stored-fixture.age')"
            )
            c.execute(
                "INSERT INTO system_setup "
                "(id, mail_server, monitoring_enabled, controller_url, setup_completed) "
                "VALUES (1, 'mailcow', 0, '', 1)"
            )
            c.execute(
                "INSERT INTO local_admin (id, email, password_hash) "
                "VALUES (1, 'admin@legacy.example.test', 'fixture-hash-not-real')"
            )

    def _snapshot(self, expected: str) -> dict:
        with self.engine.connect() as connection:
            return snapshot(connection, SCRIPT, expected_current=expected)

    def _verify(self, evidence: dict) -> dict:
        with self.engine.connect() as connection:
            return verify(connection, SCRIPT, evidence)

    def test_existing_0013_catalog_rules_rotation_branding_upgrade(self):
        self.migrate("0013_branding_schedules")
        self.seed_pre_0014_data()
        evidence = self._snapshot("0013_branding_schedules")
        self.assertGreaterEqual(len(evidence["tables"]), 9)
        self.assertEqual(evidence["tables"]["signature_versions"]["count"], 1)
        self.assertEqual(evidence["tables"]["signature_schedules"]["count"], 1)
        self.migrate("head")
        result = self._verify(evidence)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["target_revision"], SCRIPT.get_current_head())
        with sqlite3.connect(self.database_path) as c:
            self.assertEqual(c.execute(
                "SELECT version_number, sha256, relative_path FROM signature_versions "
                "WHERE id = 'v_legacy_001'"
            ).fetchone(), (
                1, "a" * 64, "Legacy sales/v_legacy_001/signature.html"
            ))
            self.assertEqual(c.execute(
                "SELECT last_signature_id FROM group_selection_state "
                "WHERE principal_id = 'authentik:stable-legacy'"
            ).fetchone(), ("s_legacy_001",))
            self.assertEqual(c.execute(
                "SELECT action_mode, signature_id FROM signature_rules "
                "WHERE id = 'r_legacy_001'"
            ).fetchone(), ("SIGNATURE", "s_legacy_001"))
            self.assertEqual(c.execute(
                "SELECT html_content_source FROM user_overrides WHERE id = 202"
            ).fetchone(), ("<p>Stay intact</p>",))

    def test_existing_0020_backups_provider_admin_and_policy_upgrade(self):
        self.migrate("0013_branding_schedules")
        self.seed_pre_0014_data()
        self.migrate("0020_system_setup")
        self.seed_pre_0021_data()
        evidence = self._snapshot("0020_system_setup")
        self.assertEqual(evidence["tables"]["backup_locations"]["count"], 1)
        self.assertEqual(evidence["tables"]["backup_runs"]["count"], 1)
        self.migrate("head")
        self.assertEqual(self._verify(evidence)["status"], "verified")
        with sqlite3.connect(self.database_path) as c:
            self.assertEqual(c.execute(
                "SELECT password_ciphertext FROM backup_locations "
                "WHERE id = 'loc_legacy_1'"
            ).fetchone(), ("encrypted-fixture-only",))
            self.assertEqual(c.execute(
                "SELECT password_hash FROM local_admin WHERE id = 1"
            ).fetchone(), ("fixture-hash-not-real",))
            self.assertEqual(c.execute(
                "SELECT failure_policy FROM system_setup WHERE id = 1"
            ).fetchone(), ("enabled",))
            self.assertEqual(c.execute(
                "SELECT setup_completed FROM system_setup WHERE id = 1"
            ).fetchone(), (0,))

    def test_interrupted_upgrade_cannot_be_falsely_verified(self):
        self.migrate("0013_branding_schedules")
        self.seed_pre_0014_data()
        evidence = self._snapshot("0013_branding_schedules")
        self.migrate("0020_system_setup")
        with self.assertRaises(MigrationIntegrityError) as failed:
            self._verify(evidence)
        self.assertEqual(str(failed.exception), "DATABASE_REVISION_CHANGED")

    def test_modified_persisted_content_is_detected_without_leaking_it(self):
        self.migrate("0013_branding_schedules")
        self.seed_pre_0014_data()
        evidence = self._snapshot("0013_branding_schedules")
        self.migrate("head")
        with sqlite3.connect(self.database_path) as c:
            c.execute("UPDATE user_overrides SET html_content = '<p>changed secret</p>' "
                      "WHERE id = 202")
        with self.assertRaises(MigrationIntegrityError) as failed:
            self._verify(evidence)
        self.assertEqual(str(failed.exception), "MIGRATION_PRESERVATION_MISMATCH:user_overrides")
        self.assertNotIn("secret", str(failed.exception))

    def test_orphaned_signature_references_are_rejected_before_upgrade(self):
        self.migrate("0013_branding_schedules")
        self.seed_pre_0014_data()
        # SQLite FK enforcement defaults to off in this compatibility fixture.
        with sqlite3.connect(self.database_path) as c:
            c.execute("UPDATE signature_versions SET signature_id = 'not_a_signature' "
                      "WHERE id = 'v_legacy_001'")
        with self.assertRaises(MigrationIntegrityError) as failed:
            self._snapshot("0013_branding_schedules")
        self.assertEqual(str(failed.exception), "ORPHAN_REFERENCE:signature_versions.signature_id")

    def test_unsafe_storage_path_is_rejected_without_db_mutation(self):
        self.migrate("0013_branding_schedules")
        self.seed_pre_0014_data()
        with sqlite3.connect(self.database_path) as c:
            c.execute("UPDATE signature_versions SET relative_path = '../private.key' "
                      "WHERE id = 'v_legacy_001'")
        with self.assertRaises(MigrationIntegrityError) as failed:
            self._snapshot("0013_branding_schedules")
        self.assertEqual(str(failed.exception), "UNSAFE_SIGNATURE_VERSION_PATH")
        with sqlite3.connect(self.database_path) as c:
            self.assertEqual(c.execute("SELECT version_num FROM alembic_version").fetchone(),
                             ("0013_branding_schedules",))

    def test_migration_ancestry_is_linear_and_unknown_revision_rejected(self):
        chain = linear_revision_chain(SCRIPT)
        self.assertEqual(chain[0], SCRIPT.get_current_head())
        self.assertIn("0013_branding_schedules", chain)
        self.assertIn("0001_initial_schema", chain)
        self.migrate("0013_branding_schedules")
        with self.engine.connect() as connection:
            self.assertEqual(current_revision(connection, chain), "0013_branding_schedules")
        with sqlite3.connect(self.database_path) as c:
            c.execute("UPDATE alembic_version SET version_num = '9999_unknown'")
        with self.assertRaises(MigrationIntegrityError) as failed:
            self._snapshot("0013_branding_schedules")
        self.assertEqual(str(failed.exception), "DATABASE_REVISION_UNKNOWN_OR_UNSTAMPED")


    def test_oidc_session_state_integrity_and_idempotent_current_upgrade(self):
        # Exercise the actual Alembic chain and preserve existing authorization
        # and revocation rows during an idempotent current-head upgrade.
        self.migrate("head")
        with sqlite3.connect(self.database_path) as db:
            db.execute(
                "INSERT INTO identity_providers (id, display_name, provider_type, is_enabled) "
                "VALUES (?, ?, ?, ?)",
                ("oidc_recovery", "OIDC recovery", "authentik", 1),
            )
            db.execute(
                "INSERT INTO oidc_group_role_mappings "
                "(id, provider_id, group_value, role, is_enabled) "
                "VALUES (?, ?, ?, ?, ?)",
                ("c" * 32, "oidc_recovery", "Operations", "administrator", 1),
            )
            db.execute(
                "INSERT INTO browser_session_settings "
                "(id, duration_seconds, offer_remember_me) VALUES (?, ?, ?)",
                (1, 900, 1),
            )
            db.execute(
                "INSERT INTO browser_sessions "
                "(session_hash, expires_at) VALUES (?, ?)",
                ("d" * 64, 1900000000),
            )
        revision = SCRIPT.get_current_head()
        evidence = self._snapshot(revision)
        for table_name in (
            "oidc_group_role_mappings", "browser_session_settings", "browser_sessions",
        ):
            with self.subTest(table=table_name):
                self.assertEqual(evidence["tables"][table_name]["count"], 1)
        self.migrate("head")
        self.assertEqual(self._verify(evidence)["status"], "verified")
        with sqlite3.connect(self.database_path) as db:
            self.assertEqual(db.execute(
                "SELECT duration_seconds, offer_remember_me "
                "FROM browser_session_settings WHERE id = 1"
            ).fetchone(), (900, 1))
            self.assertEqual(db.execute(
                "SELECT role, is_enabled FROM oidc_group_role_mappings "
                "WHERE id = ?", ("c" * 32,),
            ).fetchone(), ("administrator", 1))
            db.execute(
                "UPDATE oidc_group_role_mappings SET is_enabled = 0 "
                "WHERE id = ?", ("c" * 32,),
            )
        with self.assertRaises(MigrationIntegrityError) as changed:
            self._verify(evidence)
        self.assertEqual(
            str(changed.exception),
            "MIGRATION_PRESERVATION_MISMATCH:oidc_group_role_mappings",
        )


if __name__ == "__main__":
    unittest.main()
