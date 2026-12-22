"""Fail-closed lifecycle recovery journal invariants."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from scripts import lifecycle_journal as j
from scripts.lifecycle_metadata import MetadataError, read

SHA = "a" * 40


def record():
    return {
        "schema": 1, "channel": "beta", "version": "2026.12-beta",
        "git_commit": SHA, "image_id": "sha256:" + "b" * 64,
        "registry_digest": None, "database_schema_version": "a1b2c3",
        "filesystem_layout_version": "1",
        "effective_compose_sha256": "c" * 64,
        "last_successful_operation": "update",
    }


class JournalTests(unittest.TestCase):
    def test_updater_journal_read_is_strict_and_keeps_historical_backup_shape(self):
        import json
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "private"
            folder.mkdir(mode=0o700)
            path = folder / "opensigweave-update-state.json"
            data = {"channel": "beta", "stage": "migration-complete",
                    "installed": "a" * 40, "target": "b" * 40, "backup": "backup-key"}
            path.write_text(json.dumps(data))
            path.chmod(0o600)
            actual = j.read_updater_transaction(path)
            self.assertEqual(actual["stage"], "migration-complete")
            self.assertEqual(actual["backup"], {"status": "verified", "file_key": "backup-key"})
            self.assertEqual(json.loads(path.read_text()), data)

    def test_updater_journal_rejects_bad_permissions_identity_and_symlinks(self):
        import json
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "private"
            folder.mkdir(mode=0o700)
            path = folder / "opensigweave-update-state.json"
            valid = {"channel": "beta", "stage": "migration-complete",
                     "installed": "a" * 40, "target": "b" * 40,
                     "backup": {"status": "verified"}}
            path.write_text(json.dumps(valid))
            path.chmod(0o644)
            with self.assertRaises(MetadataError):
                j.read_updater_transaction(path)
            path.chmod(0o600)
            for key, value in (("stage", "invalid"), ("target", "untrusted"),
                               ("channel", "stable")):
                bad = dict(valid)
                bad[key] = value
                path.write_text(json.dumps(bad))
                path.chmod(0o600)
                with self.subTest(key=key), self.assertRaises(MetadataError):
                    j.read_updater_transaction(path)
            path.unlink()
            path.symlink_to(folder)
            with self.assertRaises(MetadataError):
                j.read_updater_transaction(path)

    def test_create_private_and_block_duplicate(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "private"
            folder.mkdir(mode=0o700)
            path = folder / "transaction.json"
            j.begin(path, operation="update", target_channel="beta", target_commit=SHA)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(j.read_transaction(path)["stage"], "preflight")
            with self.assertRaises(MetadataError):
                j.begin(path, operation="update", target_channel="beta", target_commit=SHA)

    def test_invalid_target_cannot_write(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "private" / "transaction.json"
            with self.assertRaises(MetadataError):
                j.begin(path, operation="update", target_channel="beta", target_commit="invalid")
            self.assertFalse(path.exists())

    def test_finalization_requires_verified_committed_stage(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "private"
            folder.mkdir(mode=0o700)
            path = folder / "transaction.json"
            metadata = folder / "lifecycle.json"
            j.begin(path, operation="update", target_channel="beta", target_commit=SHA)
            with self.assertRaises(MetadataError):
                j.finalize(path, metadata, record())
            self.assertTrue(path.exists())
            self.assertIsNone(read(metadata))

    def test_stage_sequence_and_finalization(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "private"
            folder.mkdir(mode=0o700)
            path = folder / "transaction.json"
            metadata = folder / "lifecycle.json"
            j.begin(path, operation="update", target_channel="beta", target_commit=SHA)
            stages = ("preflight", "backup-verified", "artifact-verified",
                      "migration", "restart-verify", "commit-metadata")
            for previous, following in zip(stages, stages[1:]):
                j.advance(path, expected_stage=previous, next_stage=following)
                self.assertEqual(j.read_transaction(path)["stage"], following)
            j.finalize(path, metadata, record())
            self.assertFalse(path.exists())
            self.assertEqual(read(metadata)["channel"], "beta")

    def test_skipped_or_stale_stage_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "private"
            folder.mkdir(mode=0o700)
            path = folder / "transaction.json"
            j.begin(path, operation="update", target_channel="beta", target_commit=SHA)
            with self.assertRaises(MetadataError):
                j.advance(path, expected_stage="preflight", next_stage="migration")
            with self.assertRaises(MetadataError):
                j.advance(path, expected_stage="backup-verified", next_stage="artifact-verified")
            self.assertEqual(j.read_transaction(path)["stage"], "preflight")

    def test_finalization_rejects_mismatched_target(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "private"
            folder.mkdir(mode=0o700)
            path = folder / "transaction.json"
            metadata = folder / "lifecycle.json"
            j.begin(path, operation="update", target_channel="beta", target_commit=SHA)
            data = j.read_transaction(path)
            data["stage"] = "commit-metadata"
            path.write_text(__import__("json").dumps(data))
            bad = record()
            bad["git_commit"] = "d" * 40
            with self.assertRaises(MetadataError):
                j.finalize(path, metadata, bad)
            self.assertIsNone(read(metadata))
            self.assertTrue(path.exists())

    def test_corruption_and_symlink_are_not_ignored(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "private"
            folder.mkdir(mode=0o700)
            path = folder / "transaction.json"
            path.write_text("{bad")
            path.chmod(0o600)
            with self.assertRaises(MetadataError):
                j.read_transaction(path)
            path.unlink()
            path.symlink_to(folder)
            with self.assertRaises(MetadataError):
                j.read_transaction(path)


if __name__ == "__main__":
    unittest.main()
