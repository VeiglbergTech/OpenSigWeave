import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backup_encryption import BackupEncryptionError
from backup_retention import BackupRetentionError, prune_backups
from backup_restore_proof import write_restore_proof


class BackupRetentionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.identity = self.root / "identity.txt"
        self.identity.write_text("age-secret-identity", encoding="utf-8")
        self.identity.chmod(0o600)
        self.backups = self.root / "backups"
        self.backups.mkdir()
        for n, name in enumerate(("one.age", "two.age", "three.age")):
            archive = self.backups / name
            archive.write_bytes(b"ciphertext-" + name.encode())
            os.utime(archive, ns=((n + 1) * 1_000_000_000,) * 2)
        self.restored = self.root / "isolated-restore"
        self.restored.mkdir(mode=0o700)
        self.proof = write_restore_proof(
            self.backups / "three.age", self.restored,
            project="osw-ci-restore", revision="test_revision_001",
        )

    def tearDown(self):
        self.temporary.cleanup()

    @patch("backup_retention.decrypt_and_verify_archive")
    def test_dry_run_never_deletes_and_keeps_newest(self, verify):
        result = prune_backups(self.backups, self.identity, keep=2)
        self.assertEqual(len(verify.call_args_list), 3)
        self.assertEqual(len(result["retained"]), 2)
        self.assertEqual(len(result["would_delete"]), 1)
        self.assertEqual(result["deleted"], [])
        self.assertEqual(len(list(self.backups.glob("*.age"))), 3)

    @patch("backup_retention.decrypt_and_verify_archive")
    def test_apply_deletes_only_after_all_archives_verify(self, verify):
        result = prune_backups(self.backups, self.identity, keep=1, apply=True,
                               restore_proof=self.proof)
        self.assertEqual(len(result["deleted"]), 2)
        self.assertEqual(len(list(self.backups.glob("*.age"))), 1)

    @patch("backup_retention.decrypt_and_verify_archive")
    def test_invalid_archive_aborts_without_deleting_anything(self, verify):
        verify.side_effect = BackupEncryptionError("invalid")
        with self.assertRaises(BackupRetentionError):
            prune_backups(self.backups, self.identity, keep=1, apply=True)
        self.assertEqual(len(list(self.backups.glob("*.age"))), 3)

    @patch("backup_retention.decrypt_and_verify_archive")
    def test_apply_without_restore_proof_preserves_previous_backups(self, verify):
        with self.assertRaisesRegex(BackupRetentionError, "no successful fresh-restore proof"):
            prune_backups(self.backups, self.identity, keep=1, apply=True)
        self.assertEqual(len(list(self.backups.glob("*.age"))), 3)

    @patch("backup_retention.decrypt_and_verify_archive")
    def test_old_proven_restore_is_pinned_outside_retention_window(self, verify):
        old_target = self.root / "old-restore"
        old_target.mkdir(mode=0o700)
        old_proof = write_restore_proof(
            self.backups / "one.age", old_target,
            project="old-ci-restore", revision="test_revision_000",
        )
        result = prune_backups(self.backups, self.identity, keep=1, apply=True,
                               restore_proof=old_proof)
        self.assertEqual(len(result["deleted"]), 1)
        self.assertTrue((self.backups / "one.age").exists())
        self.assertTrue((self.backups / "three.age").exists())
        self.assertFalse((self.backups / "two.age").exists())

    @patch("backup_retention.decrypt_and_verify_archive")
    def test_tampered_or_symlinked_proof_never_authorizes_delete(self, verify):
        link = self.root / "linked-proof.json"
        link.symlink_to(self.proof)
        with self.assertRaises(BackupRetentionError):
            prune_backups(self.backups, self.identity, keep=1, apply=True,
                          restore_proof=link)
        self.proof.write_text('{"format":"untrusted"}', encoding="utf-8")
        with self.assertRaises(BackupRetentionError):
            prune_backups(self.backups, self.identity, keep=1, apply=True,
                          restore_proof=self.proof)
        self.assertEqual(len(list(self.backups.glob("*.age"))), 3)

    def test_keep_must_be_positive(self):
        with self.assertRaises(BackupRetentionError):
            prune_backups(self.backups, self.identity, keep=0)

    def test_symlinked_backup_directory_is_rejected(self):
        link = self.root / "linked-backups"
        link.symlink_to(self.backups, target_is_directory=True)
        with self.assertRaises(BackupRetentionError):
            prune_backups(link, self.identity)


if __name__ == "__main__":
    unittest.main()
