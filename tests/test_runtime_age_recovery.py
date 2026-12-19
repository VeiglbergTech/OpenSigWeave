"""Regression coverage for current and legacy age recovery key formats."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from backup_recovery import (
    RecoveryKeyError,
    automatic_identity,
    detect_identity_format,
    inspect_age_archive_stanzas,
    recipient_for_backup,
    verify_rollback_age_compatibility,
)


class RecoveryFormatTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        env = patch.dict(os.environ, {
            "BACKUP_AGE_RECIPIENT": "", "BACKUP_AGE_IDENTITY": "",
            "BACKUP_AGE_IDENTITY_FILE": "",
        })
        env.start()
        self.addCleanup(env.stop)

    def test_existing_classic_identity_is_not_rotated(self):
        identity = "AGE-SECRET-KEY-1TEST"
        with patch("backup_recovery._age", return_value=identity + "\n") as age:
            path = automatic_identity(self.root)
            self.assertEqual(automatic_identity(self.root), path)
            age.assert_called_once_with()
        self.assertEqual(path.read_text().strip(), identity)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with patch("backup_recovery._age", return_value="age1classic"):
            self.assertEqual(recipient_for_backup(self.root), "age1classic")

    def test_hybrid_automatic_recovery_accepts_long_recipient(self):
        identity = "AGE-SECRET-KEY-PQ-1TEST"
        recipient = "age1pq1" + "q" * 1950
        with patch("backup_recovery._age", side_effect=[identity + "\n", recipient + "\n"]):
            self.assertEqual(recipient_for_backup(self.root), recipient)
        self.assertEqual((self.root / ".recovery/age-identity.txt").read_text().strip(), identity)

    def test_hybrid_explicit_and_malformed_recipients(self):
        recipient = "age1pq1" + "q" * 1950
        with patch.dict(os.environ, {"BACKUP_AGE_RECIPIENT": recipient, "BACKUP_AGE_IDENTITY": "AGE-SECRET-KEY-PQ-1TEST"}):
            self.assertEqual(recipient_for_backup(self.root), recipient)
            for invalid in ("age1pq1" + "q" * 4090, "age1pq1abc\nxyz", "age1pq1!"):
                with patch.dict(os.environ, {"BACKUP_AGE_RECIPIENT": invalid}):
                    with self.assertRaises(RecoveryKeyError):
                        recipient_for_backup(self.root)
        with patch.dict(os.environ, {"BACKUP_AGE_RECIPIENT": recipient}):
            with self.assertRaises(RecoveryKeyError):
                recipient_for_backup(self.root)

    def test_archive_stanza_inspection_and_rollback_compatibility(self):
        classic_archive = self.root / "classic.age"
        classic_archive.write_bytes(
            b"age-encryption.org/v1\n-> X25519 abcdef\nbody\n--- mac\npayload"
        )
        pq_archive = self.root / "hybrid.age"
        pq_archive.write_bytes(
            b"age-encryption.org/v1\n-> mlkem768x25519 pqenc\nbody\n--- mac\npayload"
        )
        classic_key = self.root / "classic.key"
        classic_key.write_text("AGE-SECRET-KEY-1TESTKEYDATA\n", encoding="ascii")
        classic_key.chmod(0o600)
        pq_key = self.root / "pq.key"
        pq_key.write_text("AGE-SECRET-KEY-PQ-1TESTKEYDATA\n", encoding="ascii")
        pq_key.chmod(0o600)

        self.assertEqual(inspect_age_archive_stanzas(classic_archive), ("X25519",))
        self.assertEqual(inspect_age_archive_stanzas(pq_archive), ("mlkem768x25519",))
        self.assertEqual(detect_identity_format(classic_key), "classic")
        self.assertEqual(detect_identity_format(pq_key), "hybrid-pq")

        ok_classic = verify_rollback_age_compatibility(
            archive_path=classic_archive, identity_path=classic_key, target_supports_pq=False
        )
        self.assertTrue(ok_classic["compatible"])
        ok_pq = verify_rollback_age_compatibility(
            archive_path=pq_archive, identity_path=pq_key, target_supports_pq=True
        )
        self.assertTrue(ok_pq["compatible"])

        with self.assertRaisesRegex(RecoveryKeyError, "post-quantum"):
            verify_rollback_age_compatibility(archive_path=pq_archive, target_supports_pq=False)
        with self.assertRaisesRegex(RecoveryKeyError, "hybrid-pq"):
            verify_rollback_age_compatibility(identity_path=pq_key, target_supports_pq=False)

        pq_key.chmod(0o644)
        with self.assertRaises(RecoveryKeyError):
            detect_identity_format(pq_key)
        link = self.root / "link.age"
        link.symlink_to(classic_archive)
        with self.assertRaises(RecoveryKeyError):
            inspect_age_archive_stanzas(link)
