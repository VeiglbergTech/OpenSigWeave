"""Experiment: accept native age 1.4 hybrid keys without dropping legacy support."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from backup_recovery import RecoveryKeyError, automatic_identity, recipient_for_backup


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
