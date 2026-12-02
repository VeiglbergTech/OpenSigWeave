"""File rollback transaction tests, including interruption and foreign drift."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import mailcow_recovery as recovery


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "mailcow"
        self.root.mkdir()
        self.paths = {"rspamd": self.root / "rspamd.conf.local",
                      "postfix": self.root / "master.cf",
                      "milter": self.root / "milter.service"}
        self.paths["rspamd"].write_bytes(b"manual signature\n")
        self.paths["postfix"].write_bytes(b"original postfix\n")
        self.paths["rspamd"].chmod(0o600)
        self.paths["postfix"].chmod(0o644)
        self.original = recovery.capture(self.paths, install_id="a" * 32, root=self.root)
        for key, path in self.paths.items():
            path.write_bytes(("managed " + key + "\n").encode())
            path.chmod(0o600)
        self.installed = recovery.inventory(self.paths, self.original)
        self.journal = base / "journal.json"

    def test_exact_restore_and_repeatable(self):
        recovery.restore(self.original, self.installed, self.paths, self.journal)
        self.assertEqual(self.paths["rspamd"].read_bytes(), b"manual signature\n")
        self.assertEqual(self.paths["postfix"].read_bytes(), b"original postfix\n")
        self.assertFalse(self.paths["milter"].exists())
        self.assertEqual(self.paths["postfix"].stat().st_mode & 0o777, 0o644)
        recovery.restore(self.original, self.installed, self.paths, self.journal)
        self.assertEqual(set(json.loads(self.journal.read_text())["restored"]),
                         set(self.paths))

    def test_removing_new_managed_file_is_directory_fsynced(self):
        # A SIGKILL/power loss must not resurrect a removed managed unit
        # after the recovery journal has already recorded its deletion.
        self.assertTrue(self.paths["milter"].exists())
        with mock.patch.object(recovery.os, "fsync", wraps=recovery.os.fsync) as sync:
            recovery._atomic_restore(self.paths["milter"], None)
        self.assertFalse(self.paths["milter"].exists())
        self.assertEqual(sync.call_count, 1)

    def test_foreign_drift_blocks_all_mutation(self):
        self.paths["postfix"].write_text("admin changed postfix")
        with self.assertRaisesRegex(ValueError, "Unrelated edits"):
            recovery.restore(self.original, self.installed, self.paths, self.journal)
        self.assertIn(b"managed rspamd", self.paths["rspamd"].read_bytes())
        self.assertFalse(self.journal.exists())

    def test_interrupted_rollback_resumes(self):
        real = recovery._atomic_restore
        counter = [0]
        def interrupted(*args):
            counter[0] += 1
            if counter[0] == 2:
                raise OSError("injected crash")
            return real(*args)
        with mock.patch.object(recovery, "_atomic_restore", side_effect=interrupted):
            with self.assertRaisesRegex(OSError, "injected crash"):
                recovery.restore(self.original, self.installed, self.paths, self.journal)
        self.assertEqual(json.loads(self.journal.read_text())["restored"], ["rspamd"])
        recovery.restore(self.original, self.installed, self.paths, self.journal)
        self.assertFalse(self.paths["milter"].exists())

    def test_reject_tampered_backup_or_journal(self):
        payload = json.loads(self.original)
        payload["files"]["postfix"]["data"] = "eA=="
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            recovery.restore(recovery.encode(payload), self.installed,
                             self.paths, self.journal)
        self.journal.write_text('{"format":"bad","install_id":"a","restored":[]}')
        with self.assertRaisesRegex(ValueError, "journal"):
            recovery.restore(self.original, self.installed, self.paths, self.journal)

    def test_capture_rejects_symlink_and_duplicate_paths(self):
        self.paths["milter"].unlink()
        self.paths["milter"].symlink_to(self.paths["postfix"])
        with self.assertRaises(ValueError):
            recovery.capture(self.paths, install_id="a" * 32, root=self.root)
        with self.assertRaises(ValueError):
            recovery.capture({"a": self.paths["rspamd"], "b": self.paths["rspamd"]},
                             install_id="a" * 32, root=self.root)


if __name__ == "__main__":
    unittest.main()
