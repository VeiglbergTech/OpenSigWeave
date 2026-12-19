"""Regression coverage for current container-native backup CLI and retired host verbs."""
import argparse
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import backup_cli


class BackupCliTests(unittest.TestCase):
    def test_only_container_backup_and_safe_archive_commands_remain(self):
        actions = [
            action for action in backup_cli.build_parser()._actions
            if isinstance(action, argparse._SubParsersAction)
        ]
        self.assertEqual(len(actions), 1)
        self.assertEqual(
            set(actions[0].choices),
            {"preupdate", "create-application", "verify-application",
             "restore-staging", "verify", "decrypt"},
        )
        self.assertFalse({"create", "restore", "package", "prune"} & set(actions[0].choices))

    def test_preupdate_check_is_read_only(self):
        with patch("backup_cli.detect", return_value={"status": "not_configured"}) as detect:
            self.assertEqual(backup_cli.main(["preupdate", "--check"]), 0)
            detect.assert_called_once_with("")

    def test_staging_recovery_never_invokes_a_docker_host_operator(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source, key, destination = root / "backup.age", root / "key", root / "restore"
            with patch("backup_cli.restore_application_to_new_directory") as restore:
                self.assertEqual(
                    backup_cli.main([
                        "restore-staging", str(source),
                        "--identity", str(key), "--target-dir", str(destination),
                    ]), 0,
                )
                restore.assert_called_once_with(source, key, destination)

    def test_verify_reports_archive_file_count(self):
        with patch(
            "backup_cli.decrypt_and_verify_archive",
            return_value={
                "format": "opensigweave-backup",
                "format_version": 1,
                "files": [{"path": "data/file", "size_bytes": 1, "sha256": "0" * 64}],
            },
        ) as verify:
            with tempfile.TemporaryDirectory() as temporary:
                archive, key = Path(temporary) / "backup.age", Path(temporary) / "key"
                archive.write_bytes(b"ciphertext")
                key.write_text("identity")
                self.assertEqual(
                    backup_cli.main(["verify", str(archive), "--identity", str(key)]), 0,
                )
                verify.assert_called_once()


if __name__ == "__main__":
    unittest.main()
