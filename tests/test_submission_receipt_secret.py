"""Credential handling for isolated independent Submission services."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts.opensigweave_receipt_secret import read_receipt_key


class ReceiptSecretTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.secret = Path(self.temp.name) / "receipt.key"
        self.secret.write_text("z" * 48 + "\n")
        self.secret.chmod(0o600)

    def test_root_only_file_with_optional_newline(self):
        with mock.patch.dict(os.environ, {"OSW_SUBMISSION_RECEIPT_KEY_FILE": str(self.secret),
                                          "OSW_SUBMISSION_RECEIPT_KEY": ""}):
            self.assertEqual(read_receipt_key(), "z" * 48)

    def test_symlink_or_group_readable_file_refused(self):
        link = self.secret.with_name("link")
        link.symlink_to(self.secret)
        for file in (link, self.secret):
            with self.subTest(path=file):
                if file == self.secret:
                    self.secret.chmod(0o640)
                with mock.patch.dict(os.environ, {"OSW_SUBMISSION_RECEIPT_KEY_FILE": str(file),
                                                  "OSW_SUBMISSION_RECEIPT_KEY": ""}):
                    with self.assertRaises(ValueError):
                        read_receipt_key()

    def test_conflicting_file_and_env_are_rejected(self):
        with mock.patch.dict(os.environ, {"OSW_SUBMISSION_RECEIPT_KEY_FILE": str(self.secret),
                                          "OSW_SUBMISSION_RECEIPT_KEY": "z" * 48}):
            with self.assertRaisesRegex(ValueError, "Conflicting"):
                read_receipt_key()

    def test_direct_env_for_offline_prototype(self):
        with mock.patch.dict(os.environ, {"OSW_SUBMISSION_RECEIPT_KEY_FILE": "",
                                          "OSW_SUBMISSION_RECEIPT_KEY": "z" * 48}):
            self.assertEqual(read_receipt_key(), "z" * 48)

    def test_empty_short_and_multiline_refused(self):
        for value in ("", "a" * 10, "a" * 32 + "\n", "REPLACE_" + "a" * 40):
            with self.subTest(size=len(value)):
                with mock.patch.dict(os.environ, {"OSW_SUBMISSION_RECEIPT_KEY_FILE": "",
                                                  "OSW_SUBMISSION_RECEIPT_KEY": value}):
                    with self.assertRaises(ValueError):
                        read_receipt_key()


if __name__ == "__main__":
    unittest.main()
