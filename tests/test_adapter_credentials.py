"""First-install credential preflight is read-only and redacted."""
from pathlib import Path
import unittest
from unittest.mock import patch
from scripts import mailcow_lifecycle as backend
from scripts import osw_adapter as manager


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.impl = backend.MailcowLifecycle()
        self.ctx = manager.Context("mailcow_rspamd", Path("/opt/mailcow"), "beta")
        self.url = "https://engine.example.test/api/v1/engine/signatures/"
        self.key = "k"*40

    def preflight(self, **kw):
        args = dict(action="install", engine_url=self.url, key_file=None, adopt=False)
        args.update(kw)
        self.impl.prepare_credentials(self.ctx, **args)

    def test_protected_file_remains_in_memory(self):
        with patch.object(self.impl, "discover", return_value=manager.Discovery("absent")), \
             patch.object(backend.os.path, "lexists", return_value=False), \
             patch.object(backend.setup, "load_state", return_value=None), \
             patch.object(manager, "_read_private", return_value=(self.key+"\n").encode()) as read, \
             patch.object(backend.setup, "atomic") as write:
            self.preflight(key_file=Path("/root/private/engine.key"))
            read.assert_called_once_with(Path("/root/private/engine.key"), limit=4097)
            self.assertEqual(self.impl._provisioning_key, self.key)
            write.assert_not_called()

    def test_noninteractive_first_install_requires_file(self):
        with patch.object(self.impl, "discover", return_value=manager.Discovery("absent")), \
             patch.object(backend.os.path, "lexists", return_value=False), \
             patch.object(backend.setup, "load_state", return_value=None), \
             patch("sys.stdin.isatty", return_value=False):
            with self.assertRaisesRegex(manager.LifecycleError, "MASKED_TTY"):
                self.preflight()

    def test_existing_key_is_not_replaced(self):
        with patch.object(self.impl, "discover", return_value=manager.Discovery("managed", "a"*40)), \
             patch.object(backend.os.path, "lexists", return_value=True), \
             patch.object(backend, "_safe_key", return_value=self.key), \
             patch.object(manager, "_read_private", return_value=b"x"*40):
            with self.assertRaisesRegex(manager.LifecycleError, "REPLACEMENT_REFUSED"):
                self.preflight(key_file=Path("/root/private/other.key"))
            self.assertIsNone(self.impl._provisioning_key)

    def test_missing_managed_key_cannot_be_reprovisioned(self):
        with patch.object(self.impl, "discover", return_value=manager.Discovery("managed", "a"*40)), \
             patch.object(backend.os.path, "lexists", return_value=False):
            with self.assertRaisesRegex(manager.LifecycleError, "MANAGED_ENGINE_KEY_MISSING"):
                self.preflight()

    def test_interrupted_transaction_blocks_credential_read(self):
        with patch.object(self.impl, "discover", return_value=manager.Discovery("interrupted")), \
             patch.object(manager, "_read_private") as read:
            with self.assertRaises(manager.LifecycleError) as error:
                self.preflight(key_file=Path("/root/private/key"))
            self.assertEqual(error.exception.code, manager.Exit.RECOVERY)
            read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
