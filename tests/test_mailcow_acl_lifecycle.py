"""OSW-BST-002 must block every privileged lifecycle command before mutation."""
from contextlib import contextmanager, redirect_stdout
import io
from pathlib import Path
import unittest
from unittest.mock import patch

from scripts import mailcow_lifecycle as lifecycle
from scripts import mailcow_setup as setup
from scripts import osw_adapter as manager


@contextmanager
def _unlocked():
    yield


class MailcowAclLifecycleTests(unittest.TestCase):
    def test_denied_acl_never_reaches_privileged_install_update_repair_or_rollback(self):
        backend = lifecycle.MailcowLifecycle()
        denied = ("OSW-BST-002 path=/opt/mailcow-dockerized "
                  "reason=ACCESS_ACL_UID_1000_WRITABLE")
        for action in ("install", "update", "repair", "rollback", "recover", "sync"):
            with self.subTest(action=action), patch.object(
                    manager, "_require_root"), patch.object(
                    manager, "lifecycle_lock", _unlocked), patch.object(
                    manager, "read_config", return_value=None), patch.object(
                    manager, "publisher_trust_exists", return_value=False), patch.object(
                    setup, "mailcow_root", side_effect=ValueError(denied)), patch.object(
                    backend, "discover") as discover, patch.object(
                    setup, "run") as docker, patch.object(
                    manager, "save_config") as save:
                with redirect_stdout(io.StringIO()) as output:
                    rc = manager.main(
                        [action, "--mailserver-root", "/opt/mailcow-dockerized"],
                        backends={"mailcow_rspamd": backend},
                    )
                self.assertEqual(rc, int(manager.Exit.INTEGRITY))
                self.assertIn(denied, output.getvalue())
                discover.assert_not_called()
                docker.assert_not_called()
                save.assert_not_called()

    def test_uncategorized_acl_errors_remain_redacted(self):
        backend = lifecycle.MailcowLifecycle()
        with patch.object(setup, "mailcow_root",
                          side_effect=ValueError("private secret from other module")):
            with self.assertRaises(manager.LifecycleError) as context:
                backend.resolve_root("/opt/mailcow-dockerized")
            self.assertEqual(context.exception.reason, "MAILCOW_PROJECT_UNAVAILABLE")
            self.assertNotIn("private secret", str(context.exception))

    def test_trusted_acl_root_resolves_without_changing_permissions(self):
        backend = lifecycle.MailcowLifecycle()
        with patch.object(setup, "mailcow_root", return_value=Path("/opt/mailcow-dockerized")) as locate, patch.object(
                setup, "run") as docker:
            self.assertEqual(backend.resolve_root("/opt/mailcow-dockerized"),
                             Path("/opt/mailcow-dockerized"))
            locate.assert_called_once_with("/opt/mailcow-dockerized")
            docker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
