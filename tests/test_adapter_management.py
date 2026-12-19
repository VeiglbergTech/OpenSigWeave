import ast
import hashlib
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from core.adapter_management import (ACTIONS, HostSettings, CommandRequest, host_settings,
                                     command_options, install_command, local_command)
from core.adapter_runtime import desired_config


class AdapterManagementTests(unittest.TestCase):
    def setUp(self):
        self.key = "K" * 32 + "'\\$!"
        self.desired = desired_config("/opt/mailcow", "https://engine.example.test/api/v1/engine/signatures/", "enabled", 30)
        self.raw = b"#!/bin/bash\nexit 0\n"
        self.target = {"repository": "VeiglbergTech/OpenSigWeave", "source_commit": "a"*40,
                       "engine_version": "2026.12-beta", "channel": "beta", "installable": True,
                       "manifest_verified": True, "files": [{"path": "scripts/osw-adapter.sh",
                           "url": "https://raw.githubusercontent.com/VeiglbergTech/OpenSigWeave/" + "a"*40 + "/scripts/osw-adapter.sh",
                           "size": len(self.raw), "sha256": hashlib.sha256(self.raw).hexdigest()}]}

    def test_migrate_preferences_without_trust(self):
        host = host_settings({"root": "/opt/mailcow/", "publisher_key_id": "secret", "action": "update",
                              "policy_sync_interval_seconds": 60, "adapter_settings": {"inline_images": "cid"}})
        self.assertEqual(host.root, "/opt/mailcow")
        self.assertEqual(host.policy_sync_interval_seconds, 60)
        self.assertEqual(host.adapter_settings.inline_images, "cid")
        self.assertNotIn("publisher_key_id", host.model_dump())
        for change in ({"publisher_key_id": "secret"}, {"root": "/opt/../foreign"}, {"root": "/"}):
            with self.assertRaises(ValueError):
                HostSettings.model_validate(change)

    def test_install_available_without_host_evidence_and_fail_closed(self):
        options, reason = command_options(self.desired, self.target, {}, key_available=True)
        self.assertEqual(set(options), set(ACTIONS))
        self.assertTrue(all(options.values()))
        self.assertIn("not approved for production", reason)
        for target, report in ((dict(self.target, installable=False), {}), (None, {}),
                               (self.target, {"status": "host_conflict"}),
                               (self.target, {"update_status": "channel_mismatch"})):
            options, reason = command_options(self.desired, target, report, key_available=True)
            self.assertFalse(options["install"])
            self.assertFalse(options["update"])
            self.assertTrue(options["rollback"])
            self.assertTrue(reason)

    def test_verified_bootstrap_passes_secret_only_via_stdin(self):
        command = install_command(self.desired, self.target, self.key)
        self.assertTrue(command.startswith("sudo -- bash -ceu "))
        self.assertTrue(command.endswith(f"<<'OSW_TOKEN'\n{self.key}\nOSW_TOKEN"))
        cmd_head = command.split("<<'OSW_TOKEN'\n", 1)[0]
        self.assertNotIn(self.key, cmd_head)
        self.assertIn("--registration-token-stdin", cmd_head)
        self.assertIn(self.target["files"][0]["sha256"], cmd_head)
        self.assertIn("--max-redirs 0", cmd_head)
        self.assertIn("--noproxy", cmd_head)
        self.assertIn("--proto =https --tlsv1.2", cmd_head)
        self.assertIn("/opt/mailcow", cmd_head)
        self.assertIn(self.target["source_commit"], cmd_head)
        self.assertIn("https://engine.example.test/api/v1/engine/signatures/", cmd_head)
        self.assertLess(cmd_head.index("sha256sum -c"), cmd_head.index('exec "$f"'))
        self.assertIn("OSW-BST-003", cmd_head)
        self.assertIn("OSW-BST-004", cmd_head)
        # No large embedded Python bootstrap
        self.assertNotIn("OSW_INSTALL", command)
        self.assertNotIn("/usr/bin/python3", command)
        for bad in (dict(self.target, installable=False), dict(self.target, source_commit="dev"),
                    dict(self.target, files=[dict(self.target["files"][0], url="https://foreign.example/script")])):
            with self.assertRaises(ValueError):
                install_command(self.desired, bad, self.key)

    def test_default_root_and_verified_repair(self):
        for value in ("", "  ", "/opt/mailcow/"):
            self.assertEqual(HostSettings(root=value).root, "/opt/mailcow")
        self.assertEqual(HostSettings().root, "/opt/mailcow")
        command = install_command(self.desired, self.target, self.key, action="repair")
        cmd_head = command.split("<<'OSW_TOKEN'\n", 1)[0]
        self.assertIn('exec "$f" repair ', cmd_head)
        self.assertIn(self.target["files"][0]["sha256"], cmd_head)
        allowed, _ = command_options(self.desired, self.target, {"update_status": "local_review_required"}, key_available=True)
        self.assertTrue(allowed["repair"])
        self.assertFalse(allowed["install"])
        self.assertFalse(allowed["update"])
        for target, report in ((dict(self.target, installable=False), {}), (self.target, {"status": "host_conflict"}),
                               (self.target, {"update_status": "channel_mismatch"})):
            self.assertFalse(command_options(self.desired, target, report, key_available=True)[0]["repair"])

    def test_only_fixed_administrative_commands(self):
        for action in ACTIONS[1:]:
            expected = "uninstall --all" if action == "uninstall-all" else action
            self.assertEqual(local_command("/opt/mailcow", action), "sudo -- /opt/mailcow/osw-adapter.sh " + expected)
        with self.assertRaises(ValueError):
            local_command("/opt/../bad", "sync")
        with self.assertRaises(ValueError):
            CommandRequest(action="install; reboot", config_revision="a"*64)

    def test_bootstrap_directory_policy_matches_host_manager(self):
        shell = (Path(__file__).resolve().parents[1] / "scripts/osw-adapter.sh").read_text()
        shell = shell.split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0]
        names = {"root_group_only", "safe_root_group_directory", "exchange_registration_token", "revoke_remote_credential"}
        manager = {node.name: node for node in ast.parse(shell).body
                   if isinstance(node, ast.FunctionDef) and node.name in names}
        self.assertEqual(set(manager), names)
        self.assertIn("OSW-BST-002", shell)
        self.assertNotIn("authorize-mailcow-admin", shell)
        # Execute isolated policy function from osw-adapter.sh.
        import errno
        import stat
        from unittest.mock import Mock
        namespace = {"os": Mock(), "errno": errno, "root_group_only": lambda: True}
        node = ast.Module(body=[manager["safe_root_group_directory"]], type_ignores=[])
        exec(compile(node, "<directory-policy>", "exec"), namespace)
        check = namespace["safe_root_group_directory"]
        namespace["os"].getxattr.side_effect = OSError(errno.ENODATA, "no ACL")
        directory = SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFDIR | 0o775)
        self.assertTrue(check("/opt/mailcow", directory))
        for change in ({"st_uid": 1000}, {"st_gid": 1000}, {"st_mode": stat.S_IFDIR | 0o777}):
            self.assertFalse(check("/opt/mailcow", SimpleNamespace(**(vars(directory) | change))))
        namespace["root_group_only"] = lambda: False
        self.assertFalse(check("/opt/mailcow", directory))
        namespace["root_group_only"] = lambda: True
        namespace["os"].getxattr.side_effect = None
        namespace["os"].getxattr.return_value = b"ACL"
        self.assertFalse(check("/opt/mailcow", directory))
        namespace["os"].getxattr.side_effect = OSError(errno.EACCES, "unreadable")
        self.assertFalse(check("/opt/mailcow", directory))
