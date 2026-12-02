"""Safety checks for the future one-command full Mailcow rollback launcher.

The backend is intentionally not installed yet. No real services are changed.
"""
from pathlib import Path
import hashlib
import json
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace

from scripts import mailcow_rollback_entrypoint as entry


def hashed(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class MailcowRollbackEntrypointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "mailcow"
        self.root.mkdir()
        (self.root / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
        self.state = json.dumps({"root": str(self.root), "revision": "a" * 40}).encode()
        self.backend = b"#!/usr/bin/env python3\n# test-only backend\n"
        self.manifest_data = {
            "format": entry.FORMAT,
            "install_id": "a1" * 16,
            "mailcow_root": str(self.root),
            "install_state_sha256": hashed(self.state),
            "rollback_backend_sha256": hashed(self.backend),
            "components": sorted(entry.REQUIRED_COMPONENTS),
        }

    def manifest(self, *, changed=None) -> bytes:
        return json.dumps(changed if changed is not None else self.manifest_data).encode()

    def test_valid_preflight_requires_complete_host_inventory(self):
        self.assertEqual(entry.verify_manifest(
            self.state, self.manifest(), self.backend), self.root)

    def test_reject_incomplete_manifest(self):
        for bad in (
            {**self.manifest_data, "components": ["rspamd", "postfix_submission"]},
            {**self.manifest_data, "components": [{"not": "hashable"}]},
            {**self.manifest_data, "components": ["rspamd"] * 7},
            {**self.manifest_data, "format": "older-partial-rollback"},
            {**self.manifest_data, "unexpected": True},
            {**self.manifest_data, "install_id": "missing"},
        ):
            with self.subTest(bad=str(bad)[:45]):
                with self.assertRaises(entry.RollbackNotReady):
                    entry.verify_manifest(self.state, self.manifest(changed=bad),
                                          self.backend)

    def test_reject_changes_to_state_backend_or_root(self):
        for state, manifest, backend in (
            (self.state + b"\n", self.manifest(), self.backend),
            (self.state, self.manifest(), self.backend + b"\n# modified"),
            (self.state, self.manifest(changed={
                **self.manifest_data, "mailcow_root": "/other/host"}), self.backend),
            (self.state, self.manifest(changed={
                **self.manifest_data, "rollback_backend_sha256": "broken"}), self.backend),
        ):
            with self.subTest(state=state[-8:], backend=backend[-8:]):
                with self.assertRaises(entry.RollbackNotReady):
                    entry.verify_manifest(state, manifest, backend)

    def test_symlink_mailcow_root_refused(self):
        link = Path(self.temp.name) / "alias"
        link.symlink_to(self.root, target_is_directory=True)
        other = json.dumps({"root": str(link)}).encode()
        data = {
            **self.manifest_data,
            "mailcow_root": str(link),
            "install_state_sha256": hashed(other)
        }
        with self.assertRaises(entry.RollbackNotReady):
            entry.verify_manifest(other, self.manifest(changed=data), self.backend)

    def test_no_args_accepted_and_no_backend_called(self):
        with mock.patch.object(entry, "run") as runner:
            self.assertEqual(entry.main(["unexpected"]), 2)
            runner.assert_not_called()

    def test_root_required_before_reading_any_metadata(self):
        with mock.patch.object(entry.os, "geteuid", return_value=1000), \
             mock.patch.object(entry, "protected_file") as open_file, \
             mock.patch.object(entry.subprocess, "run") as backend:
            self.assertEqual(entry.main([]), 1)
            open_file.assert_not_called()
            backend.assert_not_called()

    def test_missing_manifest_refuses_to_call_partial_rollback(self):
        def read(path, **_):
            if path == entry.MANIFEST:
                raise entry.RollbackNotReady("Not a full-stack install")
            return self.state
        with mock.patch.object(entry.os, "geteuid", return_value=0), \
             mock.patch.object(entry, "protected_file", side_effect=read), \
             mock.patch.object(entry.subprocess, "run") as backend:
            self.assertEqual(entry.main([]), 1)
            backend.assert_not_called()

    def test_backend_exit_nonzero_is_a_failure(self):
        data = {entry.STATE: self.state,
                entry.MANIFEST: self.manifest(),
                entry.BACKEND: self.backend}
        with mock.patch.object(entry.os, "geteuid", return_value=0), \
             mock.patch.object(entry, "protected_file", side_effect=lambda p, **_: data[p]), \
             mock.patch.object(entry.subprocess, "run",
                               return_value=SimpleNamespace(returncode=1)) as backend:
            self.assertEqual(entry.main([]), 1)
            argv = backend.call_args.args[0]
            self.assertIn("rollback-all", argv)
            self.assertNotIn("rollback", argv)

    def test_completion_receipt_required_after_successful_backend(self):
        data = {entry.STATE: self.state,
                entry.MANIFEST: self.manifest(),
                entry.BACKEND: self.backend}
        with mock.patch.object(entry.os, "geteuid", return_value=0), \
             mock.patch.object(entry, "protected_file",
                               side_effect=lambda p, **_: data[p] if p in data else
                               (_ for _ in ()).throw(entry.RollbackNotReady("Missing completion proof"))), \
             mock.patch.object(entry.subprocess, "run",
                               return_value=SimpleNamespace(returncode=0)):
            self.assertEqual(entry.main([]), 1)

    def test_valid_completion_receipt_allows_success(self):
        data = {entry.STATE: self.state, entry.MANIFEST: self.manifest(),
                entry.BACKEND: self.backend,
                entry.COMPLETE: json.dumps({
                    "format": entry.FORMAT,
                    "install_id": "a1" * 16,
                    "manifest_sha256": hashed(self.manifest()),
                    "result": "completed",
                }).encode()}
        with mock.patch.object(entry.os, "geteuid", return_value=0), \
             mock.patch.object(entry, "protected_file",
                               side_effect=lambda p, **_: data[p]), \
             mock.patch.object(entry.subprocess, "run",
                               return_value=SimpleNamespace(returncode=0)):
            self.assertEqual(entry.main([]), 0)

    def test_old_completion_record_cannot_be_replayed_on_another_install(self):
        data = {
            entry.STATE: self.state,
            entry.MANIFEST: self.manifest(),
            entry.BACKEND: self.backend,
            entry.COMPLETE: json.dumps({
                "format": entry.FORMAT, "install_id": "b2" * 16,
                "manifest_sha256": hashed(self.manifest()),
                "result": "completed",
            }).encode(),
        }
        with mock.patch.object(entry.os, "geteuid", return_value=0), \
             mock.patch.object(entry, "protected_file",
                               side_effect=lambda p, **_: data[p]), \
             mock.patch.object(entry.subprocess, "run",
                               return_value=SimpleNamespace(returncode=0)):
            self.assertEqual(entry.main([]), 1)

    def test_protected_recovery_file_refuses_symlink_and_permissive_modes(self):
        trusted = Path(self.temp.name) / "state.json"
        trusted.write_text("{}")
        trusted.chmod(0o644)
        with self.assertRaises(entry.RollbackNotReady):
            entry.protected_file(trusted)
        trusted.chmod(0o600)
        unsafe_link = Path(self.temp.name) / "state-link.json"
        unsafe_link.symlink_to(trusted)
        with self.assertRaises(entry.RollbackNotReady):
            entry.protected_file(unsafe_link)

    def test_malformed_json_and_duplicate_keys_refused(self):
        for payload in (b"", b"[]", b'{"a":1,"a":2}', b"\xff"):
            with self.subTest(payload=payload):
                with self.assertRaises(entry.RollbackNotReady):
                    entry.unique_json(payload)


if __name__ == "__main__":
    unittest.main()
