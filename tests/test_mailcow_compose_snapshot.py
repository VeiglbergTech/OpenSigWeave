"""Security checks for the protected Compose snapshot."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from scripts import mailcow_compose_snapshot as snap


class ComposeSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "mailcow"
        self.root.mkdir()
        store = base / "private" / "compose"
        store.parent.mkdir(mode=0o700)
        for k, v in (("STORE", store), ("SOURCE", store / "compose.json"),
                     ("RECEIPT", store / "approval.json"), ("EMPTY_ENV", store / "empty.env"),
                     ("PENDING", store / "replace-pending.json")):
            item = patch.object(snap, k, v)
            item.start()
            self.addCleanup(item.stop)
        for target, func in (
                ("_trusted_directory", lambda path, create=False: None),
                ("_protected_regular", lambda path, limit=1024 * 1024:
                 path.read_bytes() if path.exists() else None)):
            item = patch.object(snap.mount, target, side_effect=func)
            item.start()
            self.addCleanup(item.stop)
        self.candidate = base / "reviewed.json"

    def data(self):
        return json.dumps({"name": "mailcow", "services": {
            "rspamd-mailcow": {"image": "rspamd:test", "volumes": [
                {"type": "bind", "source": str(self.root / "data/conf/rspamd"),
                 "target": "/etc/rspamd", "read_only": False}]},
            "other": {"image": "test"}
        }}).encode()

    def test_digest_approval_pins_all_compose_inputs(self):
        data = self.data()
        self.candidate.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "CANDIDATE_CHANGED"):
            snap.approve(self.root, self.candidate, "a" * 64)
        self.assertFalse(snap.STORE.exists())
        sha = hashlib.sha256(data).hexdigest()
        self.assertEqual(snap.approve(self.root, self.candidate, sha), sha)
        cmd = snap.command(self.root, ["up", "-d", "--no-deps", "rspamd-mailcow"])
        self.assertIn(str(snap.SOURCE), cmd)
        self.assertIn(str(snap.STORE), cmd)
        self.assertNotIn(str(self.root), cmd)
        self.assertEqual(snap.read(self.root)["name"], "mailcow")
        with self.assertRaisesRegex(ValueError, "ALREADY_APPROVED"):
            snap.approve(self.root, self.candidate, sha)

    def test_lifecycle_routes_all_docker_compose_commands_to_pinned_snapshot(self):
        from scripts import mailcow_setup as setup
        from scripts import mailcow_policy_mount as mount
        data = self.data()
        self.candidate.write_bytes(data)
        snap.approve(self.root, self.candidate, hashlib.sha256(data).hexdigest())
        with patch.object(setup.subprocess, "run") as process:
            setup.run(["docker", "compose", "up", "-d", "--no-deps",
                       "rspamd-mailcow"], self.root)
            cmd = process.call_args.args[0]
            self.assertEqual(cmd, snap.command(self.root, [
                "up", "-d", "--no-deps", "rspamd-mailcow"]))
            self.assertNotIn(str(self.root), cmd)
        self.assertEqual(mount.effective_config(self.root), snap.read(self.root))

    def test_isolated_compose_environment_and_command_restrictions(self):
        data = self.data()
        self.candidate.write_bytes(data)
        snap.approve(self.root, self.candidate, hashlib.sha256(data).hexdigest())
        with patch.dict(snap.os.environ, {
            "COMPOSE_FILE": "/tmp/evil.yaml",
            "COMPOSE_PROJECT_NAME": "wrong",
            "DOCKER_HOST": "tcp://attacker:2375",
            "DOCKER_CONTEXT": "attacker",
            "LD_PRELOAD": "/tmp/evil.so",
            "PATH": "/tmp"
        }):
            env = snap.environment()
        self.assertNotIn("COMPOSE_FILE", env)
        self.assertNotIn("COMPOSE_PROJECT_NAME", env)
        self.assertNotIn("DOCKER_CONTEXT", env)
        self.assertNotIn("LD_PRELOAD", env)
        self.assertEqual(env["DOCKER_HOST"], "unix:///var/run/docker.sock")
        self.assertEqual(env["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin")
        with self.assertRaisesRegex(ValueError, "COMMAND_DENIED"):
            snap.command(self.root, ["up", "-f", "/tmp/untrusted.yml"])
        with self.assertRaisesRegex(ValueError, "COMMAND_DENIED"):
            snap.command(self.root, ["run", "--rm", "rspamd-mailcow"])

    def test_tampering_or_missing_receipt_fails_closed(self):
        data = self.data()
        self.candidate.write_bytes(data)
        snap.approve(self.root, self.candidate, hashlib.sha256(data).hexdigest())
        snap.SOURCE.write_bytes(data + b" ")
        with self.assertRaisesRegex(ValueError, "APPROVAL_INVALID"):
            snap.command(self.root, ["config"])
        snap.RECEIPT.unlink()
        with self.assertRaisesRegex(ValueError, "MISSING"):
            snap.approved(self.root)

    def test_rejects_indirect_inputs_privileges_and_relative_sources(self):
        data = json.loads(self.data())
        changes = (
            lambda v: v["services"]["rspamd-mailcow"].update(privileged=True),
            lambda v: v["services"]["rspamd-mailcow"].update(env_file=[".env"]),
            lambda v: v["services"]["rspamd-mailcow"].update(build="."),
            lambda v: v["services"]["rspamd-mailcow"]["volumes"][0].update(source="../etc"),
            lambda v: v["services"]["rspamd-mailcow"].update(command="echo $" + "{DANGER}"),
        )
        for change in changes:
            value = json.loads(json.dumps(data))
            change(value)
            with self.assertRaisesRegex(ValueError, "COMPOSE_SNAPSHOT"):
                snap.validate(json.dumps(value).encode())

    def test_docker_socket_and_private_storage_never_leak_to_other_services(self):
        value = json.loads(self.data())
        for source in ("/var/run/docker.sock", str(snap.STORE.parent),
                       str(snap.STORE), "/"):
            with self.subTest(source=source):
                data = json.loads(json.dumps(value))
                data["services"]["other"]["volumes"] = [
                    {"type": "bind", "source": source, "target": "/expose", "read_only": True}]
                with self.assertRaisesRegex(ValueError, "PROTECTED_SOURCE"):
                    snap.validate(json.dumps(data).encode())

    def test_explicit_replacement_and_recovery_of_interrupted_snapshot(self):
        original = self.data()
        self.candidate.write_bytes(original)
        old_sha = hashlib.sha256(original).hexdigest()
        snap.approve(self.root, self.candidate, old_sha)
        proposed = json.loads(original)
        proposed["services"]["other"]["image"] = "test:new"
        newer = json.dumps(proposed).encode()
        new_sha = hashlib.sha256(newer).hexdigest()
        self.candidate.write_bytes(newer)
        with self.assertRaisesRegex(ValueError, "PREVIOUS_CHANGED"):
            snap.replace(self.root, self.candidate, new_sha, "0" * 64)
        self.assertEqual(snap.replace(self.root, self.candidate, new_sha, old_sha), new_sha)
        self.assertEqual(snap.read(self.root)["services"]["other"]["image"], "test:new")
        with self.assertRaisesRegex(ValueError, "NO_PENDING_REPLACEMENT"):
            snap.recover_replacement(self.root)

    def test_pending_snapshot_blocks_compose_and_recovers_old_bytes(self):
        original = self.data()
        self.candidate.write_bytes(original)
        old_sha = hashlib.sha256(original).hexdigest()
        snap.approve(self.root, self.candidate, old_sha)
        proposed = json.loads(original)
        proposed["services"]["other"]["image"] = "test:new"
        newer = json.dumps(proposed).encode()
        new_sha = hashlib.sha256(newer).hexdigest()
        next_receipt = (json.dumps({"root": str(self.root), "sha256": new_sha,
                                    "project": "mailcow"}, sort_keys=True) + "\n").encode()
        journal = {"root": str(self.root), "old_sha256": old_sha,
                   "new_sha256": new_sha,
                   "old_doc": snap.base64.b64encode(original).decode(),
                   "old_receipt": snap.base64.b64encode(snap.RECEIPT.read_bytes()).decode(),
                   "new_receipt": snap.base64.b64encode(next_receipt).decode()}
        snap.PENDING.write_text(json.dumps(journal))
        snap.SOURCE.write_bytes(newer)
        with self.assertRaisesRegex(ValueError, "REPLACEMENT_PENDING"):
            snap.command(self.root, ["up", "rspamd-mailcow"])
        self.assertEqual(snap.recover_replacement(self.root), old_sha)
        self.assertEqual(snap.SOURCE.read_bytes(), original)
        self.assertEqual(snap.read(self.root)["name"], "mailcow")
        self.assertFalse(snap.PENDING.exists())

    def test_store_must_be_private(self):
        snap.STORE.mkdir(mode=0o755)
        self.candidate.write_bytes(self.data())
        with self.assertRaisesRegex(ValueError, "STORE_NOT_PRIVATE"):
            snap.approve(self.root, self.candidate, hashlib.sha256(self.data()).hexdigest())


if __name__ == "__main__":
    unittest.main()
