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
        self.docker_socket_alias = base / "docker-socket-alias"
        self.docker_socket_alias.symlink_to("/var/run/docker.sock")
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
        for source in ("/var/run/docker.sock", str(self.docker_socket_alias),
                       str(snap.STORE.parent),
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
        snap.STORE.chmod(0o755)
        self.candidate.write_bytes(self.data())
        with self.assertRaisesRegex(ValueError, "STORE_NOT_PRIVATE"):
            snap.approve(self.root, self.candidate, hashlib.sha256(self.data()).hexdigest())

    def test_failed_activation_rolls_back_atomically_and_logs_transaction(self):
        original = self.data()
        self.candidate.write_bytes(original)
        old_sha = hashlib.sha256(original).hexdigest()
        snap.approve(self.root, self.candidate, old_sha)

        proposed = json.loads(original)
        proposed["services"]["other"]["image"] = "test:bad-activation"
        newer = json.dumps(proposed).encode()
        new_sha = hashlib.sha256(newer).hexdigest()
        self.candidate.write_bytes(newer)

        def failing_activate(_root, _cfg):
            raise RuntimeError("docker compose up failed: SECRET_SHOULD_NOT_LEAK")

        with self.assertRaisesRegex(ValueError, "OSW-SNP-003.*COMPOSE_SNAPSHOT_ACTIVATION_FAILED"):
            snap.replace(self.root, self.candidate, new_sha, old_sha, activate=failing_activate)

        self.assertEqual(snap.SOURCE.read_bytes(), original)
        self.assertEqual(snap.read(self.root)["services"]["other"]["image"], "test")
        self.assertFalse(snap.PENDING.exists())

        events = snap.read_transaction_log()
        event_names = [e["event"] for e in events]
        self.assertEqual(
            event_names,
            ["approve_committed", "replace_started", "replace_activation_failed", "replace_rolled_back"],
        )
        raw_log = (snap.STORE / "transactions.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("SECRET_SHOULD_NOT_LEAK", raw_log)

    def test_explicit_rollback_restores_previous_generation(self):
        original = self.data()
        self.candidate.write_bytes(original)
        old_sha = hashlib.sha256(original).hexdigest()
        snap.approve(self.root, self.candidate, old_sha)

        proposed = json.loads(original)
        proposed["services"]["other"]["image"] = "test:v2"
        newer = json.dumps(proposed).encode()
        new_sha = hashlib.sha256(newer).hexdigest()
        self.candidate.write_bytes(newer)
        snap.replace(self.root, self.candidate, new_sha, old_sha)
        self.assertEqual(snap.read(self.root)["services"]["other"]["image"], "test:v2")

        restored_sha = snap.rollback(self.root)
        self.assertEqual(restored_sha, old_sha)
        self.assertEqual(snap.SOURCE.read_bytes(), original)
        self.assertEqual(snap.read(self.root)["services"]["other"]["image"], "test")
        events = [e["event"] for e in snap.read_transaction_log()]
        self.assertIn("rollback_completed", events)

    def test_concurrent_transaction_lock_fails_closed(self):
        import fcntl
        original = self.data()
        self.candidate.write_bytes(original)
        old_sha = hashlib.sha256(original).hexdigest()
        snap.approve(self.root, self.candidate, old_sha)

        proposed = json.loads(original)
        proposed["services"]["other"]["image"] = "test:concurrent"
        newer = json.dumps(proposed).encode()
        new_sha = hashlib.sha256(newer).hexdigest()
        self.candidate.write_bytes(newer)

        lock_path = snap.STORE / ".transaction.lock"
        fd = snap.os.open(lock_path, snap.os.O_CREAT | snap.os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "OSW-SNP-006.*COMPOSE_SNAPSHOT_LOCKED"):
                snap.replace(self.root, self.candidate, new_sha, old_sha)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            snap.os.close(fd)

    def test_stale_snapshot_detection_and_unchanged_mailcow_permissions(self):
        compose_yml = self.root / "docker-compose.yml"
        compose_yml.write_text("services:\n  rspamd-mailcow:\n    image: rspamd:1\n", encoding="utf-8")
        compose_yml.chmod(0o644)
        self.root.chmod(0o755)
        root_mode_before = self.root.stat().st_mode
        file_mode_before = compose_yml.stat().st_mode

        data = self.data()
        self.candidate.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        snap.approve(self.root, self.candidate, sha)

        fresh = snap.require_fresh(self.root)
        self.assertTrue(fresh["tracked"])
        self.assertFalse(fresh["stale"])

        compose_yml.write_text("services:\n  rspamd-mailcow:\n    image: rspamd:2\n", encoding="utf-8")
        stale = snap.check_staleness(self.root)
        self.assertTrue(stale["stale"])
        self.assertEqual(stale["changed"], ["docker-compose.yml"])
        with self.assertRaisesRegex(ValueError, "OSW-SNP-005.*COMPOSE_SNAPSHOT_STALE"):
            snap.require_fresh(self.root)

        self.assertEqual(self.root.stat().st_mode, root_mode_before)
        self.assertEqual(compose_yml.stat().st_mode, file_mode_before)

    def test_symlink_attacks_rejected(self):
        data = self.data()
        self.candidate.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        snap.approve(self.root, self.candidate, sha)

        # Symlink candidate rejected
        sym_candidate = self.candidate.parent / "sym.json"
        sym_candidate.symlink_to(self.candidate)
        with self.assertRaisesRegex(ValueError, "OSW-SNP-001.*COMPOSE_SNAPSHOT_SYMLINK_REJECTED"):
            snap.approve(self.root, sym_candidate, sha)

        # Symlink SOURCE rejected
        real_copy = snap.STORE.parent / "outside.json"
        real_copy.write_bytes(data)
        snap.SOURCE.unlink()
        snap.SOURCE.symlink_to(real_copy)
        with self.assertRaisesRegex(ValueError, "OSW-SNP-001.*COMPOSE_SNAPSHOT_SYMLINK_REJECTED"):
            snap.read(self.root)

    def test_legacy_receipt_compatibility(self):
        data = self.data()
        self.candidate.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        snap.approve(self.root, self.candidate, sha)

        # Overwrite receipt with legacy 3-key format (no mailcow_inputs)
        legacy_receipt = json.dumps({"root": str(self.root), "sha256": sha, "project": "mailcow"}, sort_keys=True) + "\n"
        snap.RECEIPT.write_text(legacy_receipt, encoding="utf-8")

        self.assertEqual(snap.read(self.root)["name"], "mailcow")
        staleness = snap.check_staleness(self.root)
        self.assertFalse(staleness["tracked"])
        self.assertFalse(staleness["stale"])

    def test_setup_lifecycle_blocks_on_pending_snapshot_and_recovers(self):
        from scripts import mailcow_setup as setup
        original = self.data()
        self.candidate.write_bytes(original)
        old_sha = hashlib.sha256(original).hexdigest()
        snap.approve(self.root, self.candidate, old_sha)

        proposed = json.loads(original)
        proposed["services"]["other"]["image"] = "test:interrupted"
        newer = json.dumps(proposed).encode()
        new_sha = hashlib.sha256(newer).hexdigest()
        next_receipt = snap._build_receipt(self.root, new_sha, "mailcow", {})
        journal = {
            "root": str(self.root),
            "old_sha256": old_sha,
            "new_sha256": new_sha,
            "old_doc": snap.base64.b64encode(original).decode(),
            "old_receipt": snap.base64.b64encode(snap.RECEIPT.read_bytes()).decode(),
            "new_receipt": snap.base64.b64encode(next_receipt).decode(),
        }
        snap.PENDING.write_text(json.dumps(journal), encoding="utf-8")
        snap.SOURCE.write_bytes(newer)

        with patch.object(setup, "checked_regular", return_value=None):
            with self.assertRaisesRegex(ValueError, "OSW-SNP-002.*COMPOSE_SNAPSHOT_REPLACEMENT_PENDING"):
                setup._require_no_pending_transaction()
            setup.recover(self.root)
            setup._require_no_pending_transaction()

        self.assertEqual(snap.SOURCE.read_bytes(), original)
        self.assertFalse(snap.PENDING.exists())


if __name__ == "__main__":
    unittest.main()
