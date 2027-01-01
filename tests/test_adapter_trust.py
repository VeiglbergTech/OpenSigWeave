"""Publisher trust tests: real ephemeral Ed25519 signatures, isolated storage."""
from contextlib import nullcontext
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import adapter_package as pkg
from scripts import adapter_trust as trust


class TrustTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "publisher.json"
        for p in (patch.object(trust, "TRUST_FILE", self.file),
                  patch.object(trust.manager, "RELEASE_HISTORY", self.root / "history.json"),
                  patch.object(trust.manager, "lifecycle_lock", nullcontext),
                  patch.object(trust.manager, "_read_private", side_effect=lambda path, **kw: path.read_bytes() if path.exists() else None),
                  patch.object(trust.manager, "_write_private", side_effect=lambda path, data, **kw: path.write_bytes(data))):
            p.start()
            self.addCleanup(p.stop)
        self.old_key, self.old_pub = self.make_key("old")
        self.new_key, self.new_pub = self.make_key("new")
        self.old_id = trust.fingerprint(self.old_pub)
        self.new_id = trust.fingerprint(self.new_pub)
        self.now = 1800000000

    def make_key(self, name):
        key = self.root / (name + ".pem")
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "Ed25519",
                        "-out", str(key)], check=True, capture_output=True)
        key.chmod(0o600)
        return key, pkg._openssl("pkey", "-in", str(key), "-pubout")

    def statement(self, **kw):
        row = {"schema_version": 1, "repository": pkg.REPOSITORY,
               "purpose": "adapter-publisher-rotation", "old_key_id": self.old_id,
               "new_key_id": self.new_id, "generation": 2, "issued_at": self.now,
               "expires_at": self.now + 3600}
        row.update(kw)
        raw = pkg.canonical(row)
        return raw, pkg.sign_manifest(raw, self.old_key)[0]

    def test_initial_pin_and_no_implicit_replacement(self):
        self.assertIsNone(trust.read())
        with self.assertRaisesRegex(pkg.PackageError, "FINGERPRINT"):
            trust.initialize(self.old_pub, "a"*64)
        self.assertFalse(self.file.exists())
        original = trust.initialize(self.old_pub, self.old_id)
        self.assertEqual(trust.read(), original)
        self.assertEqual(trust.initialize(self.old_pub, self.old_id), original)
        with self.assertRaisesRegex(pkg.PackageError, "ROTATION"):
            trust.initialize(self.new_pub, self.new_id)
        self.assertEqual(trust.read(), original)

    def test_old_root_signed_rotation_and_replay_refusal(self):
        trust.initialize(self.old_pub, self.old_id)
        raw, sig = self.statement()
        result = trust.rotate(raw, sig, self.new_pub, now=self.now)
        self.assertEqual((result.key_id, result.generation), (self.new_id, 2))
        with self.assertRaises(pkg.PackageError):
            trust.rotate(raw, sig, self.new_pub, now=self.now)
        self.assertEqual(trust.read(), result)

    def test_wrong_signer_generation_key_and_expiry_refused(self):
        original = trust.initialize(self.old_pub, self.old_id)
        raw, sig = self.statement()
        for statement, signature, key, now in (
                (raw, pkg.sign_manifest(raw, self.new_key)[0], self.new_pub, self.now),
                (*self.statement(generation=3), self.new_pub, self.now),
                (raw, sig, self.old_pub, self.now),
                (raw, sig, self.new_pub, self.now+3600)):
            with self.subTest(now=now, key=key==self.old_pub):
                with self.assertRaises(pkg.PackageError):
                    trust.rotate(statement, signature, key, now=now)
                self.assertEqual(trust.read(), original)

    def test_missing_trust_with_existing_history_requires_explicit_recovery(self):
        trust.manager.RELEASE_HISTORY.write_text("{}")
        with self.assertRaisesRegex(pkg.PackageError, "MISSING_ROOT"):
            trust.initialize(self.old_pub, self.old_id)
        self.assertFalse(self.file.exists())

    def test_corrupt_local_trust_fails_closed(self):
        trust.initialize(self.old_pub, self.old_id)
        self.file.write_bytes(self.file.read_bytes().replace(self.old_id.encode(), self.new_id.encode()))
        with self.assertRaises(pkg.PackageError):
            trust.read()


if __name__ == "__main__":
    unittest.main()
