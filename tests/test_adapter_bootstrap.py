"""Deterministic bootstrap generation and state routing, no host mutation."""
import subprocess
from pathlib import Path
import tempfile
import unittest

from scripts import adapter_bootstrap as boot
from scripts import adapter_package as pkg
from scripts import adapter_trust as trust


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        key = self.root / "fixture.pem"
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "Ed25519",
                        "-out", str(key)], check=True, capture_output=True)
        self.public = pkg._openssl("pkey", "-in", str(key), "-pubout")
        self.pin = trust.fingerprint(self.public)
        self.source = Path(__file__).resolve().parents[1]

    def build(self, **kw):
        args = dict(version="0.1.0", channel="beta", public_key=self.public, key_id=self.pin)
        args.update(kw)
        return boot.build(self.source, **args)

    def test_deterministic_bootstrap_and_actual_isolated_help(self):
        data = self.build()
        self.assertEqual(data, self.build())
        path = self.root / "bootstrap.py"
        path.write_bytes(data)
        result = subprocess.run(["/usr/bin/python3", "-IB", str(path), "--help"],
                                capture_output=True, text=True, timeout=15, check=True)
        self.assertIn("--publisher-key-id", result.stdout)
        self.assertIn("--key-file", result.stdout)
        self.assertNotIn("ENGINE_API_KEY=", result.stdout)

    def test_wrong_publisher_pin_is_rejected_before_root_or_host_access(self):
        path = self.root / "bootstrap.py"
        path.write_bytes(self.build())
        result = subprocess.run(["/usr/bin/python3", "-IB", str(path),
                                 "--publisher-key-id", "0"*64],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 5)
        self.assertIn("INDEPENDENT_PUBLISHER_PIN_MISMATCH", result.stderr)
        with self.assertRaises(pkg.PackageError):
            self.build(key_id="0"*64)

    def test_auto_routes_and_never_automatically_repairs_or_recovers(self):
        namespace = {"__name__": "fixture"}
        exec(compile(boot.ENTRY, "<test-bootstrap-entry>", "exec"), namespace)
        choose = namespace["choose_action"]
        for state, expected in (("absent", "install"), ("legacy", "install"),
                                ("managed", "update"), ("migration_required", "update")):
            self.assertEqual(choose("auto", state, True), expected)
        for state in ("damaged", "interrupted", "conflict", "unknown"):
            with self.assertRaises(ValueError):
                choose("auto", state, False)
        self.assertEqual(choose("recover", "interrupted", False), "recover")
        self.assertEqual(choose("repair", "damaged", False), "repair")
        with self.assertRaisesRegex(ValueError, "ADOPTION"):
            choose("auto", "legacy", False)


if __name__ == "__main__":
    unittest.main()
