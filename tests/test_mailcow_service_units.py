"""Security contracts for independent no-container systemd templates."""
from pathlib import Path
import unittest

from scripts.mailcow_service_units import units


class ServiceUnitTests(unittest.TestCase):
    def test_isolated_bridge_only_and_systemd_supervision(self):
        rendered = units("172.22.1.1", Path("/opt/mailcow-dockerized"))
        self.assertEqual(len(rendered), 2)
        gate = rendered["opensigweave-mailcow-gate.service"]
        milter = rendered["opensigweave-mailcow-milter.service"]
        self.assertIn("Environment=OSW_SUBMISSION_BIND=172.22.1.1", gate)
        self.assertIn("Environment=OSW_SUBMISSION_POLICY_FILE=/opt/mailcow-dockerized/", gate)
        self.assertIn("inet:10045@172.22.1.1", milter)
        self.assertIn("Requires=opensigweave-mailcow-gate.service", milter)
        for unit in rendered.values():
            self.assertIn("LoadCredential=receipt_key:", unit)
            self.assertIn("OSW_SUBMISSION_RECEIPT_KEY_FILE=%d/receipt_key", unit)
            self.assertNotIn("OSW_SUBMISSION_RECEIPT_KEY=", unit)
            self.assertIn("DynamicUser=yes", unit)
            self.assertIn("Restart=always", unit)
            self.assertIn("ProtectSystem=strict", unit)
            self.assertIn("NoNewPrivileges=true", unit)
            self.assertNotIn("0.0.0.0", unit)
            self.assertNotIn("docker run", unit)
            self.assertNotIn("smtp:25", unit)

    def test_rejects_public_loopback_dns_and_injection(self):
        for ip in ("127.0.0.1", "8.8.8.8", "::1", "bridge.internal",
                   "172.22.1.1\nEnvironment=SECRET=unsafe"):
            with self.subTest(ip=ip):
                with self.assertRaises(ValueError):
                    units(ip, Path("/opt/mailcow-dockerized"))
        with self.assertRaises(ValueError):
            units("172.22.1.1", Path("/opt/x\nEnvironment=bad"))
        with self.assertRaises(ValueError):
            units("172.22.1.1", Path("relative/path"))


if __name__ == "__main__":
    unittest.main()
