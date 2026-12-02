"""Read-only full-stack Mailcow preparation preflight scenarios."""
import tempfile
from pathlib import Path
import unittest
from unittest import mock

from scripts import check_mailcow_full_stack_preflight as check

BRIDGE = [{"ifname": "br-mailcow", "addr_info": [
    {"family": "inet", "local": "172.22.1.1"}]}]
MAIN = "smtpd_milters = inet:rspamd:9900\nmilter_default_action = accept\n"
SERVICES = ("smtp inet n - n - 1 postscreen\n"
            "smtpd pass - - n - - smtpd\n"
            "submission inet n - n - - smtpd\n")
MASTER = ("smtp inet n - n - 1 postscreen\n"
          "smtpd pass - - n - - smtpd\n"
          "submission inet n - n - - smtpd\n"
          "  -o smtpd_tls_security_level=encrypt\n")


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "mailcow"
        self.source = base / "source"
        (self.root / "data/conf/postfix").mkdir(parents=True)
        (self.root / "data/conf/rspamd").mkdir(parents=True)
        (self.root / "compose.yaml").write_text("services: {}\n")
        (self.root / "data/conf/postfix/master.cf").write_text(MASTER)
        for asset in check.ASSETS:
            path = self.source / asset
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# test asset\n")

    def inspect(self, **kw):
        opts = dict(interfaces=BRIDGE, has_milter=True,
                    postconf=lambda flag: {"-n": MAIN, "-M": SERVICES, "-P": ""}[flag])
        opts.update(kw)
        with mock.patch.object(check.setup, "STATE", self.root / "no-managed.json"), \
             mock.patch.object(check.setup, "LEGACY_BACKUP", self.root / "no-backup.json"):
            return check.inspect(self.root, self.source, "172.22.1.1", **opts)

    def test_is_read_only_and_returns_non_approval(self):
        original = (self.root / "data/conf/postfix/master.cf").read_bytes()
        result = self.inspect()
        self.assertTrue(result["preflight_passed"], result)
        self.assertFalse(result["integration_installed"])
        self.assertFalse(result["smtp_acceptance_tested"])
        self.assertEqual((self.root / "data/conf/postfix/master.cf").read_bytes(), original)

    def test_missing_source_dependency_blocks(self):
        (self.source / check.ASSETS[2]).unlink()
        result = self.inspect()
        self.assertFalse(result["preflight_passed"])
        self.assertTrue(any("source" in item["check"].lower() for item in result["findings"]))

    def test_unavailable_host_py_milter_blocks(self):
        result = self.inspect(has_milter=False)
        self.assertFalse(result["preflight_passed"])

    def test_missing_rspamd_or_missing_listener_blocks(self):
        result = self.inspect(postconf=lambda flag: {"-n": MAIN.replace("rspamd", "unknown"),
            "-M": SERVICES, "-P": ""}[flag])
        self.assertFalse(result["preflight_passed"])

    def test_public_or_nonbridge_ipv4_rejected(self):
        for ip in ("127.0.0.1", "8.8.8.8", "::1", "172.22.2.1"):
            with self.subTest(ip=ip):
                with self.assertRaises(ValueError):
                    check.bridge_address(ip, BRIDGE)

    def test_preexisting_state_blocks(self):
        with mock.patch.object(check.setup, "STATE", self.root / "compose.yaml"), \
             mock.patch.object(check.setup, "LEGACY_BACKUP", self.root / "no.json"):
            result = check.inspect(
                self.root, self.source, "172.22.1.1", interfaces=BRIDGE,
                has_milter=True, postconf=lambda flag: {"-n": MAIN, "-M": SERVICES, "-P": ""}[flag])
            self.assertFalse(result["preflight_passed"])


if __name__ == "__main__":
    unittest.main()
