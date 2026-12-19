"""Read-only independent submission Milter wiring audit contracts."""
import unittest
from scripts.audit_mailcow_submission import audit


MAIN = "smtpd_milters = inet:rspamd:9900\nmilter_default_action = tempfail\n"
SERVICES = ("smtp inet n - n - 1 postscreen\n"
            "submission inet n - n - - smtpd\n"
            "smtps inet n - n - - smtpd\n"
            "588 inet n - n - - smtpd\n")
OVERRIDES = "".join(
    f"{service}/inet/smtpd_milters = inet:rspamd:9900,inet:osw-proof:10045\n"
    f"{service}/inet/milter_macro_daemon_name = OPENSIGWEAVE_SUBMISSION\n"
    for service in ("submission", "smtps", "588")
)


class IndependentAuditTests(unittest.TestCase):
    def failures(self, overrides):
        return [message for level, message in audit(
            MAIN, SERVICES, overrides, "rspamd", "osw-proof") if level == "FAIL"]

    def test_valid_submission_chain_passes(self):
        self.assertEqual(self.failures(OVERRIDES), [])

    def test_missing_last_milter_on_any_submission_fails(self):
        bad = OVERRIDES.replace(
            "588/inet/smtpd_milters = inet:rspamd:9900,inet:osw-proof:10045",
            "588/inet/smtpd_milters = inet:rspamd:9900")
        self.assertTrue(any("588:" in msg for msg in self.failures(bad)))

    def test_milter_before_rspamd_rejected(self):
        bad = OVERRIDES.replace(
            "inet:rspamd:9900,inet:osw-proof:10045",
            "inet:osw-proof:10045,inet:rspamd:9900")
        self.assertTrue(any("not after Rspamd" in msg for msg in self.failures(bad)))

    def test_missing_trusted_submission_marker_rejected(self):
        bad = OVERRIDES.replace(
            "submission/inet/milter_macro_daemon_name = OPENSIGWEAVE_SUBMISSION\n", "")
        self.assertTrue(any("submission:" in msg and "marker" in msg
                            for msg in self.failures(bad)))

    def test_inbound_port_25_cannot_inherit_proof_milter(self):
        bad_main = MAIN.replace("inet:rspamd:9900",
                                "inet:rspamd:9900,inet:osw-proof:10045")
        self.assertTrue(any("Port-25" in msg for level, msg in audit(
            bad_main, SERVICES, OVERRIDES, "rspamd", "osw-proof") if level == "FAIL"))


if __name__ == "__main__":
    unittest.main()
