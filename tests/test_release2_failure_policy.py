"""Prompt 09: read-only submission/Failure Policy regression matrix.

Synthetic Postfix output only. These tests never contact a mail server or
claim that an actual SMTP 451 response was observed.
"""
import unittest

from scripts.audit_mailcow_submission import audit


LISTENERS = ("submission", "smtps", "588", "10465", "10587")
MAIN = "smtpd_milters = inet:rspamd:9900\nmilter_default_action = accept\n"
SERVICES = ("smtp inet n - n - 1 postscreen\n"
            + "".join(f"{name} inet n - n - - smtpd\n" for name in LISTENERS)
            + "590 inet n - n - - smtpd\n"
            + "591 inet n - n - - smtpd\n"
            + "589 inet n - n - - smtpd\n")
GOOD = "".join(
    f"{service}/inet/milter_default_action = tempfail\n"
    for service in LISTENERS
)


def failures(config):
    return [message for level, message in audit(MAIN, SERVICES, config)
            if level == "FAIL"]


class Release2FailurePolicyAuditTests(unittest.TestCase):
    def test_only_effective_submission_listeners_need_tempfail(self):
        findings = audit(MAIN, SERVICES, GOOD)
        self.assertEqual([msg for level, msg in findings if level == "FAIL"], [])
        self.assertEqual(sum(level == "PASS" for level, _ in findings), 10)
        self.assertFalse(any("Port-25" in msg for _, msg in findings))
        self.assertFalse(any(
            msg.startswith(f"{service}:")
            for _, msg in findings for service in ("589", "590", "591")
        ))

    def test_every_enabled_listener_is_independently_audited(self):
        for service in LISTENERS:
            with self.subTest(service=service):
                partial = GOOD.replace(
                    f"{service}/inet/milter_default_action = tempfail\n", ""
                )
                self.assertTrue(any(message.startswith(service + ":")
                                    and "milter_default_action" in message
                                    for message in failures(partial)))

    def test_no_rspamd_milter_is_rejected_even_with_tempfail(self):
        for service in LISTENERS:
            with self.subTest(service=service):
                modified = GOOD + f"{service}/inet/smtpd_milters = \n"
                self.assertTrue(any(message.startswith(service + ":")
                                    and "smtpd_milters" in message
                                    for message in failures(modified)))

    def test_inbound_policy_is_only_reported_not_reconfigured(self):
        inbound_tempfail = GOOD + "smtp/inet/milter_default_action = tempfail\n"
        findings = audit(MAIN, SERVICES, inbound_tempfail)
        self.assertFalse(any(level == "FAIL" for level, _ in findings))
        self.assertTrue(any(level == "WARN" and "Port-25" in msg
                            for level, msg in findings))
        self.assertEqual(MAIN, "smtpd_milters = inet:rspamd:9900\n"
                               "milter_default_action = accept\n")

    def test_unknown_variable_cannot_fake_required_milter_action(self):
        modified = GOOD + "588/inet/milter_default_action = $arbitrary\n"
        self.assertTrue(any("588:" in msg and "milter_default_action" in msg
                            for msg in failures(modified)))


if __name__ == "__main__":
    unittest.main()
