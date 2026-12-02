"""Pure master.cf edit tests: no Docker, Postfix or SMTP side effects."""
import unittest

from scripts.plan_mailcow_submission_milter import proposed_changes
from scripts.render_mailcow_submission_master import render_master_cf


MAIN = "smtpd_milters = inet:rspamd:9900\nmilter_default_action = accept\n"
SERVICES = ("smtp inet n - n - 1 postscreen\n"
            "smtpd pass - - n - - smtpd\n"
            "submission inet n - n - - smtpd\n"
            "smtps inet n - n - - smtpd\n"
            "588 inet n - n - - smtpd\n"
            "10587 inet n - n - - smtpd\n"
            "10465 inet n - n - - smtpd\n")
MASTER = ("""# Postfix Mailcow master.cf
smtp inet n - n - 1 postscreen
  -o smtpd_milters=inet:rspamd:9900
smtpd pass - - n - - smtpd
submission inet n - n - - smtpd
  -o smtpd_tls_security_level=encrypt
  -o smtpd_milters=$smtpd_milters
smtps inet n - n - - smtpd
  -o smtpd_tls_wrappermode=yes
588 inet n - n - - smtpd
  -o syslog_name=postfix/sogo
10587 inet n - n - - smtpd
  -o smtpd_upstream_proxy_protocol=haproxy
10465 inet n - n - - smtpd
  -o smtpd_upstream_proxy_protocol=haproxy
590 inet n - n - - smtpd
  -o smtpd_milters=
""")
PROOF = "inet:172.22.1.1:10045"


class MasterCfRenderTests(unittest.TestCase):
    def plan(self, overrides=""):
        return proposed_changes(MAIN, SERVICES, overrides, proof_endpoint=PROOF)

    def test_only_submission_listeners_are_modified(self):
        plan = self.plan()
        self.assertTrue(plan["ready_for_manual_review"])
        result = render_master_cf(MASTER, plan)
        self.assertEqual(result.count("-o milter_default_action=tempfail"), 5)
        self.assertEqual(result.count("-o milter_macro_daemon_name=OPENSIGWEAVE_SUBMISSION"), 5)
        self.assertEqual(result.count(PROOF), 5)
        self.assertEqual(result.split("smtpd pass", 1)[0], MASTER.split("smtpd pass", 1)[0])
        self.assertEqual(result.split("590 inet", 1)[1], MASTER.split("590 inet", 1)[1])
        self.assertIn("-o smtpd_tls_security_level=encrypt", result)
        self.assertIn("-o smtpd_tls_wrappermode=yes", result)

    def test_idempotent_after_effective_overrides_are_updated(self):
        plan = self.plan()
        rendered = render_master_cf(MASTER, plan)
        overrides = "\n".join(
            f"{entry['service']}/inet/{key}={value}"
            for entry in plan["proposed_service_overrides"]
            for key, value in (
                ("smtpd_milters", entry["required_milters"]),
                ("milter_default_action", "tempfail"),
                ("milter_macro_daemon_name", "OPENSIGWEAVE_SUBMISSION"),
            ))
        self.assertEqual(render_master_cf(rendered, self.plan(overrides)), rendered)

    def test_missing_service_or_duplicate_or_inline_override_refused(self):
        plan = self.plan()
        for bad in (
            MASTER.replace("588 inet n - n - - smtpd\n", ""),
            MASTER + "588 inet n - n - - smtpd\n",
            MASTER.replace("submission inet n - n - - smtpd",
                           "submission inet n - n - - smtpd -o smtpd_milters=other"),
            MASTER.replace("  -o smtpd_milters=$smtpd_milters",
                           "  -o smtpd_milters=$smtpd_milters\n  -o smtpd_milters=other"),
        ):
            with self.subTest(bad=bad[-60:]):
                with self.assertRaises(ValueError):
                    render_master_cf(bad, plan)

    def test_refuses_partial_or_invalid_plan(self):
        for plan in (
            self.plan(),
            {**self.plan(), "ready_for_manual_review": False},
            {**self.plan(), "proposed_service_overrides": []},
        ):
            if plan.get("ready_for_manual_review") and plan.get("proposed_service_overrides"):
                continue
            with self.assertRaises(ValueError):
                render_master_cf(MASTER, plan)


if __name__ == "__main__":
    unittest.main()
