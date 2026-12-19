"""Read-only Mailcow Submission Milter wiring planning tests."""
import json
import unittest
from unittest import mock

from scripts import plan_mailcow_submission_milter as planner

PROOF = "inet:opensigweave-submission-milter:10045"


def topology(*, proof_on_inbound=False, legacy_milter=False,
             extra_milter=False, wrong_order=False, missing_rspamd=False,
             custom_marker=False, no_listeners=False):
    main = ("smtpd_milters = inet:rspamd:9900"
            + (f",{PROOF}" if proof_on_inbound else "")
            + "\nmilter_default_action = tempfail\n")
    listeners = [] if no_listeners else ["submission", "smtps", "588", "10587", "10465"]
    services = "\n".join(f"{n} inet n - n - - smtpd" for n in listeners)
    services += "\nsmtp inet n - n - 1 postscreen\n"
    services += "smtpd pass - - n - - smtpd\n10025 inet n - n - 1 postscreen\n"
    overrides = []
    for name in listeners:
        milters = ["inet:rspamd:9900"]
        if extra_milter:
            milters.insert(0, "inet:other-milter:9000")
        if missing_rspamd and name == "588":
            milters = ["inet:other-milter:9000"]
        if legacy_milter:
            milters.append(PROOF)
        if wrong_order and name == "588":
            milters = [PROOF, "inet:rspamd:9900"]
        overrides.append(f"{name}/inet/smtpd_milters={','.join(milters)}")
        overrides.append(f"{name}/inet/milter_default_action=tempfail")
        if custom_marker and name == "588":
            overrides.append(f"{name}/inet/milter_macro_daemon_name=OTHER_MARKER")
    return main, services, "\n".join(overrides)


class PlanSubmissionMilterTests(unittest.TestCase):
    def plan(self, **kw):
        return planner.proposed_changes(*topology(**kw))

    def test_plans_exactly_five_authenticated_listeners_and_not_inbound(self):
        plan = self.plan()
        self.assertTrue(plan["ready_for_manual_review"])
        self.assertFalse(plan["change_is_applied"])
        self.assertEqual(len(plan["proposed_service_overrides"]), 5)
        self.assertEqual(set(plan["submission_services_detected"]),
                         {"submission", "smtps", "588", "10587", "10465"})
        self.assertNotIn("smtp", plan["submission_services_detected"])
        for entry in plan["proposed_service_overrides"]:
            self.assertEqual(entry["required_milters"],
                             "inet:rspamd:9900," + PROOF)
            self.assertEqual(entry["required_milter_default_action"], "tempfail")
            self.assertEqual(entry["required_daemon_marker"],
                             "OPENSIGWEAVE_SUBMISSION")

    def test_preserves_other_milters_and_is_idempotent(self):
        plan = self.plan(extra_milter=True, legacy_milter=True)
        self.assertTrue(plan["ready_for_manual_review"])
        for entry in plan["proposed_service_overrides"]:
            self.assertEqual(entry["required_milters"],
                             "inet:other-milter:9000,inet:rspamd:9900," + PROOF)

    def test_global_proof_milter_is_forbidden(self):
        plan = self.plan(proof_on_inbound=True)
        self.assertFalse(plan["ready_for_manual_review"])
        self.assertEqual(plan["proposed_service_overrides"], [])
        self.assertTrue(any("global" in item.lower() for item in plan["blockers"]))

    def test_rspamd_missing_on_one_listener_blocks_entire_plan(self):
        plan = self.plan(missing_rspamd=True)
        self.assertFalse(plan["ready_for_manual_review"])
        self.assertEqual(plan["proposed_service_overrides"], [])
        self.assertTrue(any("588" in item for item in plan["blockers"]))

    def test_proof_milter_in_wrong_position_blocks_plan(self):
        plan = self.plan(wrong_order=True)
        self.assertFalse(plan["ready_for_manual_review"])
        self.assertEqual(plan["proposed_service_overrides"], [])
        self.assertTrue(any("not last" in item for item in plan["blockers"]))

    def test_nonstandard_daemon_marker_blocks_plan(self):
        plan = self.plan(custom_marker=True)
        self.assertFalse(plan["ready_for_manual_review"])
        self.assertTrue(any("marker" in item for item in plan["blockers"]))

    def test_unknown_dynamic_postfix_expression_blocks_plan(self):
        main, services, overrides = topology()
        main = main.replace("inet:rspamd:9900", "$unknown_variable")
        plan = planner.proposed_changes(main, services, overrides)
        self.assertFalse(plan["ready_for_manual_review"])

    def test_missing_submission_listeners_blocks_plan(self):
        plan = self.plan(no_listeners=True)
        self.assertFalse(plan["ready_for_manual_review"])
        self.assertEqual(plan["proposed_service_overrides"], [])

    def test_rejects_malformed_proof_endpoint(self):
        with self.assertRaises(ValueError):
            planner.proposed_changes(*topology(),
                                     proof_endpoint="inet:host:10045; rm -rf /")

    def test_read_only_main_formats_json_without_leaking_postconf_stderr(self):
        main, services, overrides = topology()
        with mock.patch.object(planner.audit, "read_postconf",
                               side_effect=[main, services, overrides]), \
             mock.patch("sys.stdout") as stdout:
            rc = planner.main(["--postconf-command", "postconf"])
        self.assertEqual(rc, 0)
        data = json.loads("".join(call.args[0]
                                  for call in stdout.write.call_args_list))
        self.assertFalse(data["change_is_applied"])
        self.assertEqual(len(data["proposed_service_overrides"]), 5)


if __name__ == "__main__":
    unittest.main()
