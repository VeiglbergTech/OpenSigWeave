import unittest
from core.adapter_management import command_blocker_code, command_options


class CommandBlockerDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.target = {"manifest_verified": True, "installable": True, "channel": "beta"}
        self.desired = {"config_revision": "a" * 64}
        self.report = {"status": "not_reported", "update_status": "unknown"}

    def test_distinct_safe_blocker_codes(self):
        cases = [
            (None, self.target, self.report, True, "missing_configuration"),
            (self.desired, self.target, {**self.report, "status": "host_conflict"}, True, "host_binding"),
            (self.desired, self.target, {**self.report, "update_status": "channel_mismatch"}, True, "channel_mismatch"),
            (self.desired, {**self.target, "manifest_verified": False}, self.report, True, "manifest_unavailable"),
            (self.desired, {**self.target, "installable": False}, self.report, True, "channel_unavailable"),
            (self.desired, self.target, self.report, False, "credential_unavailable"),
            (self.desired, self.target, {**self.report, "update_status": "local_review_required"}, True, "integrity_review"),
        ]
        for desired, target, report, key, expected in cases:
            with self.subTest(expected=expected):
                available, _ = command_options(desired, target, report, key_available=key)
                self.assertFalse(available["install"])
                self.assertEqual(command_blocker_code(desired, target, report, key_available=key), expected)

    def test_eligible_command_does_not_change_permissions(self):
        available, _ = command_options(self.desired, self.target, self.report, key_available=True)
        self.assertTrue(available["install"])
        self.assertEqual(command_blocker_code(self.desired, self.target, self.report,
                                             key_available=True), "command_unavailable")

    def test_code_registration(self):
        from core.error_registry import PUBLIC_CODES, DOMAIN_ERRORS
        for key in ("missing_configuration", "host_binding", "channel_mismatch",
                    "manifest_unavailable", "channel_unavailable", "credential_unavailable",
                    "integrity_review"):
            self.assertIn(PUBLIC_CODES[key], DOMAIN_ERRORS)
