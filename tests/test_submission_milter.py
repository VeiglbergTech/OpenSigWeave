"""Independent last-in-chain Milter contract tests using a fake libmilter."""
import importlib
import os
import sys
import types
import unittest
from unittest import mock


class Base:
    def __init__(self):
        self.macros = {}
        self.reply = None

    def getsymval(self, key):
        return self.macros.get(key)

    def setreply(self, *values):
        self.reply = values


fake = types.SimpleNamespace(Base=Base, CONTINUE=0, TEMPFAIL=1,
                             factory=None, set_flags=lambda flags: None,
                             runmilter=lambda *args: None)
with mock.patch.dict(sys.modules, {"Milter": fake}):
    module = importlib.import_module("scripts.opensigweave_submission_milter")


class SubmissionMilterTests(unittest.TestCase):
    def instance(self, *, auth="user@required.example", marker=True):
        milter = module.StrictReceiptMilter()
        milter.macros = {"{auth_authen}": auth, "i": "ABCDEF0123",
                         "{daemon_name}": "OPENSIGWEAVE_SUBMISSION" if marker else "smtp"}
        self.assertEqual(milter.envfrom("<user@required.example>"), fake.CONTINUE)
        return milter

    def test_signed_or_validated_optional_message_passes(self):
        milter = self.instance()
        with mock.patch.object(module, "verify_receipt", return_value=True) as verify:
            self.assertEqual(milter.eom(), fake.CONTINUE)
            verify.assert_called_once()

    def test_missing_receipt_rejects_before_postfix_accept(self):
        milter = self.instance()
        with mock.patch.object(module, "verify_receipt", return_value=False):
            self.assertEqual(milter.eom(), fake.TEMPFAIL)
        self.assertEqual(milter.reply[:2], ("451", "4.7.1"))

    def test_missing_sasl_and_submission_marker_reject(self):
        for kw in ({"auth": ""}, {"marker": False}):
            milter = self.instance(**kw)
            with mock.patch.object(module, "verify_receipt") as verify:
                self.assertEqual(milter.eom(), fake.TEMPFAIL)
                verify.assert_not_called()

    def test_missing_queue_and_invalid_sender_reject(self):
        milter = self.instance()
        milter.macros["i"] = ""
        with mock.patch.object(module, "verify_receipt", return_value=False):
            self.assertEqual(milter.eom(), fake.TEMPFAIL)
        with mock.patch.dict(os.environ, {"OSW_SUBMISSION_RECEIPT_KEY": "T" * 48}):
            with mock.patch.object(module.socket, "create_connection") as connect:
                self.assertFalse(module.verify_receipt("ABCDEF0123\nX", "sender@example.org",
                                                      "user@example.org", host="127.0.0.1",
                                                      port=10043))
                connect.assert_not_called()

    def test_policy_gate_failure_or_absent_secret_denies(self):
        with mock.patch.dict(os.environ, {"OSW_SUBMISSION_RECEIPT_KEY": "T" * 48}):
            with mock.patch.object(module.socket, "create_connection", side_effect=OSError):
                self.assertFalse(module.verify_receipt("ABCDEF0123", "user@example.org",
                                                      "user@example.org", host="127.0.0.1",
                                                      port=10043))
        with mock.patch.dict(os.environ, {"OSW_SUBMISSION_RECEIPT_KEY": ""}):
            with mock.patch.object(module.socket, "create_connection") as connect:
                self.assertFalse(module.verify_receipt("ABCDEF0123", "user@example.org",
                                                      "user@example.org", host="127.0.0.1",
                                                      port=10043))
                connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
