"""Independent submission gate proof and domain snapshot regression tests.

These tests do not claim a live Mailcow/Milter acceptance pass.
"""
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from core.domain_failure_policy import policy_version
from scripts.opensigweave_submission_gate import StrictGate, REJECT
import scripts.opensigweave_submission_gate as gate_module


SECRET = "T" * 48
BASE = {"request": "smtpd_access_policy", "gate_key": SECRET,
        "protocol_state": "END-OF-MESSAGE", "queue_id": "ABCDEF0123",
        "sender": "user@required.example", "sasl_username": "user@required.example"}


class SubmissionGateTests(unittest.TestCase):
    def setUp(self):
        self.now = 10.0
        self.gate = StrictGate(SECRET, clock=lambda: self.now)

    def test_duplicate_receipt_cannot_extend_or_replace_proof(self):
        params = dict(queue_id=BASE["queue_id"], sender=BASE["sender"],
                      username=BASE["sasl_username"], decision="signed")
        self.assertTrue(self.gate.record(params, SECRET))
        self.now += 80
        self.assertFalse(self.gate.record({**params, "decision": "policy_skip"}, SECRET))
        self.now += 11
        self.assertEqual(self.gate.policy_action(BASE), REJECT)

    def test_signed_receipt_consumed_once(self):
        params = dict(queue_id=BASE["queue_id"], sender=BASE["sender"],
                      username=BASE["sasl_username"], decision="signed")
        self.assertTrue(self.gate.record(params, SECRET))
        self.assertEqual(self.gate.policy_action(BASE), "DUNNO")
        self.assertEqual(self.gate.policy_action(BASE), REJECT)

    def test_missing_and_expired_receipts_reject(self):
        self.assertEqual(self.gate.policy_action(BASE), REJECT)
        params = dict(queue_id=BASE["queue_id"], sender=BASE["sender"],
                      username=BASE["sasl_username"], decision="policy_skip")
        self.assertTrue(self.gate.record(params, SECRET))
        self.now = 101.0
        self.assertEqual(self.gate.policy_action(BASE), REJECT)

    def test_missing_authenticated_context_cannot_bypass(self):
        for changed in ({"gate_key": "wrong"}, {"gate_key": ""},
                        {"sasl_username": ""}, {"queue_id": ""},
                        {"protocol_state": "RCPT"}, {"request": "other"}):
            self.assertEqual(self.gate.policy_action({**BASE, **changed}), REJECT)

    def test_sender_and_identity_mismatch_or_untrusted_receipt(self):
        params = dict(queue_id=BASE["queue_id"], sender=BASE["sender"],
                      username=BASE["sasl_username"], decision="signed")
        self.assertFalse(self.gate.record(params, "wrong"))
        self.assertFalse(self.gate.record({**params, "decision": "arbitrary"}, SECRET))
        self.assertTrue(self.gate.record(params, SECRET))
        self.assertEqual(self.gate.policy_action({**BASE, "sender": "other@required.example"}), REJECT)
        self.assertEqual(self.gate.policy_action({**BASE, "sasl_username": "other@required.example"}), REJECT)
        self.assertEqual(self.gate.policy_action(BASE), "DUNNO")

    def test_only_authenticated_v2_optional_domain_is_exempt(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            domains = {"optional.example": False, "required.example": True}
            state = {"format": "opensigweave-domain-policy-v2", "generated_at": 1,
                     "policy_version": policy_version(domains), "domains": domains}
            path.write_text(json.dumps(state), encoding="utf-8")
            path.chmod(0o600)
            gate = StrictGate(SECRET, policy_file=str(path), clock=lambda: self.now)
            original = gate_module.os.fstat
            def owned(fd):
                meta = original(fd)
                return SimpleNamespace(st_mode=meta.st_mode, st_uid=0,
                                       st_size=meta.st_size)
            with mock.patch.object(gate_module.os, "fstat", side_effect=owned):
                self.assertEqual(gate.policy_action({**BASE,
                    "sender": "user@optional.example"}), "DUNNO")
                self.assertEqual(gate.policy_action(BASE), REJECT)
                self.assertEqual(gate.policy_action({**BASE,
                    "sender": "user@unknown.example"}), REJECT)
                state["policy_version"] = "0" * 64
                path.write_text(json.dumps(state), encoding="utf-8")
                self.assertEqual(gate.policy_action({**BASE,
                    "sender": "user@optional.example"}), REJECT)
                path.unlink()
                path.symlink_to(Path(directory) / "other.json")
                self.assertEqual(gate.policy_action({**BASE,
                    "sender": "user@optional.example"}), REJECT)


if __name__ == "__main__":
    unittest.main()
