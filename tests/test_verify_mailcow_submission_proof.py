"""Read-only deployment-audit regression tests for Issue #14.

Passing these tests does not establish a real SMTP EOM temporary rejection.
"""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace

from scripts import verify_mailcow_submission_proof as proof


SUBMISSION = ("submission", "smtps", "588", "10587", "10465")
MIL = "inet:rspamd:9900,inet:opensigweave-submission-milter:10045"


def postfix_fixture(*, with_proof=True, inbound_proof=False, wrong_order=False):
    main = ("smtpd_milters = inet:rspamd:9900" +
            (",inet:opensigweave-submission-milter:10045" if inbound_proof else "") +
            "\nmilter_default_action = tempfail\n")
    services = "\n".join(f"{name}/inet=service" for name in (*SUBMISSION, "smtp")) + "\n"
    overrides = []
    for service in SUBMISSION:
        milter = MIL if with_proof else "inet:rspamd:9900"
        if wrong_order:
            milter = "inet:opensigweave-submission-milter:10045,inet:rspamd:9900"
        overrides.extend((
            f"{service}/inet/smtpd_milters = {milter}",
            f"{service}/inet/milter_default_action = tempfail",
            f"{service}/inet/milter_macro_daemon_name = OPENSIGWEAVE_SUBMISSION",
        ))
    return main, services, "\n".join(overrides) + "\n"


class SubmissionProofAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        rspamd = self.root / "data/conf/rspamd"
        (rspamd / "local.d/opensigweave-policy").mkdir(parents=True)
        self.conf = rspamd / "rspamd.conf.local"
        self.conf.write_text(
            'opensigweave {\n'
            '  failure_policy = "enabled";\n'
            '  domain_policy_file = "/etc/rspamd/local.d/opensigweave-policy/policy.json";\n'
            '  submission_receipt_url = "http://internal.test:10044/receipt";\n'
            '  submission_receipt_key = "NEVER-EXPOSE-THIS-SECRET-IN-REPORTS";\n'
            '}\n', encoding="utf-8"
        )
        self.policy = rspamd / "local.d/opensigweave-policy/policy.json"
        domains = {"required.example": True, "optional.example": False}
        version = hashlib.sha256(json.dumps(
            domains, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")).hexdigest()
        self.policy.write_text(json.dumps({
            "format": "opensigweave-domain-policy-v2", "domains": domains,
            "policy_version": version, "generated_at": 1,
        }), encoding="utf-8")

    def verify(self, fixture=None):
        data = fixture or postfix_fixture()
        with mock.patch.object(proof.audit, "read_postconf", side_effect=data):
            return proof.inspect(self.root, "postconf")

    def test_verified_host_wiring_and_protected_policy_pass(self):
        # The policy snapshot must be trusted root-owned. The test runner
        # often runs unprivileged, so fake only the uid field.
        old = proof.os.fstat
        def stat_as_root(fd):
            meta = old(fd)
            return SimpleNamespace(st_mode=meta.st_mode, st_uid=0,
                                   st_size=meta.st_size)
        with mock.patch.object(proof.os, "fstat", side_effect=stat_as_root):
            findings = self.verify()
        failures = [message for level, message in findings if level == "FAIL"]
        self.assertEqual(failures, [], failures)
        self.assertTrue(any("snapshot present" in msg for _, msg in findings))
        report = str(findings)
        self.assertNotIn("NEVER-EXPOSE-THIS-SECRET", report)

    def test_missing_proof_milter_fails_on_all_submission_paths(self):
        findings = self.verify(postfix_fixture(with_proof=False))
        self.assertEqual(sum("independent Milter missing" in m for _, m in findings), 5)

    def test_wrong_order_is_rejected(self):
        findings = self.verify(postfix_fixture(wrong_order=True))
        self.assertEqual(sum("independent Milter missing" in m for _, m in findings), 5)

    def test_inbound_port_25_must_not_use_proof_milter(self):
        findings = self.verify(postfix_fixture(inbound_proof=True))
        self.assertTrue(any(level == "FAIL" and "Port-25" in msg
                            for level, msg in findings))

    def test_missing_receipt_setting_cannot_pass(self):
        self.conf.write_text(
            self.conf.read_text().replace('submission_receipt_key =', 'removed_setting =')
        )
        findings = self.verify()
        self.assertTrue(any(level == "FAIL" and "submission_receipt_key" in msg
                            for level, msg in findings))
        self.assertNotIn("NEVER-EXPOSE-THIS-SECRET", str(findings))

    def test_invalid_key_url_and_domain_policy_path_fail_without_exposing_values(self):
        original = self.conf.read_text()
        replacements = [
            ('NEVER-EXPOSE-THIS-SECRET-IN-REPORTS', 'short'),
            ('http://internal.test:10044/receipt', 'http://127.0.0.1:10044/receipt'),
            ('http://internal.test:10044/receipt', 'http://[bad-address/receipt'),
            ('/etc/rspamd/local.d/opensigweave-policy/policy.json',
             '/tmp/untrusted/policy.json'),
        ]
        for before, after in replacements:
            with self.subTest(setting=before[:12]):
                self.conf.write_text(original.replace(before, after))
                findings = self.verify()
                self.assertTrue(any(level == "FAIL" for level, _ in findings))
                self.assertNotIn("NEVER-EXPOSE-THIS-SECRET", str(findings))

    def test_duplicate_failure_policy_never_passes(self):
        self.conf.write_text(self.conf.read_text().replace(
            '  failure_policy = "enabled";\n',
            '  failure_policy = "enabled";\n  failure_policy = "enabled";\n'))
        findings = self.verify()
        self.assertTrue(any(level == "FAIL" and "Failure Policy" in msg
                            for level, msg in findings))

    def test_settings_outside_opensigweave_block_cannot_fake_success(self):
        old = self.conf.read_text()
        # The only matching settings belong to another UCL block.
        self.conf.write_text(old.replace("opensigweave {", "unrelated {"))
        findings = self.verify()
        self.assertTrue(any(level == "FAIL" and "Failure Policy" in msg
                            for level, msg in findings))

    def test_multiple_opensigweave_blocks_cannot_fake_success(self):
        old = self.conf.read_text()
        self.conf.write_text(old + "\nopensigweave {\n  failure_policy = \"enabled\";\n}\n")
        findings = self.verify()
        self.assertTrue(any(level == "FAIL" and "Failure Policy" in msg
                            for level, msg in findings))

    def test_absent_corrupt_and_symlinked_policy_rejected(self):
        self.policy.unlink()
        self.assertFalse(proof.inspect_policy(self.policy)[0])
        self.policy.write_text('{"format":"opensigweave-domain-policy-v2","domains":{},'
                               '"policy_version":"bad"}')
        self.assertFalse(proof.inspect_policy(self.policy)[0])
        self.policy.unlink()
        self.policy.symlink_to(self.root / "other.json")
        self.assertFalse(proof.inspect_policy(self.policy)[0])

    def test_policy_digest_and_schema_are_verified(self):
        self.policy.write_text('{"format":"opensigweave-domain-policy-v2",'
                               '"domains":{"required.example":"false"},'
                               '"policy_version":"bad"}')
        self.assertFalse(proof.inspect_policy(self.policy)[0])

    def test_unavailable_postfix_reports_failure_not_success(self):
        with mock.patch.object(proof.audit, "read_postconf",
                               side_effect=RuntimeError("postconf unavailable")):
            findings = proof.inspect(self.root, "postconf")
        self.assertEqual(findings[0][0], "FAIL")


if __name__ == "__main__":
    unittest.main()
