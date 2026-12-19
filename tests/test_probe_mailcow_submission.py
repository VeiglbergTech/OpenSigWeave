"""Single-message SMTP acceptance probe contract tests; no network access."""
from contextlib import redirect_stdout
import io
import smtplib
import unittest
from unittest import mock

from scripts import probe_mailcow_submission as probe


class FakeSMTP:
    def __init__(self, *, host, port, timeout, context=None, response=250):
        self.host = host
        self.port = port
        self.response = response
        self.calls = []
        self.message = b""

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def ehlo(self):
        self.calls.append("ehlo")

    def starttls(self, *, context):
        self.calls.append("starttls")

    def login(self, username, password):
        self.calls.append("login")
        if password != "test-only-secret":
            raise ValueError("unexpected test password")

    def mail(self, sender):
        self.calls.append("mail")
        return (250, b"OK")

    def rcpt(self, recipient):
        self.calls.append("rcpt")
        return (250, b"OK")

    def data(self, body):
        self.calls.append("data")
        self.message = body
        return (self.response, b"possibly private server response")


class SubmissionProbeTests(unittest.TestCase):
    def make_probe(self, tls="starttls", code=250):
        client = FakeSMTP(host="smtp.test.invalid", port=587,
                          timeout=15, response=code)
        factory = mock.Mock(return_value=client)
        with mock.patch.object(probe.smtplib, "SMTP", factory), \
             mock.patch.object(probe.smtplib, "SMTP_SSL", factory):
            result = probe.smtp_probe(
                host="smtp.test.invalid", port=587, tls=tls,
                username="test@example.invalid", password="test-only-secret",
                sender="test@example.invalid", recipient="other@example.invalid",
                probe_id="0011223344556677")
        return result, client, factory

    def test_starttls_happens_before_authentication(self):
        result, client, _ = self.make_probe()
        self.assertEqual(result, 250)
        self.assertLess(client.calls.index("starttls"), client.calls.index("login"))
        self.assertEqual(client.calls.count("data"), 1)
        self.assertIn(b"X-OpenSigWeave-Test-ID: 0011223344556677", client.message)
        self.assertNotIn(b"test-only-secret", client.message)

    def test_implicit_tls_does_not_run_starttls(self):
        result, client, _ = self.make_probe(tls="implicit")
        self.assertEqual(result, 250)
        self.assertNotIn("starttls", client.calls)
        self.assertIn("login", client.calls)

    def test_tempfail_before_data_at_mail_from_is_not_a_pass(self):
        client = FakeSMTP(host="smtp.test.invalid", port=587, timeout=15)
        def reject_mail(_):
            client.calls.append("mail")
            return (451, b"private details NEVER-PRINT-ME")
        client.mail = reject_mail
        with mock.patch.object(probe.smtplib, "SMTP", return_value=client):
            with self.assertRaises(probe.SMTPDataStageNotReached):
                probe.smtp_probe(
                    host="smtp.test.invalid", port=587, tls="starttls",
                    username="test@example.invalid", password="test-only-secret",
                    sender="test@example.invalid", recipient="other@example.invalid",
                    probe_id="0011223344556677")
        self.assertNotIn("rcpt", client.calls)
        self.assertNotIn("data", client.calls)

    def test_tempfail_before_data_at_rcpt_to_is_not_a_pass(self):
        client = FakeSMTP(host="smtp.test.invalid", port=587, timeout=15)
        def reject_rcpt(_):
            client.calls.append("rcpt")
            return (451, b"private details NEVER-PRINT-ME")
        client.rcpt = reject_rcpt
        with mock.patch.object(probe.smtplib, "SMTP", return_value=client):
            with self.assertRaises(probe.SMTPDataStageNotReached):
                probe.smtp_probe(
                    host="smtp.test.invalid", port=587, tls="starttls",
                    username="test@example.invalid", password="test-only-secret",
                    sender="test@example.invalid", recipient="other@example.invalid",
                    probe_id="0011223344556677")
        self.assertIn("mail", client.calls)
        self.assertNotIn("data", client.calls)

    def test_early_failure_is_inconclusive_and_does_not_log_server_reply(self):
        output = io.StringIO()
        with mock.patch.object(probe.getpass, "getpass", return_value="secret"), \
             mock.patch.object(probe.secrets, "token_hex", return_value="00112233"), \
             mock.patch.object(probe, "smtp_probe", side_effect=probe.SMTPDataStageNotReached(
                 "NEVER-PRINT-ME")), redirect_stdout(output):
            rc = probe.main([
                "--host", "smtp.test.invalid", "--port", "587", "--tls", "starttls",
                "--sender", "sender@test.invalid", "--recipient", "receiver@test.invalid",
                "--username", "sender@test.invalid", "--expect", "temporary-reject",
                "--confirm-isolated-test",
            ])
        self.assertEqual(rc, 2)
        self.assertIn("INCONCLUSIVE", output.getvalue())
        self.assertNotIn("NEVER-PRINT-ME", output.getvalue())
        self.assertNotIn("PASS", output.getvalue())

    def test_temporary_failure_is_visible_as_code(self):
        result, client, _ = self.make_probe(code=451)
        self.assertEqual(result, 451)
        self.assertEqual(client.calls.count("data"), 1)

    def test_tempfail_before_data_354_is_a_rejection(self):
        client = FakeSMTP(host="smtp.test.invalid", port=587, timeout=15)
        def reject(_raw):
            raise smtplib.SMTPDataError(451, b"private server data")
        client.data = reject
        with mock.patch.object(probe.smtplib, "SMTP", return_value=client):
            code = probe.smtp_probe(
                host="smtp.test.invalid", port=587, tls="starttls",
                username="test@example.invalid", password="test-only-secret",
                sender="test@example.invalid", recipient="other@example.invalid",
                probe_id="0011223344556677")
        self.assertEqual(code, 451)

    def test_unencrypted_submission_is_refused(self):
        with self.assertRaisesRegex(ValueError, "TLS is required"):
            probe.smtp_probe(host="127.0.0.1", port=587, tls="none",
                             username="u", password="p", sender="s", recipient="r",
                             probe_id="x")

    def test_command_does_not_log_credentials_or_raw_server_reply(self):
        out = io.StringIO()
        with mock.patch.object(probe.getpass, "getpass", return_value="sensitive-PASSWORD"), \
             mock.patch.object(probe.secrets, "token_hex", return_value="00112233"), \
             mock.patch.object(probe, "smtp_probe", return_value=451), \
             redirect_stdout(out):
            rc = probe.main([
                "--host", "smtp.test.invalid", "--port", "587", "--tls", "starttls",
                "--sender", "sender@test.invalid", "--recipient", "receiver@test.invalid",
                "--username", "sender@test.invalid", "--expect", "temporary-reject",
                "--confirm-isolated-test",
            ])
        self.assertEqual(rc, 0)
        self.assertIn("code=451", out.getvalue())
        self.assertNotIn("sensitive-PASSWORD", out.getvalue())
        self.assertNotIn("sender@test.invalid", out.getvalue())

    def test_unexpected_acceptance_is_failure_for_outage(self):
        out = io.StringIO()
        with mock.patch.object(probe.getpass, "getpass", return_value="secret"), \
             mock.patch.object(probe, "smtp_probe", return_value=250), \
             redirect_stdout(out):
            rc = probe.main([
                "--host", "smtp.test.invalid", "--port", "587", "--tls", "starttls",
                "--sender", "sender@test.invalid", "--recipient", "receiver@test.invalid",
                "--username", "sender@test.invalid", "--expect", "temporary-reject",
                "--confirm-isolated-test",
            ])
        self.assertEqual(rc, 1)
        self.assertIn("FAIL", out.getvalue())


if __name__ == "__main__":
    unittest.main()
