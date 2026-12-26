"""Host evidence is bounded, self-reported, and never authorizes mail flow."""
import io
import json
from contextlib import redirect_stderr, nullcontext
import unittest
from unittest.mock import patch, Mock, MagicMock

from core.adapter_status import AdapterStatusReport, receive, root_digest
from tests.legacy_adapter_status import summarize, current_host_profile
from scripts import adapter_package as pkg
from scripts import sync_domain_policy as sync
from scripts import adapter_lock

NOW = 1800000000
ROOT = "/opt/mailcow"
ENDPOINT = "https://engine.example.test/api/v1/mail/domain-policy"
APPROVED = {"root": ROOT, "channel": "beta", "version": "0.2.0",
            "bootstrap_sha256": "a"*64, "publisher_key_id": "b"*64}


def report(**changes):
    base = dict(schema_version=1, adapter="mailcow_rspamd",
                installation_id="a"*32, root_sha256=root_digest(ROOT),
                observed_at=NOW, manager_version="0.1.0", channel="beta",
                state="managed", integrity="verified", activation="configured-unverified",
                revision="c"*40, version="0.1.0", manifest_sha256="d"*64,
                policy_version="e"*64, sync_result="success", publisher_key_id="b"*64)
    return AdapterStatusReport.model_validate(dict(base, **changes))


def ingest(previous=None, **changes):
    value = report(**changes)
    return receive(previous, value, expected_root=ROOT, now=value.observed_at)[0]


def check(**changes):
    return dict(result="verified", scope="latest", version="0.2.0",
                revision="f"*40, manifest_sha256="f"*64,
                expires_at=NOW+86400) | changes


class AdapterEvidenceTests(unittest.TestCase):
    def test_missing_stale_and_conflicting_reports_never_certify_installation(self):
        missing = summarize(None, APPROVED, now=NOW)
        self.assertEqual(missing["status"], "not_reported")
        self.assertIsNone(missing["installed_adapter_version"])
        self.assertFalse(missing["smtp_verified"])
        first = ingest()
        fresh = summarize(first, APPROVED, now=NOW)
        self.assertTrue(fresh["update_available"])
        self.assertEqual(fresh["compatibility"], "not_currently_verified")
        self.assertEqual(fresh["evidence"], "host_self_reported")
        stale = summarize(first, APPROVED, now=NOW+901)
        self.assertEqual(stale["status"], "stale")
        self.assertIsNone(stale["update_available"])
        conflict = ingest(first, installation_id="b"*32, observed_at=NOW+1)
        self.assertEqual(summarize(conflict, APPROVED, now=NOW+1)["status"], "host_conflict")
        self.assertIsNone(summarize(conflict, APPROVED, now=NOW+1)["installed_adapter_version"])
        self.assertTrue(ingest(conflict, observed_at=NOW+2)["conflict"])

    def test_out_of_order_wrong_root_clock_and_invalid_payloads_rejected(self):
        first = ingest()
        for value in (report(), report(observed_at=NOW-1),
                      report(observed_at=NOW+301), report(root_sha256="f"*64)):
            with self.assertRaises(ValueError):
                receive(first, value, expected_root=ROOT, now=NOW)
        for changes in ({"state":"damaged"}, {"version":None}, {"policy_version":None},
                        {"sync_result":"not_checked"}, {"extra": "foreign"},
                        {"candidate":check()}, {"version":"01.2.3"},
                        {"integrity":"verified", "activation":"uncertain"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                report(**changes)

    def test_failed_sync_keeps_success_and_explicit_check_does_not_invent_sync(self):
        first = ingest()
        failed = ingest(first, observed_at=NOW+10, sync_result="failed")
        s = summarize(failed, APPROVED, now=NOW+10)
        self.assertEqual(s["sync_result"], "failed")
        self.assertEqual(s["last_successful_sync_at"], NOW)
        checked = ingest(failed, observed_at=NOW+20, sync_result="not_checked", candidate=check())
        s = summarize(checked, APPROVED, now=NOW+20)
        self.assertEqual(s["sync_result"], "failed")
        self.assertEqual(s["last_successful_sync_at"], NOW)
        self.assertEqual(s["candidate_check_status"], "verified")
        self.assertTrue(s["candidate_update_available"])
        self.assertEqual(s["compatibility"], "host_reported_candidate_compatible")
        self.assertFalse(s["smtp_verified"])
        heartbeat = ingest(checked, observed_at=NOW+300)
        self.assertEqual(summarize(heartbeat, APPROVED, now=NOW+300)["compatibility"],
                         "host_reported_candidate_compatible")
        newer = ingest(heartbeat, observed_at=NOW+600, version="0.2.0",
                       revision="f"*40, manifest_sha256="f"*64)
        s = summarize(newer, APPROVED, now=NOW+600)
        self.assertFalse(s["update_available"])
        self.assertEqual(s["candidate_check_status"], "not_checked")

    def test_candidate_freshness_expiry_and_target_identity(self):
        first = ingest()
        checked = ingest(first, observed_at=NOW+10, sync_result="not_checked",
                         candidate=check(expires_at=NOW+100))
        same = summarize(checked, APPROVED, now=NOW+10)
        self.assertEqual(same["compatibility"], "host_reported_candidate_compatible")
        other = summarize(checked, dict(APPROVED, version="0.3.0"), now=NOW+10)
        self.assertEqual(other["compatibility"], "not_currently_verified")
        expired = summarize(checked, APPROVED, now=NOW+101)
        self.assertEqual(expired["candidate_check_status"], "stale")
        self.assertIsNone(expired["candidate_update_available"])
        changed = summarize(checked, dict(APPROVED, channel="stable"), now=NOW+10)
        self.assertEqual(changed["update_status"], "channel_mismatch")
        changed = summarize(checked, dict(APPROVED, publisher_key_id="f"*64), now=NOW+10)
        self.assertEqual(changed["update_status"], "publisher_mismatch")
        older = summarize(checked, dict(APPROVED, version="0.0.9"), now=NOW+10)
        self.assertEqual(older["update_status"], "approved_release_older")
        self.assertFalse(older["update_available"])

    def test_fresh_bound_host_profile_and_exact_manifest_identity(self):
        facts = dict(zip(pkg.PROFILE_FIELDS, ("ubuntu", "24.04", "x86_64", "3.12.3",
                     "255", "2.40.0", "fixture-mailcow", "4.2.3", "2026.12-beta")))
        checked = ingest(ingest(), observed_at=NOW+10, sync_result="not_checked",
                         candidate=check(profile=facts))
        self.assertEqual(current_host_profile(checked, ROOT, now=NOW+10), facts)
        self.assertIsNone(current_host_profile(checked, ROOT, now=NOW+911))
        self.assertIsNone(current_host_profile(checked, "/opt/foreign", now=NOW+10))
        self.assertIsNone(current_host_profile(dict(checked, conflict=True), ROOT, now=NOW+10))
        self.assertEqual(summarize(checked, APPROVED, now=NOW+10, selected_manifest="a"*64)
                         ["compatibility"], "not_currently_verified")
        self.assertEqual(summarize(checked, APPROVED, now=NOW+10, selected_manifest="f"*64,
                                   selected_revision="f"*40)["compatibility"], "host_reported_candidate_compatible")
        with self.assertRaises(ValueError):
            report(sync_result="not_checked", candidate=check(profile=dict(facts, unknown="value")))

    def test_report_transport_posts_only_to_same_https_origin_and_redacts_errors(self):
        payload = report().model_dump()
        response = Mock(status=200)
        response.read.return_value = b'{"status":"accepted"}'
        opener = Mock()
        opener.open.return_value = MagicMock()
        opener.open.return_value.__enter__.return_value = response
        key = "k"*40
        with patch.object(sync, "_collect_host_status", return_value=payload) as collect, \
             patch.object(sync, "build_opener", return_value=opener):
            self.assertTrue(sync.report_host_status(ENDPOINT, key, sync.STATUS_DESTINATION, sync_success=True))
            request = opener.open.call_args.args[0]
            self.assertEqual(request.full_url, "https://engine.example.test/api/v1/engine/adapter-status")
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(request.get_header("X-engine-key"), key)
            self.assertEqual(json.loads(request.data), payload)
            self.assertNotIn(key.encode(), request.data)
            self.assertFalse(sync.report_host_status("http://engine.example.test/api/v1/mail/domain-policy",
                                                     key, sync.STATUS_DESTINATION, sync_success=True))
            self.assertEqual(collect.call_count, 1)
            opener.open.side_effect = OSError("private diagnostic " + key)
            stream = io.StringIO()
            with redirect_stderr(stream):
                self.assertFalse(sync.report_host_status(ENDPOINT, key, sync.STATUS_DESTINATION,
                                                         sync_success=False))
            self.assertNotIn(key, stream.getvalue())

    def test_timer_reporting_does_not_change_success_or_failure_of_policy_sync(self):
        from pathlib import Path
        key_file = Path("/etc/opensigweave-mailcow/engine.key")
        opts = ["--url", ENDPOINT, "--key-file", str(key_file),
                "--output", str(sync.STATUS_DESTINATION), "--report-status"]
        payload = {"policy_version": "e"*64, "domains": {}}
        with patch.object(adapter_lock, "hold", return_value=nullcontext()), \
             patch.object(sync.os, "geteuid", return_value=0), \
             patch.object(sync.os.path, "lexists", return_value=False), \
             patch.dict(sync.os.environ, {}, clear=True), \
             patch.object(sync, "_read_key", return_value="k"*40), \
             patch.object(sync, "fetch_snapshot", return_value=payload) as fetch, \
             patch.object(sync, "atomic_install", return_value=False), \
             patch.object(sync, "report_host_status", return_value=False) as send:
            self.assertEqual(sync.main(opts), 0)
            send.assert_called_once_with(ENDPOINT, "k"*40, sync.STATUS_DESTINATION, sync_success=True)
            send.reset_mock()
            fetch.side_effect = OSError("controlled sync failure")
            self.assertEqual(sync.main(opts), 1)
            send.assert_called_once_with(ENDPOINT, "k"*40, sync.STATUS_DESTINATION, sync_success=False)
            send.reset_mock()
            self.assertEqual(sync.main(opts+["--dry-run"]), 1)
            send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
