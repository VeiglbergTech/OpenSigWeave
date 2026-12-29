import json
from types import SimpleNamespace
import unittest

from core.adapter_runtime import (AdapterSettings, RuntimeReport, canonical, desired_config, digest,
                                  receive_runtime, summarize_runtime, unique_fields)
from core.operations_diagnostics import desired_policy_evidence


class RuntimeContractTests(unittest.TestCase):
    now = 1800000000000
    root = "/opt/mailcow"

    def setUp(self):
        self.desired = desired_config(self.root, "https://engine.example.test/api/v1/engine/signatures/", "enabled", 30)
        self.payload = dict(schema_version=2, adapter="mailcow_rspamd", installation_id="a"*32,
                            root_sha256=digest(self.root.encode()), observed_at=self.now,
                            installation_state="installed", source_commit="b"*40, content_sha256="c"*64,
                            engine_version="2026.12-beta", channel="beta", rspamd_version="4.2.3",
                            applied_config_revision=self.desired["config_revision"], policy_version="d"*64,
                            last_sync_result="success", last_successful_sync_at=self.now,
                            integrity="verified", integrity_checked_at=self.now,
                            compatibility="host_preflight_passed", event="install")
        self.selected = SimpleNamespace(manifest_verified=True, channel="beta", content_sha256="c"*64)

    def receive(self, previous=None, **changes):
        report = RuntimeReport.model_validate(dict(self.payload, **changes))
        return receive_runtime(previous, report, expected_root=self.root, now_ms=self.now+10000)

    def test_managed_limits_override_legacy_size_and_image_knobs(self):
        from core.adapter_runtime import AdapterSettings, managed_adapter_settings
        saved = AdapterSettings(inline_images="external", max_message_size_mib=25,
                                max_output_size_mib=30, timeout=7.0)
        fixed = managed_adapter_settings(saved)
        self.assertEqual((fixed.inline_images, fixed.max_message_size_mib, fixed.max_output_size_mib),
                         ("cid", 100, 125))
        self.assertEqual(fixed.timeout, 7.0)
        self.assertEqual(saved.max_message_size_mib, 25)
        self.assertEqual(managed_adapter_settings(None).model_dump(),
                         managed_adapter_settings(AdapterSettings()).model_dump())

    def test_config_stable_revision_and_strict_interval(self):
        self.assertEqual(self.desired["config_revision"], digest(canonical(self.desired["settings"])))
        for value in (True, 29, 3601, "30"):
            with self.assertRaises(ValueError):
                desired_config(self.root, "https://engine.example.test", "enabled", value)
        self.assertNotEqual(self.desired["config_revision"], desired_config(self.root,
                           self.desired["settings"]["engine_url"], "disabled", 30)["config_revision"])

    def test_central_mime_settings_are_bounded_and_revisioned(self):
        options = AdapterSettings(inline_images="cid", timeout=8.0, max_message_size_mib=25,
                                  max_output_size_mib=30, system_mail_senders=["service@example.test"])
        config = desired_config(self.root, self.desired["settings"]["engine_url"], "enabled", 30, options)
        self.assertEqual(config["settings"]["adapter_settings"], options.model_dump())
        self.assertNotEqual(config["config_revision"], self.desired["config_revision"])
        for change in ({"max_message_size_mib": 25}, {"max_output_size_mib": 10, "max_message_size_mib": 25},
                       {"timeout": True}, {"timeout": float("nan")}, {"system_mail_senders": ["*@example.test"]},
                       {"system_mail_senders": ["a@example.test", "a@example.test"]}, {"max_response_size": 9_000_000}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                AdapterSettings.model_validate(change)

    def test_binding_conflict_replay_clock_and_duplicates(self):
        record, state = self.receive()
        self.assertEqual(state, "accepted")
        for change in ({"observed_at": self.now}, {"root_sha256": "0"*64}, {"observed_at": self.now-400000}):
            with self.assertRaises(ValueError):
                self.receive(record, **change)
        record, state = self.receive(record, observed_at=self.now+1, installation_id="f"*32)
        self.assertEqual(state, "host_conflict")
        self.assertTrue(record["conflict"])
        with self.assertRaises(ValueError):
            json.loads('{"x":1,"x":2}', object_pairs_hook=unique_fields)

    def test_heartbeat_preserves_integrity_without_claiming_scan(self):
        record, _ = self.receive()
        with self.assertRaises(ValueError):
            self.receive(record, event="heartbeat", observed_at=self.now+1)
        heartbeat = dict(event="heartbeat", integrity="unknown", integrity_checked_at=None, observed_at=self.now+1)
        fresh, _ = self.receive(record, **heartbeat)
        self.assertEqual(fresh["last_integrity"], record["last_integrity"])
        new, _ = self.receive(record, **dict(heartbeat, content_sha256="f"*64))
        self.assertIsNone(new["last_integrity"])

    def test_heartbeat_preserves_generation_evidence_and_freshness(self):
        record, _ = self.receive()
        changes = dict(event="heartbeat", integrity="unknown", integrity_checked_at=None,
                       compatibility="unknown", last_sync_result="unknown",
                       last_successful_sync_at=None, observed_at=self.now+1)
        fresh, _ = self.receive(record, **changes)
        summary = summarize_runtime(fresh, self.desired, self.selected, now_ms=self.now+10000)
        self.assertEqual(summary["compatibility"], "host_reported_preflight_passed")
        self.assertEqual(summary["compatibility_checked_at"], self.now)
        self.assertEqual(summary["sync_result"], "success")
        self.assertEqual(summary["last_successful_sync_at"], self.now//1000)
        self.assertEqual(summary["fresh_until"], (self.now+115000)//1000)
        changed, _ = self.receive(record, **dict(changes, content_sha256="f"*64))
        self.assertIsNone(changed["last_compatibility"])
        self.assertIsNone(changed["last_sync"])

    def test_policy_change_is_acknowledged_only_by_the_matching_host_revision(self):
        def desired(enabled):
            row = SimpleNamespace(domain_name="example.test", is_active=True, signature_required=enabled)
            return desired_policy_evidence([row])["desired_version"]

        def summary(record, elapsed=10000):
            return summarize_runtime(record, self.desired, self.selected, now_ms=self.now+elapsed)

        def heartbeat(record, offset, result, version, success_at):
            return self.receive(record, event="heartbeat", integrity="unknown", integrity_checked_at=None,
                                compatibility="unknown", observed_at=self.now+offset, policy_version=version,
                                last_sync_result=result, last_successful_sync_at=success_at)[0]

        before, after = desired(False), desired(True)
        self.assertNotEqual(before, after)

        # A controller start reports the stored policy without confirming a sync.
        record = heartbeat(None, 0, "unknown", before, None)
        self.assertEqual(summary(record)["sync_result"], "unknown")
        self.assertIsNone(summary(record)["last_successful_sync_at"])
        record = heartbeat(record, 1000, "success", before, self.now+1000)
        self.assertEqual((summary(record)["policy_version"], summary(record)["sync_result"]), (before, "success"))

        # A failed fetch keeps the old revision and its last success time.
        record = heartbeat(record, 2000, "failed", before, self.now+1000)
        self.assertEqual((summary(record)["policy_version"], summary(record)["sync_result"]), (before, "failed"))
        self.assertEqual(summary(record)["last_successful_sync_at"], (self.now+1000)//1000)

        # An unconfirmed new revision must not inherit the earlier success.
        restarted = heartbeat(record, 3000, "unknown", after, None)
        self.assertEqual(summary(restarted)["sync_result"], "unknown")
        self.assertIsNone(summary(restarted)["last_successful_sync_at"])

        record = heartbeat(record, 3000, "success", after, self.now+3000)
        self.assertEqual((summary(record)["policy_version"], summary(record)["sync_result"]), (after, "success"))
        self.assertEqual(summary(record)["last_successful_sync_at"], (self.now+3000)//1000)
        self.assertEqual(summary(record, 200000)["status"], "stale")

    def test_summary_drift_stale_and_no_smtp_claim(self):
        record, _ = self.receive()
        summary = summarize_runtime(record, self.desired, self.selected, now_ms=self.now+10000)
        self.assertEqual(summary["configuration_status"], "synchronized")
        self.assertFalse(summary["update_available"])
        self.assertFalse(summary["smtp_verified"])
        self.assertNotIn("installation_id", summary)
        desired = desired_config(self.root, self.desired["settings"]["engine_url"], "disabled", 30)
        self.assertEqual(summarize_runtime(record, desired, self.selected, now_ms=self.now+10000)["configuration_status"], "out_of_sync")
        self.assertEqual(summarize_runtime(record, desired, self.selected, now_ms=self.now+200000)["status"], "stale")

    def test_new_generation_not_verified_by_old_report(self):
        legacy = {"report": {"installation_id": "a"*32, "observed_at": self.now//1000-1,
                             "integrity": "verified", "schema_version": 1}}
        record, _ = self.receive(legacy, event="heartbeat", integrity="unknown", integrity_checked_at=None)
        self.assertIsNone(record["last_integrity"])
        with self.assertRaises(ValueError):
            self.receive(installation_state="uninstalled")
