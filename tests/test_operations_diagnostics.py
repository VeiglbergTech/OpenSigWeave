"""Evidence boundaries for Admin -> System: no fake SMTP or host ACK."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest

from core.operations_diagnostics import adapter_evidence, desired_policy_evidence, unknown_policy_evidence


class OperationsEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 5, 9, 0, tzinfo=timezone.utc)

    def test_adapter_not_configured_and_disabled_states(self):
        first = adapter_evidence({"mail_server": "unconfigured"}, now=self.now)
        self.assertEqual(first["module"]["state"], "not_configured")
        self.assertEqual(first["smtp"]["state"], "not_verified")
        disabled = adapter_evidence({
            "mail_server": "mailcow_rspamd", "monitoring_enabled": False,
            "last_monitor_status": "not_checked", "last_monitored_at": None,
        }, now=self.now)
        self.assertEqual(disabled["module"]["state"], "disabled")
        self.assertFalse(disabled["smtp"]["state"] == "verified")

    def test_module_evidence_is_not_smtp_or_processing_confirmation(self):
        settings = {"mail_server": "mailcow_rspamd", "monitoring_enabled": True,
                    "monitoring_interval": 300,
                    "last_monitored_at": self.now - timedelta(seconds=30),
                    "last_authenticated_at": self.now - timedelta(hours=9),
                    "last_monitor_status": "configured"}
        result = adapter_evidence(settings, now=self.now)
        self.assertEqual(result["module"]["state"], "module_registered")
        self.assertEqual(result["activity"]["state"], "last_authenticated_request_observed")
        self.assertEqual(result["module"]["evidence"], "registered_symbols_only")
        self.assertEqual(result["smtp"]["state"], "not_verified")
        self.assertIsNone(result["adapter_version"])
        settings["last_monitor_status"] = "missing"
        self.assertEqual(adapter_evidence(settings, now=self.now)["module"]["code"],
                         "INJECTOR_MISSING")
        settings["last_monitor_status"] = "unknown"
        self.assertEqual(adapter_evidence(settings, now=self.now)["module"]["state"],
                         "unknown")
        settings["last_monitor_status"] = "auth_required"
        self.assertEqual(adapter_evidence(settings, now=self.now)["module"]["code"],
                         "CONTROLLER_AUTH_DENIED")

    def test_stale_monitor_is_not_automatic_signing_failure(self):
        result = adapter_evidence({
            "mail_server": "rspamd", "monitoring_enabled": True,
            "monitoring_interval": 30, "last_monitor_status": "missing",
            "last_monitored_at": self.now - timedelta(seconds=1000),
        }, now=self.now)
        self.assertEqual(result["module"]["state"], "stale")
        self.assertEqual(result["smtp"]["state"], "not_verified")

    def test_desired_policy_does_not_infer_mailserver_acknowledgment(self):
        rows = [SimpleNamespace(domain_name="example.test", is_active=True,
                                signature_required=True)]
        result = desired_policy_evidence(rows)
        self.assertRegex(result["desired_version"], "^[0-9a-f]{64}$")
        self.assertEqual(result["desired_domain_count"], 1)
        self.assertIsNone(result["version_match"])
        self.assertIsNone(result["installed_version"])
        self.assertIsNone(result["last_successful_sync_at"])
        self.assertEqual(unknown_policy_evidence()["status"], "unknown")


if __name__ == "__main__":
    unittest.main()
