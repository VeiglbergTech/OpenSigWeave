"""Read-only Mailcow/Engine compatibility probes with controlled fixtures."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from scripts import mailcow_lifecycle as backend
from scripts.osw_adapter import Context, Exit, LifecycleError


class CompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.impl = backend.MailcowLifecycle()
        self.ctx = Context("mailcow_rspamd", Path("/opt/mailcow"), "beta")
        self.probes = ["systemd 255 (255.4-1ubuntu8.12)\n+PAM",
                       "v2.40.0", "b"*40, "Rspamd daemon version 4.2.3\n"]
        self.engine = {"schema_version": 1, "engine_version": "2026.12-beta",
                       "source_commit": "c"*40, "engine_api": "v1", "policy_write": "v2"}
        self.key = "k"*40

    def detect(self, *, status=200, probes=None, engine=None):
        with patch.object(self.impl, "_url", return_value="https://engine.example.test/api/v1/engine/signatures/"), \
             patch.object(backend, "_safe_key", return_value=self.key), \
             patch.object(backend.platform, "freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"}), \
             patch.object(backend.platform, "python_version", return_value="3.12.3"), \
             patch.object(backend.platform, "machine", return_value="x86_64"), \
             patch.object(self.impl, "_probe", side_effect=probes or self.probes) as probe, \
             patch.object(backend, "HTTPSConnection") as conn:
            response = conn.return_value.getresponse.return_value
            response.status = status
            response.getheader.return_value = None
            response.read.return_value = json.dumps(engine if engine is not None else self.engine).encode()
            try:
                return self.impl.compatibility(self.ctx, None)
            finally:
                self.conn = conn
                self.probe = probe

    def test_exact_host_facts_and_authenticated_engine_probe(self):
        result = self.detect()
        self.assertEqual(result["mailcow"], "b"*40)
        self.assertEqual(result["rspamd"], "4.2.3")
        self.assertEqual(result["systemd"], "255.4-1ubuntu8.12")
        self.assertEqual(result["compose"], "2.40.0")
        self.assertEqual(result["engine_version"], "2026.12-beta")
        self.conn.assert_called_once_with("engine.example.test", 443, timeout=15)
        request = self.conn.return_value.request.call_args
        self.assertEqual(request.args, ("GET", "/api/v1/engine/compatibility"))
        self.assertEqual(request.kwargs["headers"]["X-Engine-Key"], self.key)
        for call in self.probe.call_args_list:
            self.assertNotIn(self.key, str(call))

    def test_unknown_versions_redirect_or_bad_engine_contract_fail_closed(self):
        for options in ({"status": 302}, {"status": 401}, {"engine": dict(self.engine, engine_api="v2")},
                        {"probes": [*self.probes[:3], "not a version"]}):
            with self.subTest(options=options):
                with self.assertRaises(LifecycleError) as error:
                    self.detect(**options)
                self.assertEqual(error.exception.code, Exit.UNAVAILABLE)
                self.assertNotIn(self.key, str(error.exception))


if __name__ == "__main__":
    unittest.main()
