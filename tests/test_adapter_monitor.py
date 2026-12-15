"""Adapter health and setup contract tests."""
import json
import subprocess
import shlex
import time
import unittest
from urllib.request import ProxyHandler
from urllib.error import HTTPError, URLError
from unittest.mock import patch
from core.adapter_monitor import probe, validate_controller_url
from tests.legacy_adapter_management import adapter_instructions
from tests.legacy_adapter_release_selection import ReleaseSelection


class AdapterHealthTests(unittest.TestCase):
    def test_private_controller_allowed(self):
        self.assertEqual(validate_controller_url("http://10.35.12.29:11334"),
                         "http://10.35.12.29:11334")

    def test_public_and_injected_urls_denied(self):
        for bad in ("http://8.8.8.8:11334", "http://127.0.0.1:11334/symbols",
                    "http://user:pass@10.0.0.1", "file:///etc/passwd",
                    "https://example.com", "http://0.0.0.0:80"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_controller_url(bad)

    def test_expected_symbols_present(self):
        data = json.dumps([{"name": "OPENSIGWEAVE_INJECT"},
                           {"name": "OPENSIGWEAVE_GUARD"}]).encode()
        self.assertEqual(probe("rspamd", "http://10.0.0.9:11334",
                               fetch=lambda _: data)["status"], "configured")

    def test_real_grouped_rules_response(self):
        # Rspamd /symbols exposes group objects with nested rules.
        payload = [{"name": "local", "rules": [
            {"symbol": "OPENSIGWEAVE_INJECT", "weight": 0.0},
            {"symbol": "OPENSIGWEAVE_GUARD", "weight": 0.0}
        ]}]
        result = probe("rspamd", "http://10.0.0.9:11334",
                       fetch=lambda _: json.dumps(payload).encode())
        self.assertEqual(result["status"], "configured")

    def test_group_name_does_not_count_as_registered_symbol(self):
        payload = [{"name": "OPENSIGWEAVE_INJECT", "rules": [
            {"symbol": "SOME_OTHER_RULE"}
        ]}]
        result = probe("rspamd", "http://10.0.0.9:11334",
                       fetch=lambda _: json.dumps(payload).encode())
        self.assertEqual(result["status"], "unknown")

    def test_controller_auth_required_has_distinct_status(self):
        class DeniedOpener:
            def open(self, request, timeout):
                raise HTTPError(request.full_url, 401, "Unauthorized", {}, None)
        with patch("core.adapter_monitor.build_opener", return_value=DeniedOpener()):
            result = probe("rspamd", "http://10.0.0.9:11334")
        self.assertEqual(result["status"], "auth_required")
        self.assertNotIn("10.0.0.9", result["detail"])

    def test_password_uses_read_only_header(self):
        class FakeResponse:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return None
            def read(self, length): return json.dumps([
                {"name": "OPENSIGWEAVE_INJECT"}, {"name": "OPENSIGWEAVE_GUARD"}
            ]).encode()
        class PasswordOpener:
            def open(self, request, timeout):
                self.request = request
                return FakeResponse()
        opener = PasswordOpener()
        with patch("core.adapter_monitor.build_opener", return_value=opener):
            result = probe("rspamd", "http://10.0.0.9:11334", password="readonly-secret")
        self.assertEqual(result["status"], "configured")
        self.assertEqual(opener.request.get_header("Password"), "readonly-secret")

    def test_optional_guard_is_not_required_and_missing_injector_fails(self):
        injector_only = json.dumps([{"name": "OPENSIGWEAVE_INJECT"}]).encode()
        result = probe("rspamd", "http://10.0.0.9:11334",
                       fetch=lambda _: injector_only)
        self.assertEqual(result["status"], "configured")
        self.assertIn("optional guard", result["detail"])
        guard_only = json.dumps([{"name": "OPENSIGWEAVE_GUARD"}]).encode()
        self.assertEqual(probe("rspamd", "http://10.0.0.9:11334",
                               fetch=lambda _: guard_only)["status"], "missing")

    def test_structured_probe_errors_are_safe_and_not_smtp_proof(self):
        secret = "password=NEVER_LOG_ENGINE_KEY"
        def timeout(_):
            raise TimeoutError("https://user:" + secret + "@10.0.0.9")
        result = probe("rspamd", "http://10.0.0.9:11334", fetch=timeout)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["code"], "CONTROLLER_TIMEOUT")
        self.assertRegex(result["probe_id"], r"^[0-9a-f]{16}$")
        self.assertFalse(result["smtp_verified"])
        self.assertIsNone(result["adapter_version"])
        self.assertNotIn(secret, str(result))
        wrapped = probe("rspamd", "http://10.0.0.9:11334",
                        fetch=lambda _: (_ for _ in ()).throw(URLError(TimeoutError(secret))))
        self.assertEqual(wrapped["code"], "CONTROLLER_TIMEOUT")
        self.assertNotIn(secret, str(wrapped))
        result = probe("rspamd", "http://10.0.0.9:11334",
                       fetch=lambda _: json.dumps([{"name": "OPENSIGWEAVE_INJECT"}]).encode())
        self.assertEqual(result["evidence"], "controller_symbols")
        self.assertFalse(result["smtp_verified"])

    def test_probe_ignores_environment_proxy_configuration(self):
        opener = type("ReadOnlyOpener", (), {})()
        request_args = []
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *_): return None
            def read(self, *_): return b'[{"name":"OPENSIGWEAVE_INJECT"}]'
        def do_open(req, timeout):
            request_args.append(req.full_url)
            return Response()
        opener.open = do_open
        def factory(*handlers):
            proxy = next(h for h in handlers if isinstance(h, ProxyHandler))
            self.assertEqual(proxy.proxies, {})
            return opener
        with patch("core.adapter_monitor.build_opener", side_effect=factory), \
             patch.dict("os.environ", {"HTTP_PROXY": "http://public-proxy.example",
                                      "HTTPS_PROXY": "http://public-proxy.example"}):
            result = probe("rspamd", "http://10.0.0.9:11334")
        self.assertEqual(result["status"], "configured")
        self.assertEqual(request_args, ["http://10.0.0.9:11334/symbols"])

    def test_unavailable_not_healthy(self):
        def broken(_):
            raise OSError("down")
        self.assertEqual(probe("rspamd", "http://10.0.0.9:11334",
                               fetch=broken)["status"], "unknown")
        self.assertEqual(probe("stalwart", "")["status"], "unsupported")

    def test_mailcow_onboarding_one_command_block(self):
        data = adapter_instructions("mailcow_rspamd")
        self.assertTrue(data["supported"])
        self.assertEqual(data["commands"], "", "Unversioned builds must fail closed")

    def test_engine_image_identity_alone_cannot_authorize_bootstrap(self):
        with patch.dict("os.environ", {"OSW_RELEASE_TAG": "2026.11",
                                      "OSW_RELEASE_SHA": "a" * 40}):
            info = adapter_instructions("mailcow_rspamd",
                                        "https://osw.example.org/api/v1/engine/signatures/")
        self.assertEqual(info["commands"], "")
        self.assertEqual(info["verify"], "")
        self.assertFalse(info["smtp_verified"])

    def test_automatically_selected_release_generates_one_verified_host_command(self):
        settings = {"root": "/opt/mailcow", "channel": "beta", "version": "0.1.0",
                    "bootstrap_sha256": "a"*64, "publisher_key_id": "b"*64,
                    "action": "auto", "adopt_unmanaged": False, "switch_channel": False}
        endpoint = "https://osw.example.org/api/v1/engine/signatures/"
        selection = ReleaseSelection("verified", "2026.12-beta", "beta", "0.1.0",
                                     "a"*64, "b"*64, "c"*64, "d"*40, int(time.time())+300)
        info = adapter_instructions("mailcow_rspamd", endpoint, bootstrap=settings, selection=selection)
        cmd = info["commands"]
        argv = shlex.split(cmd)
        self.assertEqual(argv[:4], ["sudo", "/usr/bin/python3", "-IB", "-c"])
        self.assertIn("Bootstrap SHA-256 mismatch", argv[4])
        self.assertIn("Unapproved bootstrap download origin", argv[4])
        self.assertEqual(argv[5], "https://github.com/VeiglbergTech/OpenSigWeave/releases/download/"
                                 "adapter-mailcow-rspamd-0.1.0-beta/adapter-mailcow-rspamd-0.1.0-beta.bootstrap.py")
        self.assertEqual(argv[6], settings["bootstrap_sha256"])
        self.assertEqual(argv[argv.index("--publisher-key-id")+1], settings["publisher_key_id"])
        self.assertEqual(argv[argv.index("--mailserver-root")+1], settings["root"])
        self.assertEqual(argv[argv.index("--engine-url")+1], endpoint)
        self.assertEqual(argv[argv.index("--failure-policy")+1], "enabled")
        self.assertNotIn("--yes", argv)
        self.assertNotIn("--key-file", argv)
        self.assertNotIn("--adopt-unmanaged", argv)
        self.assertNotIn("raw.githubusercontent.com", cmd)
        self.assertEqual(info["verify"], "")
        self.assertEqual(info["config"], "")
        self.assertEqual(info["approval_source"], "verified_release_metadata")
        self.assertFalse(info["smtp_verified"])
        subprocess.run(["bash", "-n"], input=cmd, text=True, check=True, capture_output=True)
        disabled = adapter_instructions("mailcow_rspamd", endpoint, "disabled",
                                        bootstrap=dict(settings, adopt_unmanaged=True), selection=selection)
        args = shlex.split(disabled["commands"])
        self.assertEqual(args[args.index("--failure-policy")+1], "disabled")
        self.assertIn("--adopt-unmanaged", args)
        for changes in ({"publisher_key_id": ""}, {"root": "/opt/../foreign"},
                        {"root": "/opt/mailcow;touch"}, {"url": "https://other.invalid"}):
            result = adapter_instructions("mailcow_rspamd", endpoint,
                                          bootstrap=dict(settings, **changes), selection=selection)
            self.assertEqual(result["commands"], "")
        # Old manually attested pins cannot authorize a command anymore.
        for unavailable in (ReleaseSelection("publisher_unconfigured"), ReleaseSelection("no_compatible_release"),
                            ReleaseSelection("verified", "2026.12-beta", "beta", "0.1.0",
                                             "a"*64, "b"*64, "c"*64, "d"*40, 1)):
            self.assertEqual(adapter_instructions("mailcow_rspamd", endpoint, bootstrap=settings,
                                                  selection=unavailable)["commands"], "")
        with self.assertRaises(ValueError):
            adapter_instructions("mailcow_rspamd", endpoint, "strict")


if __name__ == "__main__":
    unittest.main()
