"""Native HTTPS port, certificate and configuration regressions (offline)."""
from __future__ import annotations

from io import BytesIO
from pathlib import Path
import os
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

import config_manager as cfg
import deploy_common as common
import native_ports as ports
import web_runtime as web


def legacy():
    return {
        "POSTGRES_PASSWORD": "p" * 48,
        "SECRET_KEY": "s" * 48,
        "ENGINE_API_KEY": "e" * 48,
        "APP_ALLOWED_HOSTS": "portal.example.test",
        "APP_BIND_ADDRESS": "127.0.0.1",
        "APP_PORT": "8085",
    }


def native():
    return legacy() | {
        "APP_BIND_ADDRESS": "0.0.0.0",
        "APP_PORT": "80",
        "APP_HTTP_PORT": "80",
        "APP_HTTPS_PORT": "443",
        "APP_WEB_MODE": "native",
        "APP_DOCKER_BIND_ADDRESS": "0.0.0.0",
        "COMPOSE_FILE": "compose.yaml:compose.native-https.yaml",
    }


class PortSelectionTests(unittest.TestCase):
    def test_strict_port_validation(self):
        for invalid in ("", "0", "65536", "-1", "+80", "1.5", " 80", "８０", "http"):
            with self.subTest(invalid=invalid), self.assertRaises(common.DeploymentError):
                ports.parse_port(invalid)
        self.assertEqual(ports.parse_port("80"), 80)
        self.assertEqual(ports.parse_port("65535"), 65535)

    def test_ipv4_and_ipv6_docker_publications_block_selection(self):
        for published, bind in (
            ([("0.0.0.0", 80)], "127.0.0.1"),
            ([("::", 443)], "0.0.0.0"),
            ([("192.0.2.3", 8443)], "192.0.2.3"),
        ):
            with self.subTest(published=published):
                self.assertFalse(ports.port_free(bind, published[0][1], published))

    def test_occupied_defaults_suggest_alternatives_but_require_confirmation(self):
        with patch.object(ports, "port_free", side_effect=lambda bind, port, published: port not in (80, 443)):
            answers = iter(["", "", "YES"])
            self.assertEqual(
                ports.select_ports("0.0.0.0", ask=lambda _: next(answers), published=[]),
                (8080, 8443),
            )
            rejected = iter(["", "", "no"])
            with self.assertRaisesRegex(common.DeploymentError, "not confirmed"):
                ports.select_ports("0.0.0.0", ask=lambda _: next(rejected), published=[])

    def test_user_choices_and_conflicts(self):
        with patch.object(ports, "port_free", return_value=True):
            answers = iter(["9080", "9443", "YES"])
            self.assertEqual(ports.select_ports("127.0.0.1", ask=lambda _: next(answers), published=[]), (9080, 9443))
            with self.assertRaisesRegex(common.DeploymentError, "conflicts"):
                answers = iter(["443", "443"])
                ports.select_ports("127.0.0.1", ask=lambda _: next(answers), published=[])
            with self.assertRaises(common.DeploymentError):
                answers = iter(["notaport"])
                ports.select_ports("127.0.0.1", ask=lambda _: next(answers), published=[])

    def test_headless_never_silently_accepts_native_ports(self):
        with self.assertRaisesRegex(common.DeploymentError, "interactive"):
            ports.select_ports("127.0.0.1", interactive=False, published=[])


class ConfigurationTests(unittest.TestCase):
    def test_proxy_and_native_runtimes_use_trusted_forwarded_authority_wrapper(self):
        source = Path(web.__file__).read_text(encoding="utf-8")
        self.assertEqual(source.count('"main:create_runtime_app"'), 2)
        self.assertEqual(source.count("factory=True, proxy_headers=False"), 2)

    def test_fresh_native_config_includes_explicit_mode_ports_and_overlay(self):
        with patch.object(cfg, "prompt", return_value="0.0.0.0"), \
             patch.object(ports, "select_ports", return_value=(80, 443)), \
             patch.object(cfg.sys, "stdin") as stdin, \
             patch.object(cfg, "_free_port") as legacy_port:
            stdin.isatty.return_value = True
            values = cfg.create_values(
                hostname="portal.example.test", admin_email="admin@example.test",
                allowed_hosts="portal.example.test", trusted_proxy_cidrs="",
                generate_admin_password=True, native_https=True,
            )
        self.assertEqual(values["APP_WEB_MODE"], "native")
        self.assertEqual(values["APP_HTTP_PORT"], "80")
        self.assertEqual(values["APP_HTTPS_PORT"], "443")
        self.assertEqual(values["APP_PORT"], "80")
        self.assertEqual(values["COMPOSE_FILE"], "compose.yaml:compose.native-https.yaml")
        legacy_port.assert_not_called()
        common.validate_config(values)

    def test_wizard_asks_for_trusted_proxy_cidrs_before_https_port_selection(self):
        questions = []
        def answer(question, default=""):
            questions.append(question)
            if question.startswith("Trusted proxy IPs/CIDRs (comma-separated)"):
                return "10.0.0.5, 2001:db8:44::/64"
            if question.startswith("Application bind IP"):
                return "127.0.0.1"
            raise AssertionError("Unexpected configuration question: " + question)
        with patch.object(cfg, "prompt", side_effect=answer), patch.object(
                ports, "select_ports", return_value=(8080, 8443)) as select, patch.object(
                cfg.sys, "stdin") as stdin:
            stdin.isatty.return_value = True
            values = cfg.create_values(
                hostname="portal.example.test",
                admin_email="admin@example.test",
                allowed_hosts="portal.example.test",
                generate_admin_password=True,
                native_https=True,
            )
        self.assertEqual(values["TRUSTED_PROXY_CIDRS"], "10.0.0.5/32,2001:db8:44::/64")
        self.assertEqual(values["APP_WEB_MODE"], "native")
        self.assertEqual(values["APP_HTTPS_PORT"], "8443")
        self.assertEqual(values["COMPOSE_FILE"], "compose.yaml:compose.native-https.yaml")
        self.assertEqual(questions, [
            "Trusted proxy IPs/CIDRs (comma-separated)",
            "Application bind IP (0.0.0.0 = all IPv4 interfaces)",
        ])
        select.assert_called_once_with("127.0.0.1", interactive=True)

    def test_native_install_refuses_trust_everywhere_range_before_port_prompt(self):
        with patch.object(cfg, "prompt", side_effect=["::/0"]) as question, patch.object(
                ports, "select_ports") as select:
            with self.assertRaises(common.DeploymentError):
                cfg.create_values(
                    hostname="portal.example.test",
                    admin_email="admin@example.test",
                    allowed_hosts="portal.example.test",
                    generate_admin_password=True,
                    native_https=True,
                )
        question.assert_called_once()
        select.assert_not_called()

    def test_native_validation_rejects_mismatch_and_insecure_cookie(self):
        common.validate_config(native())
        for patch_values in (
            {"APP_WEB_MODE": "bad"},
            {"APP_HTTP_PORT": "abc"},
            {"APP_HTTPS_PORT": "80"},
            {"APP_PORT": "8085"},
            {"COMPOSE_FILE": "compose.yaml"},
            {"APP_DOCKER_BIND_ADDRESS": "127.0.0.1"},
            {"SESSION_COOKIE_SECURE": "false"},
        ):
            with self.subTest(patch_values=patch_values), self.assertRaises(common.DeploymentError):
                common.validate_config(native() | patch_values)

    def test_existing_proxy_mode_not_promoted_or_rebound_on_migration(self):
        env = legacy()
        additions = cfg.missing_options(env)
        for setting in ("APP_WEB_MODE", "APP_HTTP_PORT", "APP_HTTPS_PORT",
                        "APP_DOCKER_BIND_ADDRESS", "COMPOSE_FILE"):
            self.assertNotIn(setting, additions)
        common.validate_config(env)

    def test_ipv6_docker_binding_format(self):
        with patch.object(cfg, "prompt", return_value="::1"), \
             patch.object(ports, "select_ports", return_value=(8080, 8443)), \
             patch.object(cfg.sys, "stdin") as stdin:
            stdin.isatty.return_value = True
            result = cfg.create_values(
                hostname="portal.example.test", admin_email="admin@example.test",
                allowed_hosts="portal.example.test", trusted_proxy_cidrs="",
                generate_admin_password=True, native_https=True,
            )
        self.assertEqual(result["APP_DOCKER_BIND_ADDRESS"], "[::1]")
        common.validate_config(result)


    def test_compose_uses_overlay_only_for_native_mode(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            with patch.object(common, "ROOT", Path(temp)), \
                 patch.object(common, "current_channel", return_value="dev"), \
                 patch.dict(os.environ, {"COMPOSE_FILE": ""}), \
                 patch.object(common, "docker", return_value="") as docker:
                path.write_text('APP_WEB_MODE=native' + chr(10))
                path.chmod(0o600)  # Deliberately test the validated protected .env path.
                common.compose("config", "--quiet")
                self.assertIn("compose.native-https.yaml", docker.call_args.args)
                path.write_text('APP_PORT=8085' + chr(10))
                common.compose("config", "--quiet")
                self.assertNotIn("compose.native-https.yaml", docker.call_args.args)


class CertificateTests(unittest.TestCase):
    def test_persistent_san_private_key_and_explicit_recovery(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp) / "tls"
            hosts = ["portal.example.test"]
            with patch.object(web, "TLS_DIR", base), patch.object(web, "KEY", base / "server.key"), \
                 patch.object(web, "CERT", base / "server.crt"), \
                 patch.dict(os.environ, {"APP_BIND_ADDRESS": "192.0.2.8"}):
                first = web.ensure_certificate(hosts)
                before = ((base / "server.key").read_bytes(), (base / "server.crt").read_bytes())
                second = web.ensure_certificate(hosts)
                self.assertEqual(before, ((base / "server.key").read_bytes(), (base / "server.crt").read_bytes()))
                from cryptography.hazmat.primitives import hashes
                self.assertEqual(first.fingerprint(hashes.SHA256()), second.fingerprint(hashes.SHA256()))
                self.assertEqual(stat.S_IMODE((base / "server.key").stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(base.stat().st_mode), 0o700)
                self.assertIn("SHA-256", web.certificate_status(second))
                with self.assertRaisesRegex(RuntimeError, "SAN"):
                    web.ensure_certificate(["new.example.test"])
                (base / "server.key").chmod(0o644)
                with self.assertRaisesRegex(RuntimeError, "Private TLS key"):
                    web.ensure_certificate(hosts)

    def test_refuses_partial_or_symlinked_tls_pair(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp) / "tls"
            base.mkdir(mode=0o700)
            with patch.object(web, "TLS_DIR", base), patch.object(web, "KEY", base / "server.key"), \
                 patch.object(web, "CERT", base / "server.crt"):
                (base / "server.crt").write_bytes(b"partial")
                with self.assertRaisesRegex(RuntimeError, "Incomplete TLS"):
                    web.ensure_certificate(["localhost"])
                (base / "server.crt").unlink()
                (base / "server.crt").symlink_to(base / "missing")
                with self.assertRaisesRegex(RuntimeError, "symlink"):
                    web.ensure_certificate(["localhost"])


class RedirectTests(unittest.TestCase):
    def _handler(self, host, path):
        cls = web.redirect_handler(["portal.example.test"], 8443)
        handler = cls.__new__(cls)
        handler.request_version = "HTTP/1.1"
        handler.requestline = f"GET {path} HTTP/1.1"
        handler.command = "GET"
        handler.headers = {"Host": host}
        handler.path = path
        handler.wfile = BytesIO()
        return handler

    def test_redirect_uses_configured_host_port_and_fixed_path(self):
        handler = self._handler("portal.example.test:8080", "/login?next=%2Fportal")
        handler._redirect()
        output = handler.wfile.getvalue()
        self.assertIn(b"308", output)
        self.assertIn(b"Location: https://portal.example.test:8443/login", output)
        self.assertNotIn(b"next=%2Fportal", output)

    def test_host_spoofing_and_double_slash_path_rejected(self):
        for host, path in (("evil.example.test", "/login"), ("portal.example.test", "//evil.test")):
            with self.subTest(host=host, path=path):
                handler = self._handler(host, path)
                handler._redirect()
                self.assertIn(b"400", handler.wfile.getvalue())

    def test_http_does_not_process_post_credentials(self):
        handler = self._handler("portal.example.test", "/login")
        handler.command = "POST"
        handler.do_POST()
        self.assertIn(b"403", handler.wfile.getvalue())


if __name__ == "__main__":
    unittest.main()
