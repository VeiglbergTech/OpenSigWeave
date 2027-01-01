"""Deployment safety and optional-backup regression tests; no host Docker needed."""
from __future__ import annotations

from contextlib import ExitStack, nullcontext, redirect_stdout
from io import StringIO
from pathlib import Path
import json
import os
import pty
import select
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

import config_manager as cfg
import deploy_common as common
import install_manager as install
import update_manager as update


class Terminal:
    def __init__(self, interactive: bool):
        self.interactive = interactive

    def isatty(self):
        return self.interactive


def sample_env():
    return {
        "POSTGRES_DB": "opensigweave", "POSTGRES_USER": "opensigweave",
        "POSTGRES_PASSWORD": "p" * 45, "SECRET_KEY": "s" * 45,
        "ENGINE_API_KEY": "e" * 45, "APP_ALLOWED_HOSTS": "localhost",
        "APP_BIND_ADDRESS": "0.0.0.0", "APP_PORT": "8085",
        "LOCAL_ADMIN_EMAIL": "", "LOCAL_ADMIN_PASSWORD_HASH": "",
    }


def env_text(values):
    return "".join(f'{key}="{value}"\n' for key, value in values.items())


class ConfigTests(unittest.TestCase):
    def test_config_manager_standalone_script_resolves_auth_config(self):
        # Exercise the standalone import layout in an isolated Python process.
        script = (
            "import sys; "
            f"sys.path.insert(0, {str(ROOT / 'scripts')!r}); "
            "import config_manager; "
            "from auth_config import hash_local_admin_password, is_valid_email; "
            "assert is_valid_email('admin@example.com'); "
            "assert hash_local_admin_password('correct horse battery staple').startswith('scrypt')"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-c", script],
            cwd=ROOT, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_new_install_auto_generates_independent_secrets_and_scrypt(self):
        from auth_config import verify_local_admin_password
        with patch.object(cfg.sys, "stdin", Terminal(True)), \
             patch.object(cfg, "prompt", side_effect=["signature.example.test", "admin@example.test", "signature.example.test, localhost", "10.0.0.5,2001:db8::/64", "0.0.0.0"]), \
             patch.object(cfg, "getpass", side_effect=["correct horse battery staple"] * 2), \
             patch.object(cfg, "_free_port", return_value=8085):
            values = cfg.create_values()
        keys = [values[k] for k in ("POSTGRES_PASSWORD", "SECRET_KEY",
                                      "ENGINE_API_KEY", "BACKUP_LOCATIONS_KEY")]
        self.assertEqual(len(set(keys)), 4)
        self.assertTrue(all(len(k) >= 32 for k in keys))
        from cryptography.fernet import Fernet
        Fernet(values["BACKUP_LOCATIONS_KEY"].encode("ascii"))
        self.assertTrue(verify_local_admin_password(
            "correct horse battery staple", values["LOCAL_ADMIN_PASSWORD_HASH"]
        ))
        self.assertNotIn("BACKUP_AGE_RECIPIENT", values)
        self.assertEqual(values["APP_ALLOWED_HOSTS"], "signature.example.test,localhost")
        self.assertEqual(values["TRUSTED_PROXY_CIDRS"], "10.0.0.5/32,2001:db8::/64")
        self.assertEqual(values["APP_BIND_ADDRESS"], "0.0.0.0")

    def test_local_defaults_and_headless_generated_admin_password(self):
        with patch.object(cfg.sys, "stdin", Terminal(False)), \
             patch.object(cfg, "_hostname_default", return_value="localhost"), \
             patch.object(cfg, "_free_port", return_value=8085):
            values = cfg.create_values(generate_admin_password=True)
        self.assertEqual(values["APP_ALLOWED_HOSTS"], "localhost")
        self.assertEqual(values["TRUSTED_PROXY_CIDRS"], "")
        self.assertEqual(values["APP_BIND_ADDRESS"], "127.0.0.1")
        self.assertEqual(values["LOCAL_ADMIN_EMAIL"], "admin@localhost.localdomain")
        self.assertIn("_GENERATED_ADMIN_PASSWORD", values)

    def test_unattended_proxy_and_hosts_are_explicit_and_persisted(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            recovery = Path(temp) / "generated-admin-password"
            with patch.object(cfg, "ENV", path), patch.object(
                cfg, "GENERATED_PASSWORD_FILE", recovery
            ), patch.object(cfg, "_free_port", return_value=8085), patch.object(
                cfg, "prompt", return_value="192.0.2.45"
            ):
                cfg.create_config(
                    hostname="portal.example.test", admin_email="admin@example.test",
                    allowed_hosts="portal.example.test, localhost",
                    trusted_proxy_cidrs="10.0.0.8, 2001:db8::/64",
                    generate_admin_password=True,
                )
                saved = common.parse_env(path)
                self.assertEqual(saved["APP_ALLOWED_HOSTS"], "portal.example.test,localhost")
                self.assertEqual(saved["TRUSTED_PROXY_CIDRS"], "10.0.0.8/32,2001:db8::/64")
                self.assertEqual(saved["APP_BIND_ADDRESS"], "192.0.2.45")
                common.validate_config(saved)
                cfg.migrate_config()  # Other safe defaults may be appended once.
                migrated = common.parse_env(path)
                self.assertEqual(migrated["APP_ALLOWED_HOSTS"], saved["APP_ALLOWED_HOSTS"])
                self.assertEqual(migrated["TRUSTED_PROXY_CIDRS"], saved["TRUSTED_PROXY_CIDRS"])
                self.assertEqual(migrated["APP_BIND_ADDRESS"], saved["APP_BIND_ADDRESS"])
                before = path.read_bytes()
                cfg.migrate_config()  # A second migration must be a no-op.
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(recovery.stat().st_mode), 0o600)

    def test_proxy_and_host_input_validation(self):
        with patch.object(cfg, "_free_port", return_value=8085), patch.object(
            cfg.sys, "stdin", Terminal(False)
        ):
            for invalid in ("*", "https://portal.example.test", "portal.example.test:443",
                            "portal.example.test,", "portal.example.test, ,localhost"):
                with self.subTest(allowed_hosts=invalid), self.assertRaises(common.DeploymentError):
                    cfg.create_values(
                        hostname="portal.example.test", admin_email="admin@example.test",
                        allowed_hosts=invalid, generate_admin_password=True
                    )
            for invalid in ("*", "evil.invalid", "0.0.0.0/0", "10.0.0.0/0", "::/0", "192.168.1.999"):
                with self.subTest(proxies=invalid), self.assertRaises(common.DeploymentError):
                    cfg.create_values(
                        hostname="portal.example.test", admin_email="admin@example.test",
                        trusted_proxy_cidrs=invalid, generate_admin_password=True
                    )
        valid = sample_env()
        valid["TRUSTED_PROXY_CIDRS"] = "10.0.0.8/32,2001:db8::/64"
        common.validate_config(valid)
        for invalid in ("not-an-ip", "0.0.0.0/0", "10.1.2.3,"):
            with self.subTest(existing_config=invalid), self.assertRaises(common.DeploymentError):
                common.validate_config(valid | {"TRUSTED_PROXY_CIDRS": invalid})

    def test_interactive_bind_address_validation_and_port_selection(self):
        # The binding is prompted during first configuration, not supplied as a CLI flag.
        with patch.object(cfg, "_free_port", return_value=8090) as select_port, patch.object(
            cfg, "prompt", side_effect=["portal.example.test", "", "127.0.0.1"]
        ) as prompt:
            values = cfg.create_values(
                hostname="portal.example.test", admin_email="admin@example.test",
                generate_admin_password=True,
            )
            self.assertEqual(values["APP_BIND_ADDRESS"], "127.0.0.1")
            self.assertEqual(values["APP_PORT"], "8090")
            select_port.assert_called_once_with("127.0.0.1")
            self.assertEqual(prompt.call_args.args[0],
                             "Application bind IP (0.0.0.0 = all IPv4 interfaces)")
            self.assertEqual(prompt.call_args.args[1], "127.0.0.1")
        for invalid in ("example.com", "127.0.0.1:8085", "not-an-ip"):
            with self.subTest(bind=invalid), patch.object(
                cfg, "prompt", side_effect=["portal.example.test", "", invalid]
            ), self.assertRaises(common.DeploymentError):
                cfg.create_values(
                    hostname="portal.example.test", admin_email="admin@example.test",
                    generate_admin_password=True,
                )

    def test_config_generator_cli_uses_wizard_not_bind_flag(self):
        with patch.object(cfg, "exclusive_lock", return_value=nullcontext()), patch.object(
            cfg, "ENV", Mock(**{"exists.return_value": False, "is_symlink.return_value": False})
        ), patch.object(cfg, "create_config") as create:
            self.assertEqual(cfg.main(["--generate-admin-password"]), 0)
            self.assertNotIn("bind_address", create.call_args.kwargs)
            self.assertIs(create.call_args.kwargs["native_https"], True)
        with self.assertRaises(SystemExit) as exited:
            cfg.main(["--bind-address", "127.0.0.1"])
        self.assertEqual(exited.exception.code, 2)

    def test_existing_config_migration_does_not_prompt_for_bind_address(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            path.write_text(env_text(sample_env()), encoding="utf-8")
            with patch.object(cfg, "ENV", path), patch.object(
                cfg, "exclusive_lock", return_value=nullcontext()
            ), patch.object(cfg, "prompt", side_effect=AssertionError("Unexpected prompt")), patch.object(
                cfg, "migrate_config"
            ) as migrate:
                previous = path.read_bytes()
                self.assertEqual(cfg.main([]), 0)
                migrate.assert_called_once_with()
                self.assertEqual(path.read_bytes(), previous)

    def test_create_never_overwrites_and_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            with patch.object(cfg, "ENV", path):
                cfg._atomic_create('POSTGRES_USER="opensigweave"\n')
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                with self.assertRaises(common.DeploymentError):
                    cfg._atomic_create("evil")
                self.assertEqual(path.read_text(), 'POSTGRES_USER="opensigweave"\n')

    def test_repeated_generator_adds_key_without_rotating_other_secrets(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            initial = sample_env()
            path.write_text(env_text(initial), encoding="utf-8")
            os.chmod(path, 0o600)
            with patch.object(cfg, "ENV", path):
                cfg.migrate_config(preview=True)
                self.assertNotIn("BACKUP_LOCATIONS_KEY", common.parse_env(path))
                cfg.migrate_config()
                after = common.parse_env(path)
                for key in initial:
                    self.assertEqual(initial[key], after[key])
                self.assertIn("BACKUP_LOCATIONS_KEY", after)
                first = path.read_bytes()
                cfg.migrate_config()
                self.assertEqual(first, path.read_bytes())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_legacy_missing_bind_address_preserves_loopback_security(self):
        existing = sample_env()
        del existing["APP_BIND_ADDRESS"]
        additions = cfg.missing_options(existing)
        self.assertEqual(additions["APP_BIND_ADDRESS"], "127.0.0.1")
        self.assertEqual(cfg.DEFAULTS["APP_BIND_ADDRESS"], "127.0.0.1")

    def test_migrate_replaces_empty_backup_key_without_duplicate(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            initial = sample_env()
            initial["BACKUP_LOCATIONS_KEY"] = ""
            path.write_text(env_text(initial))
            os.chmod(path, 0o600)
            with patch.object(cfg, "ENV", path):
                cfg.migrate_config()
                parsed = common.parse_env(path)
                self.assertTrue(parsed["BACKUP_LOCATIONS_KEY"])
                self.assertEqual(path.read_text().count("BACKUP_LOCATIONS_KEY="), 1)
                cfg.migrate_config()
                self.assertEqual(common.parse_env(path), parsed)

    def test_check_does_not_modify_or_generate_missing_backup_key(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            path.write_text(env_text(sample_env()))
            os.chmod(path, 0o600)
            before = path.read_bytes()
            with patch.object(cfg, "ENV", path), \
                 patch.object(cfg, "exclusive_lock", return_value=nullcontext()):
                self.assertEqual(cfg.main(["--check"]), 0)
            self.assertEqual(before, path.read_bytes())

    def test_scrypt_hash_stays_literal_in_dotenv(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            values = sample_env() | {"DATABASE_URL": "postgresql://test",
                                     "SIGNATURE_STORAGE_PATH": "/data/signatures",
                                     "TRUSTED_PROXY_CIDRS": "",
                                     "BACKUP_LOCATIONS_KEY": cfg._fernet_key()}
            values["LOCAL_ADMIN_EMAIL"] = "admin@example.test"
            values["LOCAL_ADMIN_PASSWORD_HASH"] = "scrypt$16384$8$1$abcdef$123456"
            with patch.object(cfg, "ENV", path), \
                 patch.object(cfg, "create_values", return_value=values):
                cfg.create_config()
            self.assertIn(
                "LOCAL_ADMIN_PASSWORD_HASH='scrypt$16384$8$1$abcdef$123456'",
                path.read_text(),
            )

    def test_existing_oidc_only_deployment_not_reset(self):
        values = sample_env()
        common.validate_config(values)
        self.assertNotIn("LOCAL_ADMIN_PASSWORD_HASH", cfg.missing_options(values))
        self.assertNotIn("POSTGRES_PASSWORD", cfg.missing_options(values))
        values["LOCAL_ADMIN_PASSWORD_HASH"] = "invalid"
        with self.assertRaises(common.DeploymentError):
            common.validate_config(values)

    def test_invalid_or_symlinked_config_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config"
            path.write_text("A=one\nA=two\n")
            with self.assertRaises(common.DeploymentError):
                common.parse_env(path)
            link = Path(temp) / "link"
            link.symlink_to(path)
            with self.assertRaises(common.DeploymentError):
                common.parse_env(link)
        with self.assertRaises(common.DeploymentError):
            common.validate_config({"SECRET_KEY": "REPLACE_WITH_ANYTHING"})


class FirstInstallHealthcheckTests(unittest.TestCase):
    def test_setup_redirect_does_not_break_install_readiness_probe(self):
        # A fresh browser-bootstrap install redirects /login to /setup.
        # The deployment manager must use /readyz, not /login.
        healthy = Mock(status=200)
        connection = Mock()
        connection.getresponse.return_value = healthy
        with patch.object(common, "service_state"), \
             patch.object(common, "check_migration", return_value="0020_system_setup"), \
             patch.object(common, "compose"), \
             patch.object(common, "HTTPConnection", return_value=connection):
            common.healthcheck(sample_env())
        connection.request.assert_called_once_with(
            "GET", "/readyz", headers={"Host": "localhost"}
        )
        healthy.read.assert_called_once_with(512)
        connection.close.assert_called_once()

    def test_readiness_redirect_is_not_accepted_as_healthy(self):
        redirected = Mock(status=303)
        connection = Mock()
        connection.getresponse.return_value = redirected
        with patch.object(common, "service_state"), \
             patch.object(common, "check_migration", return_value="0020_system_setup"), \
             patch.object(common, "compose"), \
             patch.object(common, "HTTPConnection", return_value=connection), \
             self.assertRaises(common.DeploymentError):
            common.healthcheck(sample_env())


class ReleaseImageTests(unittest.TestCase):
    def test_published_image_ref_validation(self):
        env = sample_env()
        self.assertEqual(common.release_image_ref(env),
                         "ghcr.io/veiglbergtech/opensigweave:alpha")
        env["OSW_IMAGE_TAG"] = "2026.11-alpha1"
        def inspected(*args, **kwargs):
            template = args[3]
            if "image.revision" in template:
                return "a" * 40
            if "image.version" in template:
                return "2026.11-alpha1"
            return "OSW_RELEASE_SHA=" + "a" * 40 + "\nOSW_RELEASE_TAG=2026.11-alpha1\n"
        with patch.object(common, "docker", side_effect=inspected):
            common.verify_release_image(env, "a" * 40)
        with patch.object(common, "docker", return_value="b" * 40):
            with self.assertRaises(common.DeploymentError):
                common.verify_release_image(env, "a" * 40)
        env["OSW_IMAGE_TAG"] = "alpha;bad"
        with self.assertRaises(common.DeploymentError):
            common.release_image_ref(env)


    def test_release_image_rejects_mutable_alias_wrong_version_or_build_identity(self):
        env = sample_env()
        with patch.object(common, "docker") as inspect:
            with self.assertRaisesRegex(common.DeploymentError, "exact published version"):
                common.verify_release_image(env, "a" * 40)
            inspect.assert_not_called()
        env["OSW_IMAGE_TAG"] = "2026.11"
        def inspected(*args, **kwargs):
            template = args[3]
            if "image.revision" in template:
                return "a" * 40
            if "image.version" in template:
                return "2026.10"
            return "OSW_RELEASE_SHA=" + "a" * 40 + "\\nOSW_RELEASE_TAG=2026.11\\n"
        with patch.object(common, "docker", side_effect=inspected):
            with self.assertRaisesRegex(common.DeploymentError, "metadata differs"):
                common.verify_release_image(env, "a" * 40)

    def test_running_container_must_use_exact_verified_local_image(self):
        env = sample_env() | {"OSW_IMAGE_TAG": "2026.11"}
        iid = "sha256:" + "1" * 64
        cid = "2" * 64
        def docker(*args, **kwargs):
            return iid if args[0] == "image" else iid
        with patch.object(common, "docker", side_effect=docker), \
             patch.object(common, "compose", return_value=cid):
            common.verify_running_release_container(env)
        with patch.object(common, "docker", side_effect=lambda *a, **k:
                          iid if a[0] == "image" else "sha256:" + "3" * 64), \
             patch.object(common, "compose", return_value=cid):
            with self.assertRaisesRegex(common.DeploymentError, "does not use"):
                common.verify_running_release_container(env)

    def test_main_uses_no_build_overlay(self):
        # A host .env (or one left by Docker CI) must not leak into this
        # source-overlay unit test. The mode-specific .env is tested separately.
        with tempfile.TemporaryDirectory() as temp, \
             patch.dict(os.environ, {"COMPOSE_FILE": ""}), \
             patch.object(common, "ROOT", Path(temp)), \
             patch.object(common, "current_channel", return_value="main"), \
             patch.object(common, "docker", return_value="") as docker:
            common.compose("config", "--quiet")
            self.assertNotIn("compose.build.yaml", docker.call_args.args)
            self.assertNotIn("compose.native-https.yaml", docker.call_args.args)

    def test_dev_uses_build_overlay(self):
        with tempfile.TemporaryDirectory() as temp, \
             patch.dict(os.environ, {"COMPOSE_FILE": ""}), \
             patch.object(common, "ROOT", Path(temp)), \
             patch.object(common, "current_channel", return_value="dev"), \
             patch.object(common, "docker", return_value="") as docker:
            common.compose("config", "--quiet")
            self.assertIn("compose.build.yaml", docker.call_args.args)
            self.assertNotIn("compose.native-https.yaml", docker.call_args.args)


class InstallTests(unittest.TestCase):
    def test_unspecified_addresses_are_only_probed_on_loopback(self):
        with patch.object(cfg.socket, "socket") as sockets:
            self.assertTrue(cfg._available("0.0.0.0", 8085))
            sockets.return_value.__enter__.return_value.bind.assert_called_with(
                ("127.0.0.1", 8085)
            )
            self.assertTrue(install.port_available("::", 8090))
            sockets.return_value.__enter__.return_value.bind.assert_called_with(
                ("::1", 8090)
            )

    def test_port_conflict_detected(self):
        with patch.object(install.socket, "socket") as sockets:
            sockets.return_value.__enter__.return_value.bind.side_effect = OSError("occupied")
            self.assertFalse(install.port_available("0.0.0.0", 8085))

    def test_specific_address_checks_port_without_binding(self):
        with patch.object(cfg.socket, "socket") as sockets:
            probe = sockets.return_value.__enter__.return_value
            probe.connect_ex.return_value = 0
            self.assertFalse(cfg._available("192.0.2.22", 8085))
            probe.connect_ex.assert_called_once_with(("192.0.2.22", 8085))
            probe.bind.assert_not_called()

    def test_fresh_installer_rejects_proxy_mode_option(self):
        with self.assertRaises(SystemExit) as caught:
            install.main(["--proxy-mode"])
        self.assertEqual(caught.exception.code, 2)

    def test_fresh_installer_requires_https_and_prompts_from_existing_wizard(self):
        class ConfigReached(Exception):
            pass

        with patch.object(install, "exclusive_lock", return_value=nullcontext()), patch.object(
                install, "pristine"), patch.object(
                install, "current_channel", return_value="dev"), patch.object(
                install, "system_checks"), patch.object(
                install, "ENV", Mock(**{"exists.return_value": False, "is_symlink.return_value": False})), patch.object(
                install.sys, "stdin", Terminal(True)), patch.object(
                install, "create_config", side_effect=ConfigReached) as create:
            with self.assertRaises(ConfigReached):
                install.perform_install("dev")
            self.assertTrue(create.call_args.kwargs["native_https"])
            self.assertIsNone(create.call_args.kwargs["trusted_proxy_cidrs"])

    def test_fresh_noninteractive_installer_never_falls_back_to_plaintext(self):
        with patch.object(install, "exclusive_lock", return_value=nullcontext()), patch.object(
                install, "pristine"), patch.object(
                install, "current_channel", return_value="dev"), patch.object(
                install, "system_checks"), patch.object(
                install, "ENV", Mock(**{"exists.return_value": False, "is_symlink.return_value": False})), patch.object(
                install.sys, "stdin", Terminal(False)), patch.object(
                install, "create_config") as create, self.assertRaisesRegex(
                    common.DeploymentError, "interactive console"):
            install.perform_install("dev")
        create.assert_not_called()

    def test_installer_uses_interactive_config_without_bind_flag(self):
        with patch.object(install, "perform_install") as perform:
            self.assertEqual(install.main([]), 0)
            self.assertNotIn("bind_address", perform.call_args.kwargs)
        with self.assertRaises(SystemExit) as exited:
            install.main(["--bind-address", "192.0.2.35"])
        self.assertEqual(exited.exception.code, 2)

    def test_healthy_existing_installation_preserves_all_state(self):
        with patch.object(install, "exclusive_lock", return_value=nullcontext()), \
             patch.object(install, "pristine"), patch.object(install, "current_channel", return_value="dev"), \
             patch.object(install, "system_checks"), patch.object(install, "ENV", Mock(**{"exists.return_value": True,
                                                 "is_symlink.return_value": False})), \
             patch.object(install, "parse_env", return_value=sample_env()), \
             patch.object(install, "migrate_config"), \
             patch.object(install, "healthcheck"), \
             patch.object(install, "create_config") as create, \
             patch.object(install, "compose") as compose:
            install.perform_install(None)
            create.assert_not_called()
            compose.assert_not_called()


class DisposableBetaOnboardingTests(unittest.TestCase):
    def test_explicit_rehearsal_required_before_host_checks_or_secrets(self):
        with patch.object(install, "exclusive_lock", return_value=nullcontext()), \
             patch.object(install, "pristine"), \
             patch.object(install, "current_channel", return_value="beta"), \
             patch.object(install, "ENV", Mock(**{"exists.return_value": False})), \
             patch.object(install, "system_checks") as checks, \
             patch.object(install, "create_config") as create:
            with self.assertRaisesRegex(common.DeploymentError, "disposable-rehearsal"):
                install.perform_install("beta")
            checks.assert_not_called()
            create.assert_not_called()

    def test_non_beta_rehearsal_flag_rejected_before_changes(self):
        with patch.object(install, "exclusive_lock", return_value=nullcontext()), \
             patch.object(install, "pristine"), \
             patch.object(install, "current_channel", return_value="main"), \
             patch.object(install, "system_checks") as checks, \
             self.assertRaisesRegex(common.DeploymentError, "exclusively"):
            install.perform_install("main", disposable_rehearsal=True)
            checks.assert_not_called()

    def test_rehearsal_project_persists_privately_without_default_volume_namespace(self):
        with tempfile.TemporaryDirectory() as work:
            env_file = Path(work) / ".env"
            setup_code = Path(work) / ".admin-setup-token"
            with patch.object(cfg, "ENV", env_file), \
                 patch.object(cfg, "ADMIN_BOOTSTRAP_FILE", setup_code), \
                 patch.object(cfg, "_free_port", return_value=8085), \
                 patch.object(cfg, "prompt", return_value="127.0.0.1"), \
                 patch.object(cfg.sys, "stdin", Terminal(False)), \
                 patch.dict(os.environ, {}, clear=True):
                project = install._beta_rehearsal_project(explicit=True)
                self.assertRegex(project, r"^osw-beta-[a-f0-9]{12}$")
                cfg.create_config(hostname="beta-lab.example.test",
                                  allowed_hosts="beta-lab.example.test",
                                  web_setup=True, compose_project_name=project)
                config = common.parse_env(env_file)
                self.assertEqual(config["COMPOSE_PROJECT_NAME"], project)
                self.assertEqual(config["APP_BIND_ADDRESS"], "127.0.0.1")
                self.assertEqual(config["LOCAL_ADMIN_PASSWORD_HASH"], "")
                self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(setup_code.stat().st_mode), 0o600)
                self.assertNotEqual(config["POSTGRES_PASSWORD"], config["ENGINE_API_KEY"])
                install._check_existing_rehearsal_environment(config)
                self.assertNotEqual(install._beta_rehearsal_project(explicit=True), project)

    def test_disposable_beta_rejects_external_docker_or_compose_context(self):
        for key in ("COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_CONTEXT"):
            with self.subTest(key=key), patch.dict(
                os.environ, {key: "remote-production"}, clear=True
            ), self.assertRaisesRegex(common.DeploymentError, "override"):
                install._beta_rehearsal_project(explicit=True)
        for name in ("beta", "opensigweave", "osw-beta-", "osw-beta-UNSAFE",
                     "osw-beta-" + "0" * 11 + "!"):
            with self.subTest(name=name), patch.dict(os.environ, {}, clear=True), \
                 self.assertRaises(common.DeploymentError):
                install._check_existing_rehearsal_environment(
                    {"COMPOSE_PROJECT_NAME": name if name.startswith("osw-beta-") else
                     "osw-beta-" + name})
        with patch.dict(os.environ, {"COMPOSE_PROJECT_NAME": "existing"}, clear=True), \
             self.assertRaisesRegex(common.DeploymentError, "override"):
            install._check_existing_rehearsal_environment(
                {"COMPOSE_PROJECT_NAME": "osw-beta-" + "a" * 12})

    def test_disposable_beta_project_does_not_change_stable_bundle(self):
        with patch.object(install, "current_channel", return_value="main"), \
             patch.object(install, "ENV", Mock(**{"exists.return_value": False})), \
             patch.object(install, "exclusive_lock", return_value=nullcontext()), \
             patch.object(install, "pristine"), \
             patch.object(install, "system_checks"), \
             patch.object(install, "bundle_mode", return_value=True), \
             patch.object(install, "ensure_no_incomplete_update"), \
             patch.object(install, "create_config") as create, \
             patch("release_bundle.read_manifest", return_value={
                 "tag": "2026.11", "revision": "a" * 40,
             }), patch("release_bundle.release_commit_sha", return_value="b" * 40), \
             patch.object(install, "current_sha", return_value="a" * 40), \
             self.assertRaisesRegex(common.DeploymentError, "approved published release"):
            install.perform_install("main")
            create.assert_not_called()


class InvocationFindingTests(unittest.TestCase):
    """Checks always run; only their repeated identical output is suppressed."""

    def setUp(self):
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(common._REPORTED_FINDINGS_ENV, None)

    def test_local_admin_warning_is_reported_once_and_again_after_a_change(self):
        disabled = sample_env()
        enabled = {**disabled, "LOCAL_ADMIN_EMAIL": "admin@example.com", "LOCAL_ADMIN_PASSWORD_HASH": "hash"}
        with patch.object(common, "compose", return_value="absent"), \
             patch.object(common, "warn") as warn, \
             patch("auth_config.is_valid_password_hash", return_value=True):
            for _ in range(5):
                common.validate_config(disabled)
            warn.assert_called_once()
            common.validate_config(enabled)
            common.validate_config(disabled)
            self.assertEqual(warn.call_count, 2)
        with self.assertRaises(common.DeploymentError):
            common.validate_config({**disabled, "SECRET_KEY": ""})

    def test_web_provisioned_admin_overrides_empty_legacy_hash(self):
        with patch.object(common, "compose", return_value="present"), \
             patch.object(common, "warn") as warn:
            common.validate_config(sample_env())
        warn.assert_not_called()

    def test_legacy_admin_is_effective_when_database_account_is_absent(self):
        legacy = {
            **sample_env(),
            "LOCAL_ADMIN_EMAIL": "admin@example.test",
            "LOCAL_ADMIN_PASSWORD_HASH": "synthetic-hash",
        }
        with patch.object(common, "compose", return_value="absent"), \
             patch("auth_config.is_valid_password_hash", return_value=True), \
             patch.object(common, "warn") as warn:
            common.validate_config(legacy)
        warn.assert_not_called()

    def test_disabled_warning_requires_verified_database_absence(self):
        with patch.object(common, "compose", return_value="absent"), \
             patch.object(common, "warn") as warn:
            common.validate_config(sample_env())
        warn.assert_called_once_with(
            "Local administrator login is disabled; ensure an external identity provider remains available"
        )

    def test_unavailable_database_is_unknown_not_disabled(self):
        with patch.object(common, "compose",
                          side_effect=common.DeploymentError("synthetic database failure detail")), \
             patch.object(common, "warn") as warn:
            common.validate_config(sample_env())
        self.assertEqual(warn.call_count, 1)
        message = warn.call_args.args[0]
        self.assertIn("unknown", message.lower())
        self.assertNotIn("disabled", message.lower())
        self.assertNotIn("synthetic database failure detail", message)

    def test_local_admin_database_probe_reads_only_account_existence(self):
        with patch.object(common, "compose", return_value="present") as compose:
            self.assertEqual(common._local_admin_database_state(), "present")
        command = compose.call_args.args[-1].lower()
        self.assertIn("select exists", command)
        self.assertNotIn("password_hash", command)
        self.assertNotIn("email", command)

    def test_health_checks_run_every_time_and_recovery_is_reported(self):
        with patch.object(common, "_verify_health") as verify, patch.object(common, "ok") as ok:
            for _ in range(3):
                common.healthcheck(sample_env())
            self.assertEqual(verify.call_count, 3)
            ok.assert_called_once()
            verify.side_effect = common.DeploymentError("Container not healthy", 6)
            with self.assertRaises(common.DeploymentError):
                common.healthcheck(sample_env())
            verify.side_effect = None
            common.healthcheck(sample_env())
            self.assertEqual(ok.call_count, 2)
            common.healthcheck({**sample_env(), "APP_WEB_MODE": "native"})
            self.assertEqual(ok.call_count, 3)

    def test_child_manager_does_not_repeat_the_parent_warning(self):
        script = ("import deploy_common as c, json, sys; "
                  "c.compose = lambda *args, **kwargs: 'absent'; "
                  "c.validate_config(json.loads(sys.argv[1]))")
        def child():
            return subprocess.run(
                [sys.executable, "-c", script, json.dumps(sample_env())], capture_output=True, text=True,
                check=True, env={**os.environ, "PYTHONPATH": f"{ROOT / 'scripts'}:{ROOT}:{ROOT / 'src'}"},
            ).stdout
        self.assertIn("Local administrator login is disabled", child())
        with patch.object(common, "compose", return_value="absent"), patch.object(common, "warn"):
            common.validate_config(sample_env())
        self.assertEqual(child(), "")
        self.assertNotIn(sample_env()["SECRET_KEY"], os.environ[common._REPORTED_FINDINGS_ENV])


class BetaRebuildContractTests(unittest.TestCase):
    def test_beta_rebuild_is_not_skipped_on_matching_git_commit(self):
        output = self.rebuild(critical=[], managed=True)
        self.assertNotIn("Update successful", output)
        self.assertNotIn("Mailcow integration files changed", output)

    def test_adapter_follow_up_is_a_separate_next_step(self):
        output = self.rebuild(critical=["adapters/mailcow/osw-adapter.sh"], managed=False)
        self.assertEqual(output.count("Update successful: channel=beta"), 1)
        self.assertEqual(output.count("Mailcow integration files changed"), 1)
        self.assertIn("run its verified command on the Mailcow host", output)
        self.assertNotIn("adapter updated", output.lower())
        self.assertNotIn("Mailcow integration files changed",
                         self.rebuild(critical=["migrations/versions/x.py"], managed=False))

    def rebuild(self, *, critical, managed):
        with patch.dict(os.environ, {"OSW_MANAGED_LIFECYCLE": "1" if managed else "0"}), \
             redirect_stdout(StringIO()) as output:
            sha = self.apply_beta_rebuild(critical)
        self.assertIn(f"Building OpenSigWeave Beta {update.BETA_ENGINE_TAG} from verified commit {sha}",
                      output.getvalue())
        self.assertNotIn("unreleased", output.getvalue().lower())
        return output.getvalue()

    def apply_beta_rebuild(self, critical):
        # The checkout may match beta while the running container is still alpha.
        sha = "a" * 40

        def fake_git(*args):
            if args[:2] == ("rev-parse", "refs/remotes/origin/beta"):
                return sha
            return ""

        with patch.object(update, "exclusive_lock", return_value=nullcontext()), \
             patch.object(update, "ensure_no_incomplete_update"), \
             patch.object(update, "preflight", return_value=sample_env()), \
             patch.object(update, "current_sha", return_value=sha), \
             patch.object(update, "current_channel", return_value="beta"), \
             patch.object(update, "beta_image_current", return_value=False), \
             patch.object(update, "docker", return_value=sha), \
             patch.object(update, "git", side_effect=fake_git), \
             patch.object(update, "validate_target", return_value=critical), \
             patch.object(update, "show_plan"), \
             patch.object(update, "select_backup_for_update", return_value={"status": "not_configured"}), \
             patch.object(update, "write_update_journal"), \
             patch.object(update, "checkout_target_channel"), \
             patch.object(update, "parse_env", return_value=sample_env()), \
             patch.object(update, "validate_config"), \
             patch.object(update, "migrate_config"), \
             patch.object(update, "clear_update_journal"), \
             patch.multiple(update, _env_sha256=Mock(return_value="a" * 64),
                            assert_pinned_running_image=Mock(), healthcheck=Mock()), \
             patch.object(update, "capture_migration_integrity", return_value={
                 "format": "opensigweave-migration-integrity-v1",
                 "source_revision": "0017_backup_rule_management",
                 "target_revision": "0023_mail_failure_policy",
                 "tables": {"domains": {"count": 1, "sha256": "a" * 64, "columns": ["id"]}},
             }), \
             patch.object(update, "verify_migration_integrity"), \
             patch.object(update, "compose", return_value="0020_system_setup") as compose:
            update.apply_update("beta", sha, yes=True, approve_breaking=False,
                                skip_start=False)
        self.assertTrue(any(call.args[:3] == ("build", "--pull", "opensigweave")
                            for call in compose.call_args_list),
                        "Matching beta Git SHA must still build the local image")
        return sha


class BetaImageAndMigrationTests(unittest.TestCase):
    def test_up_to_date_beta_has_no_backup_or_build(self):
        sha = "a" * 40
        with patch.object(update, "exclusive_lock", return_value=nullcontext()), \
             patch.object(update, "ensure_no_incomplete_update"), \
             patch.object(update, "preflight", return_value=sample_env()), \
             patch.object(update, "current_sha", return_value=sha), \
             patch.object(update, "current_channel", return_value="beta"), \
             patch.object(update, "beta_image_current", return_value=True) as image, \
             patch.object(update, "select_backup_for_update") as backup, \
             patch.object(update, "compose") as compose, \
             patch.object(update, "git") as git:
            update.apply_update("beta", sha, yes=True, approve_breaking=False,
                                skip_start=False)
        image.assert_called_once_with(sha)
        backup.assert_not_called()
        compose.assert_not_called()
        git.assert_not_called()

    def test_local_image_requires_matching_label_and_runtime_image(self):
        revision = "a" * 40
        def docker(*args):
            if args[:2] == ("image", "inspect"):
                if "Config.Env" in args[3]:
                    return f"OSW_RELEASE_TAG={update.BETA_ENGINE_TAG}\nOSW_RELEASE_SHA={revision}"
                return revision if "Config.Labels" in args[3] else "sha256:expected"
            return "sha256:expected"
        with patch.object(update, "docker", side_effect=docker), \
             patch.object(update, "beta_local_image", return_value=update.BETA_LOCAL_IMAGE), \
             patch.object(update, "compose", return_value="container-id"):
            self.assertTrue(update.beta_image_current(revision))
        with patch.object(update, "docker", side_effect=docker), \
             patch.object(update, "beta_local_image", return_value=update.BETA_LOCAL_IMAGE), \
             patch.object(update, "compose", return_value=""):
            self.assertFalse(update.beta_image_current(revision))
        with patch.object(update, "docker", return_value="old-commit"), \
             patch.object(update, "beta_local_image", return_value=update.BETA_LOCAL_IMAGE):
            self.assertFalse(update.beta_image_current(revision))

    def test_integrity_parser_rejects_missing_ambiguous_and_invalid_records(self):
        manifest = {
            "format": "opensigweave-migration-integrity-v1",
            "source_revision": "0017_backup_rule_management",
            "target_revision": "0023_mail_failure_policy",
            "tables": {"domains": {"count": 1, "sha256": "a" * 64, "columns": ["id"]}},
        }
        line = update.MIGRATION_INTEGRITY_PREFIX + json.dumps(manifest)
        self.assertEqual(update._parse_integrity_result("#1 DONE\n" + line), manifest)
        for malformed in ("#1 DONE", line + "\n" + line, line + "invalid", "OSW_MIGRATION_INTEGRITY:{}"):
            with self.subTest(malformed=malformed[:45]), self.assertRaises(common.DeploymentError):
                update._parse_integrity_result(malformed)

    def test_snapshot_verification_fails_closed_before_further_updates(self):
        manifest = {
            "format": "opensigweave-migration-integrity-v1",
            "source_revision": "0017_backup_rule_management",
            "target_revision": "0023_mail_failure_policy",
            "tables": {"domains": {"count": 1, "sha256": "a" * 64, "columns": ["id"]}},
        }
        with patch.object(update, "compose", return_value="") as compose:
            with self.assertRaises(common.DeploymentError):
                update.capture_migration_integrity()
            compose.assert_called_once()
        bad = update.MIGRATION_INTEGRITY_PREFIX + json.dumps({
            **manifest, "status": "verified", "verified_tables": [],
        })
        with patch.object(update, "compose", return_value=bad):
            with self.assertRaises(common.DeploymentError):
                update.verify_migration_integrity(manifest)
        good = update.MIGRATION_INTEGRITY_PREFIX + json.dumps({
            **manifest, "status": "verified", "verified_tables": ["domains"],
        })
        with patch.object(update, "compose", return_value=good):
            update.verify_migration_integrity(manifest)

    def test_migration_parser_ignores_build_logs(self):
        buildkit = (
            "#1 [internal] load local bake definitions\n"
            "#1 DONE 0.0s\n"
            "0020_system_setup (head)\n"
        )
        self.assertEqual(update.parse_alembic_revision(buildkit), "0020_system_setup")
        with self.assertRaises(common.DeploymentError):
            update.parse_alembic_revision("#1 DONE 0.0s\n")
        with self.assertRaises(common.DeploymentError):
            update.parse_alembic_revision("0019_previous\n0020_system_setup (head)\n")

    def test_persistent_beta_image_selection_has_safe_legacy_defaults(self):
        base = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        overlay = (ROOT / "compose.build.yaml").read_text(encoding="utf-8")
        self.assertIn("OSW_IMAGE_REF:-ghcr.io/veiglbergtech/opensigweave:", base)
        self.assertIn("OSW_PULL_POLICY:-missing", base)
        self.assertIn("OSW_LOCAL_IMAGE:-opensigweave-source-test:local", overlay)

    def test_overlay_does_not_auto_build_on_migration_run(self):
        overlay = (ROOT / "compose.build.yaml").read_text(encoding="utf-8")
        self.assertIn("pull_policy: never", overlay)
        self.assertIn("org.opencontainers.image.revision:", overlay)


class BetaLocalImageSelectionTests(unittest.TestCase):
    def test_managed_beta_resolves_persisted_image_without_legacy_fallback(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / ".env"
            path.write_text(
                'OSW_IMAGE_REF="opensigweave-beta:local"\n'
                'OSW_LOCAL_IMAGE="opensigweave-beta:local"\n'
                'OSW_PULL_POLICY="never"\n',
                encoding="utf-8",
            )
            path.chmod(0o600)
            with patch.object(update, "ENV", path):
                self.assertEqual(update.beta_local_image(), "opensigweave-beta:local")

    def test_legacy_beta_keeps_previous_local_image(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / ".env"
            path.write_text('APP_PORT="8085"\n', encoding="utf-8")
            path.chmod(0o600)
            with patch.object(update, "ENV", path):
                self.assertEqual(update.beta_local_image(), update.BETA_LOCAL_IMAGE)

    def test_incomplete_managed_beta_configuration_is_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / ".env"
            path.write_text('OSW_IMAGE_REF="opensigweave-beta:local"\n', encoding="utf-8")
            path.chmod(0o600)
            with patch.object(update, "ENV", path), self.assertRaisesRegex(__import__("scripts.lifecycle_compose", fromlist=["DeploymentError"]).DeploymentError, "Managed Beta requires persistent local Compose image selection"):
                update.beta_local_image()


class UpdateTests(unittest.TestCase):
    def test_preflight_helper_cannot_consume_typed_update_confirmation(self):
        """The updater's tty answer must survive a stdin-reading Compose helper."""
        target = "d" * 40
        installed = "a" * 40
        script = f'''\
import sys
sys.path.insert(0, {str(ROOT / "scripts")!r})
import deploy_common as common
import update_manager as update
from contextlib import nullcontext
from contextlib import ExitStack
from pathlib import Path
import tempfile
from unittest.mock import patch

class StopAfterConfirmation(Exception): pass
test_dir = tempfile.TemporaryDirectory(prefix="osw-confirm-test-")
journal = Path(test_dir.name) / "update-state.json"
def preflight():
    print("PRECHECK", flush=True)
    common.run(sys.executable, "-c", "import sys; sys.stdin.readline()")
    return {{}}
def git(*args):
    if args[:2] == ("rev-parse", "refs/remotes/origin/beta"):
        return {target!r}
    return ""
def stop_after_confirmation(**kwargs):
    raise StopAfterConfirmation
with ExitStack() as stack:
    for action in (
        patch.object(update, "exclusive_lock", return_value=nullcontext()),
        patch.object(update, "UPDATE_JOURNAL", journal),
        patch.object(update, "ensure_no_incomplete_update"),
        patch.object(update, "preflight", side_effect=preflight),
        patch.object(update, "current_sha", return_value={installed!r}),
        patch.object(update, "current_channel", return_value="beta"),
        patch.object(update, "beta_image_current", return_value=False),
        patch.object(update, "git", side_effect=git),
        patch.object(update, "validate_target", return_value=[]),
        patch.object(update, "show_plan"),
        patch.object(update, "select_backup_for_update", side_effect=stop_after_confirmation),
    ):
        stack.enter_context(action)
    try:
        update.apply_update("beta", {target!r}, yes=False,
                            approve_breaking=False, skip_start=False)
    except StopAfterConfirmation:
        print("UPDATE_CONFIRMED", flush=True)
    except update.DeploymentError:
        print("UPDATE_CANCELLED", flush=True)
    finally:
        test_dir.cleanup()
'''
        pid, master = pty.fork()
        if pid == 0:
            environment = os.environ.copy()
            environment["PYTHONPATH"] = f"{ROOT}:{ROOT / 'scripts'}:{ROOT / 'src'}"
            os.execve(sys.executable, [sys.executable, "-c", script], environment)

        output = bytearray()
        sent_answer = False
        sent_fallback = False
        deadline = __import__("time").monotonic() + 10
        prompt_seen_at = None
        status = None
        try:
            while __import__("time").monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.1)
                if ready:
                    try:
                        output.extend(os.read(master, 4096))
                    except OSError:
                        try:
                            waited, child_status = os.waitpid(pid, 0)
                            if waited:
                                status = child_status
                        except ChildProcessError:
                            pass
                        break
                if b"PRECHECK" in output and not sent_answer:
                    # Mimic an administrator typing y as the final preflight
                    # checks are still running, before input() is called.
                    os.write(master, b"y\n")
                    sent_answer = True
                if b"Apply this update?" in output and prompt_seen_at is None:
                    prompt_seen_at = __import__("time").monotonic()
                if (prompt_seen_at is not None and not sent_fallback
                        and b"UPDATE_CONFIRMED" not in output
                        and b"UPDATE_CANCELLED" not in output
                        and __import__("time").monotonic() - prompt_seen_at > 0.25):
                    # On the buggy path the helper consumed y. Supply a
                    # decline only to make the before-fix run terminate.
                    os.write(master, b"n\n")
                    sent_fallback = True
                waited, child_status = os.waitpid(pid, os.WNOHANG)
                if waited:
                    status = child_status
                    break
            self.assertIsNotNone(status, "interactive updater harness did not exit: "
                                 + output.decode("utf-8", "replace"))
        finally:
            os.close(master)
            if status is None:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
        text = output.decode("utf-8", "replace")
        self.assertTrue(sent_answer, text)
        self.assertIn("UPDATE_CONFIRMED", text)
        self.assertNotIn("UPDATE_CANCELLED", text)

    def test_captured_host_helper_commands_do_not_inherit_stdin(self):
        completed = subprocess.CompletedProcess(["docker"], 0, stdout="ok", stderr="")
        with patch.object(common.subprocess, "run", return_value=completed) as run:
            self.assertEqual(common.run("docker", "compose", "exec", "-T", "postgres", "psql"), "ok")
        self.assertIs(run.call_args.kwargs.get("stdin"), subprocess.DEVNULL)

    def test_declined_update_confirmation_never_starts_backup_or_mutation(self):
        target = "d" * 40
        installed = "a" * 40
        def git(*args):
            if args[:2] == ("rev-parse", "refs/remotes/origin/beta"):
                return target
            return ""
        with patch.object(update, "exclusive_lock", return_value=nullcontext()), \
             patch.object(update, "ensure_no_incomplete_update"), \
             patch.object(update, "preflight", return_value=sample_env()), \
             patch.object(update, "current_sha", return_value=installed), \
             patch.object(update, "current_channel", return_value="beta"), \
             patch.object(update, "beta_image_current", return_value=False), \
             patch.object(update, "git", side_effect=git), \
             patch.object(update, "validate_target", return_value=[]), \
             patch.object(update, "show_plan"), \
             patch("builtins.input", return_value="n"), \
             patch.object(update, "select_backup_for_update") as backup, \
             patch.object(update, "write_update_journal") as journal:
            with self.assertRaisesRegex(common.DeploymentError, "Update cancelled"):
                update.apply_update("beta", target, yes=False,
                                    approve_breaking=False, skip_start=False)
        backup.assert_not_called()
        journal.assert_not_called()

    def test_eof_update_confirmation_is_safe_cancellation(self):
        target = "d" * 40
        installed = "a" * 40
        def git(*args):
            if args[:2] == ("rev-parse", "refs/remotes/origin/beta"):
                return target
            return ""
        with patch.object(update, "exclusive_lock", return_value=nullcontext()), \
             patch.object(update, "ensure_no_incomplete_update"), \
             patch.object(update, "preflight", return_value=sample_env()), \
             patch.object(update, "current_sha", return_value=installed), \
             patch.object(update, "current_channel", return_value="beta"), \
             patch.object(update, "beta_image_current", return_value=False), \
             patch.object(update, "git", side_effect=git), \
             patch.object(update, "validate_target", return_value=[]), \
             patch.object(update, "show_plan"), \
             patch.object(update.sys, "stdin", Terminal(False)), \
             patch("builtins.input", side_effect=EOFError), \
             patch.object(update, "select_backup_for_update") as backup:
            with self.assertRaisesRegex(common.DeploymentError, "Update cancelled"):
                update.apply_update("beta", target, yes=False,
                                    approve_breaking=False, skip_start=False)
        backup.assert_not_called()

    def test_backup_boundary_is_journaled_before_backup_work(self):
        target = "d" * 40
        installed = "a" * 40
        class StopBeforeBackup(Exception): pass
        def git(*args):
            if args[:2] == ("rev-parse", "refs/remotes/origin/beta"):
                return target
            return ""
        with tempfile.TemporaryDirectory() as work:
            journal_path = Path(work) / ".git" / "opensigweave-update-state.json"
            journal_path.parent.mkdir(mode=0o700)
            def stop_in_backup(**kwargs):
                record = update.read_update_journal()
                self.assertEqual(record["stage"], "backup-pending")
                self.assertEqual(record["backup"], {"status": "pending"})
                raise StopBeforeBackup
            with patch.object(update, "UPDATE_JOURNAL", journal_path), \
                 patch.object(update, "exclusive_lock", return_value=nullcontext()), \
                 patch.object(update, "ensure_no_incomplete_update"), \
                 patch.object(update, "preflight", return_value=sample_env()), \
                 patch.object(update, "current_sha", return_value=installed), \
                 patch.object(update, "current_channel", return_value="beta"), \
                 patch.object(update, "beta_image_current", return_value=False), \
                 patch.object(update, "git", side_effect=git), \
                 patch.object(update, "validate_target", return_value=[]), \
                 patch.object(update, "show_plan"), \
                 patch.object(update, "select_backup_for_update", side_effect=stop_in_backup):
                with self.assertRaises(StopBeforeBackup):
                    update.apply_update("beta", target, yes=True,
                                        approve_breaking=False, skip_start=False)
            self.assertEqual(stat.S_IMODE(journal_path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(journal_path.read_text())["stage"], "backup-pending")

    def test_backup_journal_uses_only_verified_stage_transitions(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "update-state.json"
            with patch.object(update, "UPDATE_JOURNAL", path):
                update.write_update_journal(
                    channel="beta", installed="a" * 40, target="d" * 40,
                    backup={"status": "pending"}, stage="backup-pending",
                )
                with self.assertRaisesRegex(common.DeploymentError, "changed before stage commit"):
                    update.write_update_journal(
                        channel="beta", installed="a" * 40, target="d" * 40,
                        backup={"status": "not_configured"}, stage="source-switch",
                        expected_stage="backup-pending",
                    )
                self.assertEqual(update.read_update_journal()["stage"], "backup-pending")
                update.write_update_journal(
                    channel="beta", installed="a" * 40, target="d" * 40,
                    backup={"status": "not_configured"}, stage="backup-verified",
                    expected_stage="backup-pending",
                )
                update.write_update_journal(
                    channel="beta", installed="a" * 40, target="d" * 40,
                    backup={"status": "not_configured"}, stage="source-switch",
                    expected_stage="backup-verified",
                )
                self.assertEqual(update.read_update_journal()["stage"], "source-switch")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_verified_backup_output_escapes_control_characters(self):
        archive = {"status": "verified", "rule_name": "Daily\nArchive", "location_name": "Primary",
                   "file_key": "verified.age"}
        with patch.object(update, "_backup_command", return_value=archive), patch.object(update, "ok") as ok:
            self.assertEqual(update.create_backup(), archive)
        ok.assert_called_once_with(
            'Encrypted pre-update backup verified: rule="Daily\\nArchive", location="Primary", archive="verified.age"',
        )

    def test_check_read_only_and_never_backups(self):
        with patch.object(update, "current_channel", return_value="dev"), \
             patch.object(update, "current_sha", return_value="a" * 40), \
             patch.object(update, "pristine"), \
             patch.object(update, "remote_sha", return_value="a" * 40), \
             patch.object(update, "git", return_value=""), \
             patch.object(update, "detect_backup") as backup, \
             patch.object(update, "compose") as compose:
            self.assertEqual(update.main(["--check"]), 0)
            backup.assert_not_called()
            compose.assert_not_called()

    def test_dry_run_without_backup_settings(self):
        with patch.object(update, "current_channel", return_value="dev"), \
             patch.object(update, "current_sha", return_value="a" * 40), \
             patch.object(update, "pristine"), \
             patch.object(update, "remote_sha", return_value="a" * 40), \
             patch.object(update, "preflight"), \
             patch.object(update, "validate_target", return_value=[]), \
             patch.object(update, "detect_backup") as backup:
            self.assertEqual(update.main(["--dry-run"]), 0)
            backup.assert_not_called()

    def test_no_backup_is_normal_and_never_warns(self):
        output = StringIO()
        with patch.object(update, "detect_backup", return_value={"status": "not_configured"}), \
             patch("sys.stdout", output), patch.object(update, "create_backup") as create:
            value = update.select_backup_for_update(yes=True, continue_without_backup=False)
        self.assertEqual(value["status"], "not_configured")
        self.assertNotIn("[WARN]", output.getvalue())
        create.assert_not_called()

    def test_configured_backup_verified_and_selected(self):
        metadata = {"status": "configured", "rule_id": "1" * 32,
                    "rule_name": "Daily", "location_name": "NAS"}
        verified = metadata | {"status": "verified", "file_key": "valid.age"}
        with patch.object(update, "detect_backup", return_value=metadata), \
             patch.object(update, "create_backup", return_value=verified) as create:
            self.assertEqual(
                update.select_backup_for_update(yes=True, continue_without_backup=False),
                verified,
            )
            create.assert_called_once()

    def test_backup_failure_requires_interactive_yes(self):
        with patch.object(update, "detect_backup", return_value={"status": "configured",
                 "rule_name": "Daily", "location_name": "NAS"}), \
             patch.object(update, "create_backup", side_effect=common.DeploymentError("failed", 7)), \
             patch.object(update.sys, "stdin", Terminal(True)), \
             patch("builtins.input", return_value="y"):
            result = update.select_backup_for_update(yes=True, continue_without_backup=False)
            self.assertEqual(result["status"], "failed_and_overridden")

    def test_backup_failure_declined_prevents_update(self):
        with patch.object(update, "detect_backup", return_value={"status": "configured",
                 "rule_name": "Daily", "location_name": "NAS"}), \
             patch.object(update, "create_backup", side_effect=common.DeploymentError("failed", 7)), \
             patch.object(update.sys, "stdin", Terminal(True)), \
             patch("builtins.input", return_value=""):
            with self.assertRaises(common.DeploymentError) as error:
                update.select_backup_for_update(yes=True, continue_without_backup=False)
            self.assertEqual(error.exception.code, 7)

    def test_backup_failure_noninteractive_yes_does_not_override(self):
        with patch.object(update, "detect_backup", return_value={"status": "configured",
                 "rule_name": "Daily", "location_name": "NAS"}), \
             patch.object(update, "create_backup", side_effect=common.DeploymentError("failed", 7)), \
             patch.object(update.sys, "stdin", Terminal(False)), \
             patch("builtins.input") as user_input:
            with self.assertRaises(common.DeploymentError):
                update.select_backup_for_update(yes=True, continue_without_backup=False)
            user_input.assert_not_called()

    def test_explicit_override_requires_yes(self):
        with patch.object(update, "current_channel") as channel:
            self.assertEqual(update.main(["--continue-without-backup"]), 4)
            channel.assert_not_called()

    def test_explicit_noninteractive_override_is_accepted(self):
        with patch.object(update, "detect_backup", side_effect=common.DeploymentError("docker down", 7)), \
             patch.object(update.sys, "stdin", Terminal(False)):
            result = update.select_backup_for_update(yes=True, continue_without_backup=True)
            self.assertEqual(result["status"], "failed_and_overridden")

    def test_interrupted_journal_without_backup_blocks_check(self):
        with tempfile.TemporaryDirectory() as temp:
            journal = Path(temp) / "update-state.json"
            with patch.object(update, "UPDATE_JOURNAL", journal):
                update.write_update_journal(
                    channel="dev", installed="a" * 40, target="b" * 40,
                    backup={"status": "not_configured"},
                )
                self.assertEqual(stat.S_IMODE(journal.stat().st_mode), 0o600)
                record = json.loads(journal.read_text())
                self.assertEqual(record["backup"]["status"], "not_configured")
                with self.assertRaises(common.DeploymentError) as error:
                    update.ensure_no_incomplete_update()
                self.assertEqual(error.exception.code, 8)
                with patch.object(update, "current_channel", return_value="dev"), \
                     patch.object(update, "current_sha", return_value="b" * 40), \
                     patch.object(update, "remote_sha") as remote:
                    self.assertEqual(update.main(["--check"]), 8)
                    remote.assert_not_called()
                update.write_update_journal(
                    channel="dev", installed="a" * 40, target="b" * 40,
                    backup={"status": "failed_and_overridden"}, stage="migration",
                )
                self.assertEqual(json.loads(journal.read_text())["backup"]["status"],
                                 "failed_and_overridden")
                update.clear_update_journal()

    def test_first_upgrade_from_legacy_image_without_rules(self):
        with patch.object(update, "_backup_command", side_effect=common.DeploymentError("unknown CLI", 7)), \
             patch.object(update, "compose", return_value="") as compose:
            self.assertEqual(update.detect_backup()["status"], "not_configured")
            self.assertEqual(compose.call_count, 1)

    def test_legacy_image_with_enabled_rule_is_not_skipped(self):
        with patch.object(update, "_backup_command", side_effect=common.DeploymentError("unknown CLI", 7)), \
             patch.object(update, "compose", side_effect=["backup_rules", "1"]):
            with self.assertRaises(common.DeploymentError):
                update.detect_backup()

    def test_preupdate_cli_fail_closed_on_docker_errors(self):
        with patch.object(update, "compose", side_effect=common.DeploymentError("docker down", 3)):
            with self.assertRaises(common.DeploymentError) as error:
                update.detect_backup()
        self.assertEqual(error.exception.code, 7)

    def test_no_backup_update_writes_journal_and_migrates(self):
        calls = []
        def git(*args):
            if args[:2] == ("rev-parse", "refs/remotes/origin/dev"):
                return "b" * 40
            return ""
        def compose(*args, **kwargs):
            if "alembic" in args:
                return "0017_backup_rule_management"
            return ""
        with patch.object(update, "exclusive_lock", return_value=nullcontext()), \
             patch.object(update, "preflight", return_value=sample_env()), \
             patch.object(update, "current_sha", return_value="a" * 40), \
             patch.object(update, "current_channel", return_value="dev"), \
             patch.object(update, "git", side_effect=git), \
             patch.object(update, "validate_target", return_value=[]), \
             patch.object(update, "show_plan"), \
             patch.object(update, "select_backup_for_update", return_value={"status": "not_configured"}), \
             patch.object(update, "write_update_journal", side_effect=lambda **kw: calls.append(kw)), \
             patch.object(update, "clear_update_journal"), \
             patch.object(update, "parse_env", return_value=sample_env()), \
             patch.object(update, "validate_config"), \
             patch.object(update, "migrate_config"), \
             patch.object(update, "compose", side_effect=compose), \
             patch.object(update, "capture_migration_integrity", return_value={
                 "format": "opensigweave-migration-integrity-v1",
                 "source_revision": "0017_backup_rule_management",
                 "target_revision": "0023_mail_failure_policy",
                 "tables": {"domains": {"count": 1, "sha256": "a" * 64, "columns": ["id"]}},
             }), \
             patch.object(update, "verify_migration_integrity") as verified, \
             patch.multiple(update, _env_sha256=Mock(return_value="a" * 64),
                            assert_pinned_running_image=Mock(), healthcheck=Mock()):
            update.apply_update("dev", "b" * 40, yes=True,
                                approve_breaking=False, skip_start=False)
        self.assertEqual([c["stage"] for c in calls],
                         ["backup-pending", "backup-verified", "source-switch",
                          "migration", "migration-snapshot", "migration-complete"])
        self.assertEqual(calls[0]["backup"]["status"], "pending")
        self.assertTrue(all(c["backup"]["status"] == "not_configured" for c in calls[1:]))
        self.assertIn("migration_integrity", calls[4])
        verified.assert_called_once_with(calls[4]["migration_integrity"])

    def test_failure_before_backup_never_changes_git_or_volumes(self):
        with patch.object(update, "exclusive_lock", return_value=nullcontext()), \
             patch.object(update, "preflight", side_effect=common.DeploymentError("database down", 6)), \
             patch.object(update, "git") as git, patch.object(update, "compose") as compose:
            with self.assertRaises(common.DeploymentError):
                update.apply_update("dev", "b" * 40, yes=True,
                                    approve_breaking=False, skip_start=False)
            git.assert_not_called()
            compose.assert_not_called()

    def test_no_update_never_attempts_backup(self):
        # The test must not depend on the CI checkout branch: the same
        # deployment suite runs on dev, beta and main. An unchanged beta
        # installation is current only when its running image is current.
        for channel in ("dev", "beta"):
            with self.subTest(channel=channel), \
                 patch.object(update, "exclusive_lock", return_value=nullcontext()), \
                 patch.object(update, "preflight", return_value={}), \
                 patch.object(update, "current_sha", return_value="a" * 40), \
                 patch.object(update, "current_channel", return_value=channel), \
                 patch.object(update, "beta_image_current", return_value=True) as image_current, \
                 patch.object(update, "select_backup_for_update") as backup, \
                 patch.object(update, "git") as git:
                update.apply_update(channel, "a" * 40, yes=True,
                                    approve_breaking=False, skip_start=False)
                backup.assert_not_called()
                git.assert_not_called()
                if channel == "beta":
                    image_current.assert_called_once_with("a" * 40)
                else:
                    image_current.assert_not_called()

    def test_migration_failure_disallows_unsafe_rollback(self):
        self.assertIn("No verified recovery point", update.recovery_guidance(
            {"status": "failed_and_overridden"}
        ))
        self.assertIn("fresh-target restore", update.recovery_guidance(
            {"status": "verified", "file_key": "real.age", "location_name": "local"}
        ))

    def test_stable_tag_key_orders_security_and_patch_versions_numerically(self):
        self.assertLess(update.stable_tag_key("2026.11"), update.stable_tag_key("2026.11-sec1"))
        self.assertLess(update.stable_tag_key("2026.11-sec1"), update.stable_tag_key("2026.11-sec2"))
        self.assertLess(update.stable_tag_key("2026.11-sec2"), update.stable_tag_key("2026.11-sec10"))
        self.assertLess(update.stable_tag_key("2026.11.2"), update.stable_tag_key("2026.11.10"))
        for bad in ("2026.11-sec0", "2026.11-beta", "2026.11-rehearsal1"):
            with self.subTest(bad=bad), self.assertRaises(common.DeploymentError):
                update.stable_tag_key(bad)


if __name__ == "__main__":
    unittest.main()
