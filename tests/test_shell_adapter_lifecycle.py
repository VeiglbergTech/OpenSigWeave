"""Shell entry point and real local transactions with mocked Engine/Docker.

No mailserver, live credentials, SMTP delivery or Rspamd acceptance is implied.
"""
import contextlib
import copy
import base64
import errno
import io
import json
import secrets
import os
from pathlib import Path
import stat
import subprocess
import struct
import tempfile
import time
import types
import unittest
from unittest.mock import patch

from core import adapter_manifest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "adapters/mailcow/osw-adapter.sh"


def load_shell():
    text = SCRIPT.read_text()
    body = text.split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0]
    module = types.ModuleType("shell_lifecycle_test")
    exec(compile(body, str(SCRIPT), "exec"), module.__dict__)
    return module


class ShellLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.s = load_shell()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = folder / "mailcow"
        rspamd = self.root / "data/conf/rspamd"
        rspamd.mkdir(parents=True)
        (rspamd / "rspamd.conf.local").write_bytes(b"# unrelated setting\n")
        (self.root / "docker-compose.yml").write_text("services: {}\n")
        (self.root / "mailcow.conf").write_text("MAILCOW_HOSTNAME=example.test\n")
        # Unprivileged CI uses a private fixture below /tmp. Do not change
        # production root checks or allow a configurable ownership bypass.
        def fixture_directory(path):
            self.s.require(path == folder or folder in path.parents, "Fixture escaped")
            for directory in (path, *path.parents):
                if directory == folder.parent:
                    break
                info = directory.lstat()
                self.s.require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                               and not info.st_mode & 0o022, "Unsafe fixture directory")
        stack.enter_context(patch.object(self.s, "trusted_directory", fixture_directory))
        stack.enter_context(patch.object(self.s, "OWNER", os.getuid()))
        stack.enter_context(patch.object(self.s.os, "geteuid", return_value=0))
        self.real_legacy_present = self.s.legacy_present
        stack.enter_context(patch.object(self.s, "legacy_present", return_value=False))
        self.real_config = self.s.Lifecycle.config
        self.real_verify_live = self.s.Lifecycle.verify_live
        self.real_activate = self.s.Lifecycle.activate
        self.real_delta = self.s.Lifecycle.validate_override_delta
        self.real_worker_identity = self.s.worker_identity
        self.activate = stack.enter_context(patch.object(self.s.Lifecycle, "activate"))
        self.delta = stack.enter_context(patch.object(self.s.Lifecycle, "validate_override_delta"))
        stack.enter_context(patch.object(self.s.Lifecycle, "config", return_value="mailcow"))
        stack.enter_context(patch.object(self.s.Lifecycle, "verify_live"))
        stack.enter_context(patch.object(self.s, "preflight"))
        self.worker = {"worker_uid": os.getuid(), "worker_gid": os.getgid(), "rspamd_version": "4.2.3"}
        stack.enter_context(patch.object(self.s, "worker_identity", return_value=self.worker))
        self.reports = stack.enter_context(patch.object(self.s, "post_report"))
        self.life = self.s.Lifecycle(self.root)
        self.life.worker = self.worker
        self.key = secrets.token_hex(32)
        self.engine = "https://engine.example.test/api/v1/engine/signatures/"
        self.assets = {path: (path.encode() + b"\n") for path in self.s.FILES}
        self.assets[self.s.SCRIPT] = SCRIPT.read_bytes()
        self.manifest = self.make_manifest("a" * 40)
        self.settings = self.make_settings("enabled")
        self.policy = {"format": "opensigweave-domain-policy-v2", "generated_at": int(time.time()),
                       "domains": {"example.test": True}}
        self.policy["policy_version"] = self.s.sha(self.s.canonical(self.policy["domains"]))
        self.fetch = stack.enter_context(patch.object(self.s, "fetch", side_effect=self.response))
        self.root_script = self.root / "osw-adapter.sh"
        self.root_script.write_bytes(self.assets[self.s.SCRIPT])
        self.root_script.chmod(0o700)

    def test_candidate_compose_failure_reports_stage_status_and_redacts_output(self):
        candidate_secret = b"ENGINE_API_KEY=synthetic-compose-secret"
        baseline = self.s.canonical({"services": {"rspamd-mailcow": {"image": "rspamd"}}})
        calls = []

        def fake_run(command, **kwargs):
            calls.append((command, kwargs))
            if any(".osw-compose-" in item for item in command):
                return subprocess.CompletedProcess(command, 23, candidate_secret, candidate_secret)
            return subprocess.CompletedProcess(command, 0, baseline, b"")

        proposed = self.life.combined_override(b"# administrator mailcow override\n")
        with patch.object(self.s, "COMPOSE_OPERATION", "install"), \
             patch.object(self.s.subprocess, "run", side_effect=fake_run):
            with self.assertRaises(self.s.Refused) as raised:
                self.real_delta(self.life,
                    b"# administrator mailcow override\n", proposed, False, True,
                )

        message = str(raised.exception)
        self.assertIn("OSW-ADP-032", message)
        self.assertIn("operation=install", message)
        self.assertIn("stage=generated_override_candidate_config", message)
        self.assertIn("reason=compose_exit_status", message)
        self.assertIn("exit_status=23", message)
        self.assertNotIn(candidate_secret.decode(), message)
        self.assertEqual(self.s.COMPOSE_STAGE, "compose_command")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[-1][1]["env"], {"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"})
        self.assertEqual(calls[-1][1]["cwd"], self.root)

    def test_temporary_rspamd_container_failure_has_distinct_stage(self):
        secret_output = b"resolved environment: ENGINE_API_KEY=synthetic-secret"
        command = ["docker", "--host", "unix:///var/run/docker.sock", "compose", "run"]

        with patch.object(self.s, "COMPOSE_OPERATION", "install"), \
             patch.object(self.s.subprocess, "run", return_value=subprocess.CompletedProcess(
                 command, 17, secret_output, secret_output)):
            with self.assertRaises(self.s.Refused) as raised:
                self.real_activate(self.life, True)

        message = str(raised.exception)
        self.assertIn("OSW-ADP-032", message)
        self.assertIn("operation=install", message)
        self.assertIn("stage=temporary_rspamd_configtest", message)
        self.assertIn("exit_status=17", message)
        self.assertNotIn(secret_output.decode(), message)
        self.assertEqual(self.s.COMPOSE_STAGE, "compose_command")

    def test_temporary_rspamd_failure_classifies_guarded_initialization_without_output(self):
        secret = "engine-key-fixture-" + secrets.token_urlsafe(32)
        secret_output = (b"OSW_RSPAMD_INIT_FAILURE reason=cjson_library_missing\n"
                         + f"ENGINE_API_KEY={secret} ".encode() + b"x" * (128 * 1024))
        command = ["docker", "--host", "unix:///var/run/docker.sock", "compose", "run"]

        with patch.object(self.s, "COMPOSE_OPERATION", "install"), \
             patch.object(self.s.subprocess, "run", return_value=subprocess.CompletedProcess(
                 command, 1, b"", secret_output)):
            with self.assertRaises(self.s.Refused) as raised:
                self.real_activate(self.life, True)

        message = str(raised.exception)
        self.assertIn("reason=compose_exit_status", message)
        self.assertIn("diagnostic=rspamd_init_cjson_library_missing", message)
        self.assertNotIn("ENGINE_API_KEY", message)
        self.assertNotIn(secret, message)
        self.assertLess(len(message), 512)

    def test_temporary_rspamd_failure_distinguishes_configtest_failure(self):
        secret = "rspamd-value-fixture-" + secrets.token_urlsafe(32)
        secret_output = (b"OSW_RSPAMD_CONFIGTEST_STARTED\n"
                         + f'configuration error near "{secret}"\n'.encode())
        command = ["docker", "--host", "unix:///var/run/docker.sock", "compose", "run"]

        with patch.object(self.s, "COMPOSE_OPERATION", "install"), \
             patch.object(self.s.subprocess, "run", return_value=subprocess.CompletedProcess(
                 command, 1, secret_output, b"")):
            with self.assertRaises(self.s.Refused) as raised:
                self.real_activate(self.life, True)

        message = str(raised.exception)
        self.assertIn("diagnostic=rspamd_configtest_failed", message)
        self.assertNotIn(secret, message)

    def test_temporary_rspamd_failure_without_wrapper_marker_is_container_initialization(self):
        secret = "engine-key-fixture-" + secrets.token_urlsafe(32)
        secret_output = f"compose could not start service with ENGINE_API_KEY={secret}".encode()
        command = ["docker", "--host", "unix:///var/run/docker.sock", "compose", "run"]

        with patch.object(self.s, "COMPOSE_OPERATION", "install"), \
             patch.object(self.s.subprocess, "run", return_value=subprocess.CompletedProcess(
                 command, 125, b"", secret_output)):
            with self.assertRaises(self.s.Refused) as raised:
                self.real_activate(self.life, True)

        message = str(raised.exception)
        self.assertIn("diagnostic=temporary_container_initialization_failed", message)
        self.assertNotIn("ENGINE_API_KEY", message)
        self.assertNotIn(secret, message)

    def test_local_compose_debug_reports_bounded_redacted_stderr_and_exact_arguments(self):
        secret = "engine-key-fixture-" + secrets.token_urlsafe(32)
        stderr = (b"unable to create task for rspamd-mailcow: permission denied\n"
                  b"rspamadm configtest: cannot read /etc/rspamd/local.d/opensigweave.conf\n"
                  b"smtp_pass='short-secret-fixture'\n"
                  + f"ENGINE_API_KEY={secret}\n".encode() + b"detail=" + b"x" * (32 * 1024))
        command = ["docker", "--host", "unix:///var/run/docker.sock", "compose", "run"]
        self.s.COMPOSE_DEBUG_FAILURES.clear()
        self.s.COMPOSE_DEBUG = True
        self.s.COMPOSE_DEBUG_REVISION = "a" * 40
        effective = {"name": "mailcow", "services": {"rspamd-mailcow": {
            "volumes": self.s.strict_json(self.life.override())["services"]["rspamd-mailcow"]["volumes"]}}}
        config_command = ["docker", "--host", "unix:///var/run/docker.sock", "compose", "config", "--format", "json"]

        with patch.object(self.s.subprocess, "run", return_value=subprocess.CompletedProcess(
                config_command, 0, json.dumps(effective).encode(), b"")):
            self.assertEqual(self.real_config(self.life, True), "mailcow")
        with patch.object(self.s, "COMPOSE_OPERATION", "install"), \
             patch.object(self.s.subprocess, "run", return_value=subprocess.CompletedProcess(
                 command, 1, b"ignored stdout", stderr)):
            with self.assertRaises(self.s.Refused) as raised:
                self.s.compose_at(self.root, "temporary_rspamd_configtest", "run", "--rm", "--no-deps",
                                  "--entrypoint", "/bin/sh", "rspamd-mailcow", "-ec",
                                  self.s.TEMP_RSPAMD_CONFIGTEST_SCRIPT)

        report = self.s._compose_debug_output()
        self.assertIn("adapter_revision=" + "a" * 40, report)
        self.assertIn("stage=temporary_rspamd_configtest", report)
        self.assertIn("exit_status=1", report)
        self.assertIn("process_environment_keys=[HOME,LANG,PATH]", report)
        self.assertIn("timeout_seconds=45", report)
        self.assertIn('"-ec"', report)
        self.assertRegex(report, r"<inline-script bytes=[0-9]+ sha256=[0-9a-f]{64}>")
        self.assertIn('"target":"/etc/opensigweave-policy"', report)
        self.assertIn("unable to create task for rspamd-mailcow", report)
        self.assertIn("cannot read /etc/rspamd/local.d/opensigweave.conf", report)
        self.assertIn("ENGINE_API_KEY=<redacted>", report)
        self.assertIn("smtp_pass=<redacted>", report)
        self.assertNotIn("short-secret-fixture", report)
        self.assertNotIn(secret, report)
        self.assertNotIn("ignored stdout", report)
        self.assertNotIn("exec rspamadm configtest", report)
        self.assertIn("<stderr truncated>", report)
        self.assertLess(len(report), 8192)
        self.assertIn("OSW-ADP-032", str(raised.exception))

    def test_compose_debug_is_explicit_and_disabled_by_default(self):
        _, default_args = self.s.parse(["install"])
        _, debug_args = self.s.parse(["install", "--debug-compose"])
        self.assertFalse(default_args.debug_compose)
        self.assertTrue(debug_args.debug_compose)

    def test_temporary_rspamd_configtest_initializes_image_local_lua_dependency(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, b"syntax OK\n", b"")

        with patch.object(self.s, "COMPOSE_OPERATION", "install"), \
             patch.object(self.s.subprocess, "run", side_effect=fake_run):
            self.real_activate(self.life, True)

        self.assertTrue(calls)
        temporary = calls[0]
        self.assertIn("--entrypoint", temporary)
        self.assertIn("/bin/sh", temporary)
        command_text = " ".join(temporary)
        self.assertIn("liblua5.1-cjson.so.0.0.0", command_text)
        self.assertIn("/usr/lib/rspamd/cjson.so", command_text)
        self.assertIn("/proc/self/mountinfo", command_text)
        self.assertIn("OSW_RSPAMD_INIT_FAILURE", command_text)
        self.assertIn("OSW_RSPAMD_CONFIGTEST_STARTED", command_text)
        self.assertIn("exec rspamadm configtest", command_text)
        self.assertNotIn("/etc/rspamd", command_text)

    def test_migration_journal_preserves_safe_compose_context(self):
        failure = self.s.Refused(
            "OSW-ADP-032 operation=install stage=temporary_rspamd_configtest "
            "reason=compose_exit_status exit_status=17 diagnostic=rspamd_configtest_failed "
            "action=inspect_compose_and_rspamd_state_read_only"
        )
        record = self.s._migration_failure_record(failure)
        self.assertEqual(record["code"], "OSW-ADP-032")
        self.assertEqual(record["operation"], "install")
        self.assertEqual(record["stage"], "temporary_rspamd_configtest")
        self.assertEqual(record["exit_status"], "17")
        self.assertEqual(record["diagnostic"], "rspamd_configtest_failed")

    def make_manifest(self, revision):
        identity = [{"path": asset, "size": len(self.assets[logical]),
                     "sha256": self.s.sha(self.assets[logical])}
                    for logical, asset in zip(self.s.FILES, self.s.ASSETS)]
        return {"schema_version": 1, "repository": self.s.REPOSITORY, "adapter_type": "mailcow_rspamd",
                "engine_version": "2026.12-beta", "channel": "beta", "source_commit": revision,
                "content_sha256": self.s.sha(self.s.canonical(identity)), "engine_api": "v1", "policy_write": "v2",
                "installable": True, "files": [dict(row, url=f"https://raw.githubusercontent.com/{self.s.REPOSITORY}/{revision}/{row['path']}")
                                               for row in identity]}

    def make_settings(self, failure):
        settings = {"mailcow_root": str(self.root), "engine_url": self.engine, "failure_policy": failure,
                    "policy_sync_interval_seconds": 30}
        return {"schema_version": 1, "adapter_type": "mailcow_rspamd", "settings": settings,
                "config_revision": self.s.sha(self.s.canonical(settings))}

    def response(self, url, limit, key=None):
        if url.startswith("https://raw.githubusercontent.com/"):
            self.assertIsNone(key, "Engine credential must not reach GitHub")
            path = next(row["path"] for row in self.manifest["files"] if row["url"] == url)
            return self.assets[self.s.ASSET_TO_FILE[path]]
        self.assertEqual(key, self.key)
        if url.endswith("/adapter-manifest"):
            return self.s.canonical(self.manifest)
        if url.endswith("/compatibility"):
            return self.s.canonical({k: self.manifest[k] for k in ("schema_version", "engine_version", "source_commit", "engine_api", "policy_write")})
        if url.endswith("/adapter-config"):
            return self.s.canonical(self.settings)
        if url.endswith("/domain-policy"):
            return self.s.canonical(self.policy)
        self.fail("Unexpected URL")

    def run_action(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            result = self.s.main(str(self.root_script), list(args))
        self.assertEqual(result, 0)
        self.assertNotIn(self.key, output.getvalue())
        return output.getvalue()

    def install(self, debug=False):
        # Feed the exact bootstrap FD without including credentials in argv.
        real_fdopen = self.s.os.fdopen
        def fdopen(fd, *args, **kwargs):
            if fd == 3 and kwargs.get("closefd") is False:
                return io.BytesIO((self.key + "\n").encode())
            return real_fdopen(fd, *args, **kwargs)
        with patch.object(self.s.os, "fdopen", side_effect=fdopen), patch.object(self.s.os, "isatty", return_value=False):
            args = ["install", "--engine-url", self.engine, "--key-stdin", "--commit", self.manifest["source_commit"],
                    "--channel", "beta", "--engine-version", "2026.12-beta", "--script-sha256", self.manifest["files"][-1]["sha256"]]
            if debug:
                args.append("--debug-compose")
            return self.run_action(*args)

    def _install_with_docker_plugin_mountpoint(self, *, content=b"", mode=0o644, symlink=False):
        self.install()
        plugin_dir = self.root / "data/conf/rspamd/plugins.d"
        plugin_dir.mkdir(parents=True, exist_ok=True)
        placeholder = plugin_dir / "opensigweave.lua"
        if symlink:
            placeholder.symlink_to(self.root_script)
        else:
            placeholder.write_bytes(content)
            placeholder.chmod(mode)
        return placeholder

    def _docker_mountpoint_patches(self, *, compose_parent=True, live_parent=True,
                                   compose_source=None, live_source=None,
                                   compose_read_only=True, live_rw=None, duplicate_compose=False,
                                   runtime_state=None, backup=None):
        runtime_state = runtime_state if runtime_state is not None else {"qualified": True}
        plugin_dir = self.root / "data/conf/rspamd/plugins.d"
        parent_target = "/etc/rspamd/plugins.d"
        layout = copy.deepcopy(self.life.override_layouts()[0])
        compose_mounts = list(layout.values())
        if compose_parent:
            parent = {"type": "bind", "source": str(plugin_dir) if compose_source is None else str(compose_source),
                      "target": parent_target, "read_only": compose_read_only}
            compose_mounts.append(parent)
            if duplicate_compose:
                compose_mounts.append(copy.deepcopy(parent))
        effective = {"name": "mailcow", "services": {"rspamd-mailcow": {"volumes": compose_mounts}}}
        live_mounts = [{"Type": "bind", "Source": mount["source"], "Destination": mount["target"],
                        "RW": not mount["read_only"]} for mount in layout.values()]
        if live_parent:
            live_mounts.append({"Type": "bind",
                                "Source": str(plugin_dir) if live_source is None else str(live_source),
                                "Destination": parent_target,
                                "RW": (not compose_read_only) if live_rw is None else live_rw})
        row = {"State": {"Running": True, "StartedAt": "2026-01-01T00:00:00Z"},
               "Config": {"Labels": {"com.docker.compose.project": "mailcow",
                                     "com.docker.compose.service": "rspamd-mailcow"}},
               "HostConfig": {"Privileged": False}, "Mounts": live_mounts}

        if backup:
            # Mailcow c9084e02 has 14 Rspamd binds. The backup is a separate service.
            for name in ("custom", "override.d", "local.d", "lua", "rspamd.conf.local",
                         "rspamd.conf.override", "hooks"):
                source = self.root / ("data/hooks/rspamd" if name == "hooks" else "data/conf/rspamd/" + name)
                target = "/hooks" if name == "hooks" else "/etc/rspamd/" + name
                compose_mounts.append({"type": "bind", "source": str(source), "target": target,
                                       "read_only": name == "lua"})
                live_mounts.append({"Type": "bind", "Source": str(source), "Destination": target,
                                    "RW": name != "lua"})
            effective["services"]["restic-mailcow"] = backup[0]
            effective["volumes"] = backup[2]

        def write_accepted_heartbeat():
            state = self.life.state()
            manifest, settings = self.life.load("active")
            marker = {"schema": 1, "event": "heartbeat", "installation_id": state["installation_id"],
                      "source_commit": manifest["source_commit"], "content_sha256": manifest["content_sha256"],
                      "applied_config_revision": settings["config_revision"], "observed_at": int(time.time() * 1000)}
            self.life.runtime_heartbeat.write_bytes(self.s.canonical(marker))
            self.life.runtime_heartbeat.chmod(0o600)
            os.chown(self.life.runtime_heartbeat, self.s.host_worker_uid(self.life.worker),
                     self.s.host_worker_gid(self.life.worker))

        def compose_at(root, operation, *args):
            if args and args[0] == "config":
                return self.s.canonical(effective)
            if backup and args == ("ps", "-q", "restic-mailcow"):
                return b"abcdef012345\n"
            if args and args[0] == "ps":
                return b"0123456789ab\n"
            if args[-2:] == ("sha256sum", "/etc/rspamd/rspamd.conf.local"):
                digest = runtime_state.get("reference_sha", self.s.sha(self.life.read("reference")))
                return (digest + "  /etc/rspamd/rspamd.conf.local\n").encode()
            if args[-2:] == ("rspamadm", "configtest"):
                return b"config ok\n"
            if args[-2:] == ("configdump", "-m"):
                if runtime_state["qualified"]:
                    write_accepted_heartbeat()
                    return b"Modules enabled: opensigweave, other\nModules disabled (failed): \n"
                return b"Modules enabled: other\nModules disabled (failed): opensigweave\n"
            return b""

        def inspect(command, **kwargs):
            if backup and command[-1] == "abcdef012345":
                return subprocess.CompletedProcess(command, 0, self.s.canonical([backup[1]]), b"")
            if command[3] == "logs":
                heartbeat = (b"OpenSigWeave: managed controller heartbeat accepted\n"
                             if runtime_state["qualified"] else b"")
                return subprocess.CompletedProcess(command, 0, heartbeat, b"")
            return subprocess.CompletedProcess(command, 0, self.s.canonical([row]), b"")

        return (patch.object(self.s, "compose_at", side_effect=compose_at),
                patch.object(self.s.subprocess, "run", side_effect=inspect))

    def test_rspamd_versions_are_qualified_by_runtime_capabilities(self):
        self.assertEqual(self.s.rspamd_version_from_output(
            "Rspamd daemon version 4.2.3\n"), "4.2.3")
        self.assertEqual(self.s.rspamd_version_from_output(
            "Rspamd daemon version 4.3.2-dev\n"), "4.3.2-dev")
        self.assertEqual(self.s.rspamd_version_from_output(
            "Rspamd daemon version 6.1.0-rc.3\n"), "6.1.0-rc.3")
        for malformed in ("Rspamd daemon version 4.3.x-dev\n",
                          "Rspamd daemon version 4.3.2-dev extra\n",
                          "Rspamd version unavailable\n"):
            self.assertIsNone(self.s.rspamd_version_from_output(malformed))
        with patch.object(self.s, "compose_at", return_value=b"Rspamd daemon version 4.3.x-dev\n"), \
             self.assertRaisesRegex(self.s.Refused, "OSW-ADP-030"):
            self.real_worker_identity(self.root)

        calls = []
        def healthy(root, *args):
            calls.append(args)
            if args[-2:] == ("configdump", "-m"):
                return b"Modules enabled: opensigweave, other\nModules disabled (failed): \n"
            return b"config ok\n"

        for version in ("4.2.3", "4.3.2-dev", "5.0.0"):
            with self.subTest(version=version):
                self.life.worker = {"rspamd_version": version}
                self.life._warned_rspamd_version = False
                calls.clear()
                warning = io.StringIO()
                with patch.object(self.s, "compose", side_effect=healthy), \
                     contextlib.redirect_stderr(warning):
                    self.life.qualify_rspamd_runtime(True)
                self.assertEqual(len(calls), 2)
                self.assertEqual("configtest", calls[0][-1])
                self.assertEqual(calls[1][-2:], ("configdump", "-m"))
                self.assertEqual(warning.getvalue(), "")

        self.install()
        layout = self.life.override_layouts()[0]
        row = {"State": {"Running": True, "StartedAt": "2026-01-01T00:00:00Z"},
               "HostConfig": {"Privileged": False},
               "Config": {"Labels": {"com.docker.compose.project": "mailcow",
                                       "com.docker.compose.service": "rspamd-mailcow"}},
               "Mounts": [{"Type": "bind", "Source": mount["source"],
                           "Destination": mount["target"], "RW": not mount["read_only"]}
                          for mount in layout.values()]}
        def healthy_live_compose(root, stage, *args):
            if args and args[0] == "ps":
                return b"0123456789ab\n"
            if args[-2:] == ("configdump", "-m"):
                return b"Modules enabled: opensigweave, other\nModules disabled (failed): \n"
            return b"config ok\n"
        def healthy_docker(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, self.s.canonical([row]), b"")
        for version in ("4.3.2-dev", "5.0.0"):
            self.life.worker = {**self.worker, "rspamd_version": version}
            self.life._warned_rspamd_version = False
            manifest, settings = self.life.load("active")
            marker = {"schema": 1, "event": "heartbeat", "installation_id": self.life.state()["installation_id"],
                      "source_commit": manifest["source_commit"], "content_sha256": manifest["content_sha256"],
                      "applied_config_revision": settings["config_revision"], "observed_at": int(time.time() * 1000)}
            self.life.runtime_heartbeat.write_bytes(self.s.canonical(marker))
            self.life.runtime_heartbeat.chmod(0o600)
            warning = io.StringIO()
            with patch.object(self.s, "compose_at", side_effect=healthy_live_compose), \
                 patch.object(self.s, "compose", side_effect=healthy), \
                 patch.object(self.s.subprocess, "run", side_effect=healthy_docker), \
                 contextlib.redirect_stderr(warning):
                self.real_verify_live(self.life, "mailcow", True)
            self.assertIn("unreviewed Rspamd version", warning.getvalue())

        failures = (
            (lambda root, *args: (_ for _ in ()).throw(self.s.Refused("OSW-ADP-032 stage=configtest"))
             if args[-1] == "configtest" else b"Modules enabled: opensigweave\nModules disabled (failed): \n", "OSW-ADP-032"),
            (lambda root, *args: (b"config ok\n" if args[-1] == "configtest"
                                  else b"Modules enabled: other\nModules disabled (failed): opensigweave\n"), "OSW-ADP-030"),
            (lambda root, *args: (b"config ok\n" if args[-1] == "configtest"
                                  else b"unparseable module inventory\n"), "OSW-ADP-030"),
        )
        for incompatible, expected_code in failures:
            self.life.worker = {"rspamd_version": "4.3.2-dev"}
            warning = io.StringIO()
            with patch.object(self.s, "compose", side_effect=incompatible), \
                 contextlib.redirect_stderr(warning), self.assertRaises(self.s.Refused) as raised:
                self.life.qualify_rspamd_runtime(True)
            self.assertIn(expected_code, str(raised.exception))
            self.assertEqual(warning.getvalue(), "")

    @staticmethod
    def _host_metadata(path):
        info = path.lstat()
        attributes = {}
        try:
            for name in os.listxattr(path, follow_symlinks=False):
                attributes[name] = os.getxattr(path, name, follow_symlinks=False)
        except (AttributeError, OSError):
            pass
        return ((info.st_mode, info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns),
                attributes)

    def test_fresh_install_docker_mountpoint_status_verify_update_repair(self):
        placeholder = self._install_with_docker_plugin_mountpoint()
        self.assertTrue(self.real_legacy_present(self.root, self.life.store, managed=True))
        before_placeholder = self._host_metadata(placeholder)
        before_directory = self._host_metadata(placeholder.parent)
        original_credentials = self.life.read("credentials")
        original_reference = self.life.read("reference")
        compose_patch, inspect_patch = self._docker_mountpoint_patches()

        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), \
             compose_patch, inspect_patch:
            self.assertEqual(self.s.lifecycle_legacy_artifacts(self.life, managed=True), [])
            status = self.run_action("status")
            self.assertIn('"installation_state": "installed"', status)
            self.run_action("verify")
            self.run_action("update")
            self.run_action("repair")

        self.assertEqual(self.life.read("credentials"), original_credentials)
        self.assertEqual(self.life.read("reference"), original_reference)
        self.assertTrue(self.life.state()["active"])
        self.assertEqual(self._host_metadata(placeholder), before_placeholder)
        self.assertEqual(self._host_metadata(placeholder.parent), before_directory)

    def _mailcow_backup(self):
        image = "ghcr.io/mailcow/restic:nightly-09112026"
        rows = (("vmail-vol-1", "/var/vmail", True), ("vmail-index-vol-1", "/var/vmail_index", True),
                ("crypt-vol-1", "/mail_crypt", True), ("redis-vol-1", "/redis", True),
                ("rspamd-vol-1", "/rspamd", True), ("sogo-userdata-backup-vol-1", "/sogo_backup", True),
                ("mysql-socket-vol-1", "/var/run/mysqld", True), ("restic-vol-1", "/cache", False),
                ("restic-restore-vol-1", "/restore", False), ("restic-repo-vol-1", "/repository", False))
        definitions = {source: {"name": "mailcow_" + source} for source, _, _ in rows}
        volumes = [{"type": "volume", "source": source, "target": target, "read_only": read_only}
                   for source, target, read_only in rows]
        volumes.append({"type": "bind", "source": str(self.root), "target": "/mailcow/install",
                        "read_only": True})
        live_mounts = [{"Type": "volume", "Name": definitions[source]["name"], "Driver": "local",
                        "Source": "/var/lib/docker/volumes/" + definitions[source]["name"] + "/_data",
                        "Destination": target, "RW": not read_only}
                       for source, target, read_only in rows]
        live_mounts.append({"Type": "bind", "Source": str(self.root), "Destination": "/mailcow/install",
                            "RW": False})
        spec = {"image": image, "volumes": volumes, "cap_drop": ["ALL"],
                "cap_add": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID"],
                "security_opt": ["label=disable", "no-new-privileges:true"]}
        live = {"State": {"Running": True}, "HostConfig": {"Privileged": False,
                                                               "CapAdd": ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID"],
                                                               "CapDrop": ["ALL"],
                                                               "SecurityOpt": ["label=disable", "no-new-privileges:true"]},
                "Image": "sha256:16db931d7597fbc46afe824941f282657d2d6d74d62faf82eca3b95c3e3bc78c",
                "Config": {"Image": image, "Entrypoint": ["/sbin/tini", "--"],
                           "Cmd": ["/usr/bin/python3", "-u", "/usr/local/bin/restic_runner.py"],
                           "Labels": {"com.docker.compose.project": "mailcow",
                                      "com.docker.compose.service": "restic-mailcow"}},
                "Mounts": live_mounts}
        return spec, live, definitions

    def test_update_with_mailcow_restic_and_masked_plugin_acl(self):
        self.worker["rspamd_version"] = "4.3.2-dev"
        active = "5a6d5b189870367594e970a7490cc56e8824ebc9"
        self.manifest = self.make_manifest(active)
        placeholder = self._install_with_docker_plugin_mountpoint()
        entries = ((1, 6, -1), (2, 7, os.getuid()), (4, 5, -1), (16, 4, -1), (32, 4, -1))
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHi", *entry) for entry in entries)
        os.setxattr(placeholder, "system.posix_acl_access", acl)
        before = self._host_metadata(placeholder)
        self.assertEqual(stat.S_IMODE(placeholder.stat().st_mode), 0o644)
        self.assertEqual(self.life.state()["schema"], 2)
        self.manifest = self.make_manifest("930ddc0b65325174db59ca203e9ef3b7248eb82a")
        compose, inspect = self._docker_mountpoint_patches(compose_read_only=False, backup=self._mailcow_backup())
        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), compose, inspect:
            with self.assertRaisesRegex(self.s.Refused, "Restic.*administrator"):
                self.run_action("update")
            self.run_action("update", "--trust-mailcow-restic")
            with self.assertRaisesRegex(self.s.Refused, "Restic.*administrator"):
                self.run_action("update")
            self.assertEqual(self.life.load("active")[0]["source_commit"], active)
            self.assets[self.s.FILES[1]] = b"updated fixture"
            self.manifest = self.make_manifest("b" * 40)
            self.run_action("update", "--trust-mailcow-restic")
            self.run_action("update", "--trust-mailcow-restic")
            self.run_action("sync", "--trust-mailcow-restic")
            self.run_action("repair", "--trust-mailcow-restic")
            self.run_action("verify", "--trust-mailcow-restic")
            self.run_action("rollback", "--trust-mailcow-restic")
            self.assertEqual(self.life.load("active")[0]["source_commit"], active)
        self.assertEqual(self._host_metadata(placeholder), before)

    def test_stock_reference_reset_requalifies_same_content_and_rolls_back_failure(self):
        # Run with real 101:102 under root. Unprivileged runners map those
        # container IDs to their own host UID and GID.
        uid, gid = (101, 102) if os.getuid() == 0 else (os.getuid(), os.getgid())
        self.worker.update(worker_uid=101, worker_gid=102, host_worker_uid=uid, host_worker_gid=gid)
        placeholder = self._install_with_docker_plugin_mountpoint()
        reference = self.life.paths["reference"]
        stock = b"# rspamd.conf.local\n"
        reference.write_bytes(stock)
        os.chown(reference, uid, gid)
        entries = ((1, 6, -1), (2, 7, 1000), (4, 5, -1), (16, 6, -1), (32, 4, -1))
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHi", *entry) for entry in entries)
        os.setxattr(reference, "system.posix_acl_access", acl)

        def assert_metadata():
            info = reference.lstat()
            self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink),
                             (uid, gid, 0o664, 1))
            self.assertEqual(os.getxattr(reference, "system.posix_acl_access"), acl)

        assert_metadata()
        compose, inspect = self._docker_mountpoint_patches(compose_read_only=False, backup=self._mailcow_backup())
        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), compose, inspect:
            with self.assertRaises(self.s.Refused):
                self.run_action("verify", "--trust-mailcow-restic")
            self.activate.side_effect = [self.s.Refused("candidate failed"), None]
            with self.assertRaisesRegex(self.s.Refused, "candidate failed"):
                self.run_action("update", "--trust-mailcow-restic")
            self.assertEqual(reference.read_bytes(), stock)
            assert_metadata()
            self.assertFalse(self.life.journal.exists())
            # Interrupt after writing the include. A changed ACL with the
            # same mask and mode must prevent rollback and retain the journal.
            self.activate.side_effect = self.s.Refused("interrupted")
            with patch.object(self.s.Lifecycle, "recover", side_effect=self.s.Refused("retain journal")), \
                 self.assertRaises(self.s.Refused):
                self.run_action("update", "--trust-mailcow-restic")
            journal = self.life.journal.read_bytes()
            changed = acl.replace(struct.pack("<HHi", 2, 7, 1000), struct.pack("<HHi", 2, 4, 1000))
            os.setxattr(reference, "system.posix_acl_access", changed)
            self.activate.reset_mock(side_effect=True)
            with self.assertRaisesRegex(self.s.Refused, "ACL differs"):
                self.run_action("rollback", "--trust-mailcow-restic")
            self.assertEqual(self.life.journal.read_bytes(), journal)
            self.assertEqual(os.getxattr(reference, "system.posix_acl_access"), changed)
            os.setxattr(reference, "system.posix_acl_access", acl)
            self.run_action("rollback", "--trust-mailcow-restic")
            self.assertFalse(self.life.journal.exists())
            self.assertEqual(reference.read_bytes(), stock)
            assert_metadata()
            self.activate.reset_mock()
            self.run_action("update", "--trust-mailcow-restic")
            self.activate.assert_called_once_with(True)
            self.assertEqual(reference.read_bytes(), stock + self.s.REF)
            assert_metadata()
            self.run_action("verify", "--trust-mailcow-restic")
            self.run_action("update", "--trust-mailcow-restic")
            self.activate.assert_called_once_with(True)
            self.assertEqual(placeholder.read_bytes(), b"")

    def test_stock_reference_requires_identical_live_file_and_verified_generation(self):
        self._install_with_docker_plugin_mountpoint()
        reference = self.life.paths["reference"]
        reference.write_bytes(b"# rspamd.conf.local\n")
        runtime = {"qualified": True, "reference_sha": "0" * 64}
        compose, inspect = self._docker_mountpoint_patches(backup=self._mailcow_backup(), runtime_state=runtime)
        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), compose, inspect:
            self.fetch.reset_mock()
            with self.assertRaisesRegex(self.s.Refused, "OSW-ADP-033"):
                self.run_action("update", "--trust-mailcow-restic")
            runtime.pop("reference_sha")
            self.life.paths["active/" + self.s.FILES[0]].write_bytes(b"tampered")
            with self.assertRaisesRegex(self.s.Refused, "OSW-ADP-033"):
                self.run_action("update", "--trust-mailcow-restic")
            self.fetch.assert_not_called()
            self.assertEqual(reference.read_bytes(), b"# rspamd.conf.local\n")
            self.assertFalse(self.life.journal.exists())

    def test_unverified_plugin_and_changed_reference_block_updates(self):
        placeholder = self._install_with_docker_plugin_mountpoint()
        reference = self.life.paths["reference"]
        original = reference.read_bytes()
        compose, inspect = self._docker_mountpoint_patches(compose_read_only=False)
        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), compose, inspect:
            self.fetch.reset_mock()
            for data in (b"# foreign replacement\n", original + self.s.REF, original[:-10]):
                reference.write_bytes(data)
                with self.assertRaisesRegex(self.s.Refused, "OSW-ADP-033"):
                    self.run_action("update")
                self.assertEqual(reference.read_bytes(), data)
            reference.write_bytes(original)
            os.link(placeholder, self.root / "other")
            with self.assertRaisesRegex(self.s.Refused, "OSW-ADP-033"):
                self.run_action("update")
            (self.root / "other").unlink()
            self.life.paths["state"].write_bytes(self.s.canonical(dict(self.life.state(), schema=1)))
            with self.assertRaisesRegex(self.s.Refused, "OSW-ADP-033"):
                self.run_action("update")
            self.fetch.assert_not_called()
            self.assertFalse(self.life.journal.exists())

    def test_backup_cannot_authorize_foreign_or_unverified_mounts(self):
        placeholder = self._install_with_docker_plugin_mountpoint()
        for change in (
            lambda spec, live: spec.update(image="foreign"),
            lambda spec, live: spec.update(privileged=True),
            lambda spec, live: spec.update(command=["other"]),
            lambda spec, live: spec["volumes"][0].update(read_only=False),
            lambda spec, live: spec["volumes"][0].update(source=str(self.life.store)),
            lambda spec, live: spec["volumes"][0].update(target="/other"),
            lambda spec, live: spec["volumes"].append(dict(spec["volumes"][0])),
            lambda spec, live: spec["volumes"].append({"type": "volume", "source": "foreign-volume", "target": "/unreviewed"}),
            lambda spec, live: live["HostConfig"].update(CapAdd=["SYS_ADMIN"]),
            lambda spec, live: live["HostConfig"].update(CapDrop=[]),
            lambda spec, live: live["HostConfig"].update(SecurityOpt=[]),
            lambda spec, live: live["Mounts"][0].update(Name="foreign-volume"),
            lambda spec, live: live["Mounts"][0].update(Driver="nfs"),
            lambda spec, live: live["Mounts"][0].update(Source="/srv/unreviewed-volume"),
            lambda spec, live: live["Mounts"].append({"Type": "volume", "Name": "foreign-volume",
                                                       "Source": "/var/lib/docker/volumes/foreign/_data",
                                                       "Destination": "/unreviewed", "RW": False}),
            lambda spec, live: live.update(Image="sha256:" + "f" * 64),
            lambda spec, live: live["Config"]["Labels"].update({"com.docker.compose.project": "other"}),
            lambda spec, live: live["Mounts"].clear(),
            lambda spec, live: live["Mounts"][0].update(RW=True),
            lambda spec, live: next(item for item in live["Mounts"] if item["Destination"] == "/mailcow/install").update(Source=str(self.life.store)),
            lambda spec, live: live["Mounts"].append(dict(live["Mounts"][0])),
        ):
            backup = self._mailcow_backup()
            change(backup[0], backup[1])
            compose, inspect = self._docker_mountpoint_patches(backup=backup)
            with self.subTest(line=change.__code__.co_firstlineno), \
                 patch.object(self.s.Lifecycle, "config", self.real_config), \
                 patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), compose, inspect:
                self.fetch.reset_mock()
                with self.assertRaises(self.s.Refused):
                    self.run_action("update", "--trust-mailcow-restic")
                self.fetch.assert_not_called()
                self.assertFalse(self.life.journal.exists())
                self.assertEqual(placeholder.read_bytes(), b"")

        for change in (
            lambda definitions: definitions["vmail-vol-1"].update(driver="nfs"),
            lambda definitions: definitions["vmail-vol-1"].update(driver_opts={"device": "/unreviewed"}),
            lambda definitions: definitions["vmail-vol-1"].update(external=True),
        ):
            backup = self._mailcow_backup()
            change(backup[2])
            compose, inspect = self._docker_mountpoint_patches(backup=backup)
            with self.subTest(line=change.__code__.co_firstlineno), \
                 patch.object(self.s.Lifecycle, "config", self.real_config), \
                 patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), compose, inspect:
                self.fetch.reset_mock()
                with self.assertRaises(self.s.Refused):
                    self.run_action("update", "--trust-mailcow-restic")
                self.fetch.assert_not_called()
                self.assertFalse(self.life.journal.exists())
                self.assertEqual(placeholder.read_bytes(), b"")

    def test_docker_plugin_mountpoint_rejects_unsafe_file_metadata(self):
        placeholder = self._install_with_docker_plugin_mountpoint()
        compose_patch, inspect_patch = self._docker_mountpoint_patches()
        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), \
             compose_patch, inspect_patch:
            cases = (
                ("nonempty", b"untrusted legacy content", 0o644, False),
                ("unsafe_mode", b"", 0o664, False),
                ("symlink", b"", 0o644, True),
            )
            for name, content, mode, symlink in cases:
                with self.subTest(case=name):
                    if placeholder.exists() or placeholder.is_symlink():
                        placeholder.unlink()
                    if symlink:
                        placeholder.symlink_to(self.root_script)
                    else:
                        placeholder.write_bytes(content)
                        placeholder.chmod(mode)
                    with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(self.s.Refused) as raised:
                        self.s.main(str(self.root_script), ["status"])
                    self.assertIn("OSW-ADP-033", str(raised.exception))
                    self.assertIn("phase=preflight", str(raised.exception))
                    self.assertIn(json.dumps(str(placeholder)), str(raised.exception))
                    self.assertTrue(placeholder.is_symlink() if symlink else placeholder.exists())

    def test_docker_plugin_mountpoint_rejects_unexpected_parent_mounts(self):
        placeholder = self._install_with_docker_plugin_mountpoint()
        wrong_source = self.root / "data/conf/rspamd/lua"
        wrong_source.mkdir(parents=True, exist_ok=True)
        cases = (
            ("missing_compose_and_live", {"compose_parent": False, "live_parent": False}),
            ("compose_source_mismatch", {"compose_source": wrong_source}),
            ("live_source_mismatch", {"live_source": wrong_source}),
            ("duplicate_compose_parent", {"duplicate_compose": True}),
            ("compose_live_readonly_mismatch", {"live_rw": True}),
        )
        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live):
            for name, options in cases:
                with self.subTest(case=name):
                    compose_patch, inspect_patch = self._docker_mountpoint_patches(**options)
                    with compose_patch, inspect_patch, contextlib.redirect_stdout(io.StringIO()), \
                         self.assertRaises(self.s.Refused) as raised:
                        self.s.main(str(self.root_script), ["status"])
                    self.assertIn("OSW-ADP-033", str(raised.exception))
                    self.assertIn(json.dumps(str(placeholder)), str(raised.exception))

    def test_legacy_managed_upgrade_accepts_only_verified_empty_mount_placeholder(self):
        self.manifest = self.make_manifest("a" * 40)
        self.install()

        # A second managed generation proves the real legacy layout has both
        # active and rollback generations before upgrading the old controller.
        self.assets[self.s.FILES[1]] = b"previous managed generation fixture\n"
        self.manifest = self.make_manifest("b" * 40)
        self.run_action("update")
        self.assertTrue(self.life.paths["active/manifest.json"].is_file())
        self.assertTrue(self.life.paths["rollback/manifest.json"].is_file())
        self.assertEqual(self.life.state()["schema"], 2)
        self.assertTrue(self.life.state()["active"])

        placeholder = self.root / "data/conf/rspamd/plugins.d/opensigweave.lua"
        placeholder.parent.mkdir(parents=True, exist_ok=True)
        placeholder.write_bytes(b"")
        placeholder.chmod(0o644)
        state = {"worker_uid": os.getuid(), "worker_gid": os.getgid(),
                 "rspamd_version": "4.3.2-dev"}
        self.worker = state
        self.s.worker_identity.return_value = state
        self.life.worker = state
        self.assets = {logical: (ROOT / asset).read_bytes()
                       for asset, logical in zip(self.s.ASSETS, self.s.FILES)}
        self.manifest = self.make_manifest("c" * 40)
        runtime = {"qualified": False}
        compose_patch, inspect_patch = self._docker_mountpoint_patches(runtime_state=runtime)

        def activate_candidate(life, active):
            self.assertTrue(active)
            self.assertEqual(life.files("active")[self.s.SCRIPT], self.assets[self.s.SCRIPT])
            runtime["qualified"] = True
            return self.real_activate(life, active)

        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), \
             patch.object(self.s.Lifecycle, "activate", activate_candidate), \
             compose_patch, inspect_patch:
            # Verification remains fail-closed while the old controller is
            # running. The update path accepts only the owned empty placeholder
            # and validates the new controller during candidate activation.
            with contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaisesRegex(self.s.Refused, "OSW-ADP-030"):
                self.s.main(str(self.root_script), ["verify"])

            self.run_action("update")
            self.run_action("verify")
            runtime["qualified"] = False
            with contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaisesRegex(self.s.Refused, "OSW-ADP-030"):
                self.s.main(str(self.root_script), ["update"])
            runtime["qualified"] = True

        self.assertEqual(self.life.state()["rspamd_version"], "4.3.2-dev")
        self.assertEqual(self.life.files("active")[self.s.SCRIPT], SCRIPT.read_bytes())
        self.assertEqual(self.life.load("active")[0]["source_commit"], "c" * 40)
        self.assertEqual(self.life.load("rollback")[0]["source_commit"], "b" * 40)
        plugin_mount = next(mount for mount in
                            self.s.strict_json(self.life.override())["services"]["rspamd-mailcow"]["volumes"]
                            if mount["target"] == "/etc/rspamd/plugins.d/opensigweave.lua")
        self.assertEqual(plugin_mount["source"],
                         str(self.life.paths["active/" + self.s.FILES[0]]))
        self.assertTrue(placeholder.exists())
        self.assertEqual(placeholder.read_bytes(), b"")

        placeholder.write_bytes(b"modified legacy content")
        with contextlib.redirect_stdout(io.StringIO()), \
             self.assertRaisesRegex(self.s.Refused, "OSW-ADP-033"):
            self.s.main(str(self.root_script), ["verify"])
        self.assertEqual(placeholder.read_bytes(), b"modified legacy content")

    def test_interrupted_heartbeat_failure_recovers_and_retries_update(self):
        self.manifest = self.make_manifest("a" * 40)
        self.install()
        self.assets[self.s.FILES[1]] = b"previous managed generation fixture\n"
        self.manifest = self.make_manifest("b" * 40)
        self.run_action("update")

        placeholder = self.root / "data/conf/rspamd/plugins.d/opensigweave.lua"
        placeholder.parent.mkdir(parents=True, exist_ok=True)
        placeholder.write_bytes(b"")
        placeholder.chmod(0o644)
        self.worker = {"worker_uid": os.getuid(), "worker_gid": os.getgid(),
                       "rspamd_version": "4.3.2-dev"}
        self.s.worker_identity.return_value = self.worker
        self.life.worker = self.worker
        self.assets = {logical: (ROOT / asset).read_bytes()
                       for asset, logical in zip(self.s.ASSETS, self.s.FILES)}
        self.manifest = self.make_manifest("c" * 40)
        runtime = {"qualified": True}
        compose_patch, inspect_patch = self._docker_mountpoint_patches(runtime_state=runtime)

        def candidate_heartbeat_failure(active, *, require_controller_heartbeat=True):
            self.assertTrue(active)
            self.assertTrue(require_controller_heartbeat)
            raise self.s.Refused(
                "OSW-ADP-031 phase=activation reason=controller_heartbeat_unavailable "
                "action=preserve_transaction_and_review_host_state"
            )

        rollback_failure = self.s.Refused(
            "OSW-ADP-031 phase=rollback reason=rollback_failed "
            "action=preserve_transaction_and_review_host_state"
        )
        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), \
             patch.object(self.s.Lifecycle, "activate", side_effect=candidate_heartbeat_failure), \
             patch.object(self.s.Lifecycle, "recover", side_effect=rollback_failure), \
             compose_patch, inspect_patch, contextlib.redirect_stdout(io.StringIO()), \
             self.assertRaisesRegex(self.s.Refused, "rollback_failed"):
            self.s.main(str(self.root_script), ["update"])

        self.assertTrue(self.life.journal.exists())
        self.assertEqual(self.life.load("active")[0]["source_commit"], "c" * 40)

        activation_calls = []
        def recover_then_qualify(active, *, require_controller_heartbeat=True):
            activation_calls.append((active, require_controller_heartbeat))

        with patch.object(self.s.Lifecycle, "config", self.real_config), \
             patch.object(self.s.Lifecycle, "verify_live", self.real_verify_live), \
             patch.object(self.s.Lifecycle, "activate", side_effect=recover_then_qualify), \
             compose_patch, inspect_patch:
            self.run_action("update")

        self.assertEqual(activation_calls, [(True, False), (True, True)])
        self.assertFalse(self.life.journal.exists())
        self.assertEqual(self.life.load("active")[0]["source_commit"], "c" * 40)
        self.assertEqual(self.life.load("rollback")[0]["source_commit"], "b" * 40)
        self.assertEqual(self.life.state()["rspamd_version"], "4.3.2-dev")
        self.assertEqual(self.life.files("active")[self.s.SCRIPT], SCRIPT.read_bytes())
        self.assertEqual(placeholder.read_bytes(), b"")

    def test_genuine_legacy_artifact_reports_path_and_blocks_mixed_repair(self):
        self.install()
        legacy = self.root / "data/conf/rspamd/lua/opensigweave_cid.lua"
        legacy.parent.mkdir(parents=True)
        legacy.write_bytes(b"synthetic stale legacy module")
        state_before = self.life.read("state")
        credentials_before = self.life.read("credentials")

        with patch.object(self.s, "legacy_present", self.real_legacy_present):
            for action in ("status", "verify"):
                with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(self.s.Refused) as raised:
                    self.s.main(str(self.root_script), [action])
                message = str(raised.exception)
                self.assertIn("OSW-ADP-033", message)
                self.assertIn("phase=preflight", message)
                self.assertIn("reason=legacy_state_detected", message)
                self.assertIn(json.dumps(str(legacy)), message)
                self.assertNotIn(self.key, message)

            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(self.s.Refused) as raised:
                self.s.main(str(self.root_script), ["repair"])

        message = str(raised.exception)
        self.assertIn("OSW-ADP-033", message)
        self.assertIn("phase=preflight", message)
        self.assertIn("reason=mixed_legacy_managed_state", message)
        self.assertIn(json.dumps(str(legacy)), message)
        self.assertNotIn(self.key, message)
        self.assertEqual(self.life.read("state"), state_before)
        self.assertEqual(self.life.read("credentials"), credentials_before)
        self.assertEqual(legacy.read_bytes(), b"synthetic stale legacy module")

    def test_repair_reinstalls_owned_damaged_files_and_preserves_binding(self):
        from core.adapter_runtime import RuntimeReport
        self.install()
        first_id = self.life.state()["installation_id"]
        self.assets[self.s.FILES[0]] = b"updated module"
        self.manifest = self.make_manifest("b" * 40)
        self.run_action("update")
        rollback = self.life.load("rollback")[0]
        module = self.life.paths["active/" + self.s.FILES[0]]
        module.write_bytes(b"damaged module")
        self.life.paths["ucl"].write_bytes(b"damaged configuration")
        self.fetch.reset_mock()
        self.activate.reset_mock()
        self.run_action("repair")
        self.assertEqual(self.life.state()["installation_id"], first_id)
        self.assertEqual(module.read_bytes(), self.assets[self.s.FILES[0]])
        self.assertEqual(self.life.load("rollback")[0], rollback)
        self.assertEqual(self.activate.call_count, 1)
        self.assertEqual(RuntimeReport.model_validate(self.reports.call_args.args[2]).event, "repair")
        self.assertEqual(sum(call.args[0].startswith("https://raw.githubusercontent.com/")
                             for call in self.fetch.call_args_list), len(self.s.FILES))
        self.run_action("verify")

    def test_repair_refuses_foreign_files_and_unavailable_candidate(self):
        self.install()
        foreign = self.life.store / "foreign.txt"
        foreign.write_text("keep")
        with self.assertRaisesRegex(self.s.Refused, "Foreign file"):
            self.run_action("repair")
        self.assertEqual(foreign.read_text(), "keep")
        foreign.unlink()
        self.activate.reset_mock()
        before = self.life.read("ucl")
        self.assets[self.s.FILES[0]] = b"tampered"
        with self.assertRaisesRegex(self.s.Refused, "SHA-256 mismatch"):
            self.run_action("repair")
        self.assertEqual(self.life.read("ucl"), before)
        self.activate.assert_not_called()

    def test_repeated_install_and_reinstall_after_full_removal(self):
        self.install()
        first_id = self.life.state()["installation_id"]
        self.install()
        self.assertEqual(self.life.state()["installation_id"], first_id)
        self.assertEqual(self.activate.call_count, 1)
        self.run_action("uninstall")
        self.install()
        self.assertEqual(self.life.state()["installation_id"], first_id)
        self.run_action("uninstall", "--all")
        self.assertFalse(self.life.store.exists())
        self.root_script.write_bytes(self.assets[self.s.SCRIPT])
        self.root_script.chmod(0o700)
        self.install()
        self.assertNotEqual(self.life.state()["installation_id"], first_id)
        self.assertTrue(self.life.state()["active"])

    def test_install_transport_auth_and_compatibility_failures_are_nonmutating(self):
        from urllib.error import HTTPError, URLError
        original = self.life.read("reference")
        for marker, failure in (
                ("/adapter-manifest", URLError("unreachable engine")),
                ("/adapter-manifest", HTTPError(self.engine, 401, "Unauthorized", {}, None)),
                ("https://raw.githubusercontent.com/", URLError("unreachable GitHub")),
                ("/compatibility", None)):
            with self.subTest(marker=marker, failure=type(failure).__name__):
                def faulty(url, limit, key=None):
                    if marker in url:
                        if failure is not None:
                            raise failure
                        result = self.s.strict_json(self.response(url, limit, key))
                        result["engine_api"] = "incompatible"
                        return self.s.canonical(result)
                    return self.response(url, limit, key)
                self.fetch.side_effect = faulty
                with self.assertRaises((OSError, self.s.Refused)):
                    self.install()
                self.assertEqual(self.life.read("reference"), original)
                self.assertFalse(self.life.store.exists())
                self.activate.assert_not_called()
        self.fetch.side_effect = self.response

    def test_wrong_root_invalid_settings_and_lock_refuse_without_activation(self):
        invalid = copy.deepcopy(self.settings)
        invalid["settings"]["mailcow_root"] = str(self.root / "wrong")
        invalid["config_revision"] = self.s.sha(self.s.canonical(invalid["settings"]))
        original = self.settings
        self.settings = invalid
        with self.assertRaises(self.s.Refused):
            self.install()
        self.settings = original
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.s.fcntl.flock(fd, self.s.fcntl.LOCK_EX | self.s.fcntl.LOCK_NB)
            with self.assertRaisesRegex(self.s.Refused, "Another adapter operation"):
                self.install()
        finally:
            os.close(fd)
        self.activate.assert_not_called()
        self.assertFalse(self.life.store.exists())

    def test_sync_repairs_only_protected_admin_snapshot(self):
        self.install()
        path = self.life.paths["policy"]
        for corrupt in (True, False):
            with self.subTest(corrupt=corrupt):
                if corrupt:
                    path.write_bytes(b"invalid")
                else:
                    path.unlink()
                with self.assertRaises((ValueError, self.s.Refused, OSError)):
                    self.run_action("verify")
                self.fetch.reset_mock()
                self.run_action("sync")
                self.assertEqual(path.read_bytes(), self.s.canonical(self.policy))
                self.assertFalse(any("adapter-manifest" in call.args[0] or call.args[0].startswith("https://raw.")
                                     for call in self.fetch.call_args_list))
                self.assertEqual(self.activate.call_count, 1)
        path.unlink()
        self.fetch.side_effect = OSError("Engine unavailable")
        with self.assertRaises(OSError):
            self.run_action("sync")
        self.assertFalse(path.exists())
        payload = self.reports.call_args.args[2]
        self.assertEqual(payload["integrity"], "failed")
        self.assertEqual(payload["last_sync_result"], "failed")
        self.assertIsNone(payload["policy_version"])
        self.fetch.side_effect = self.response
        path.symlink_to(self.life.paths["credentials"])
        before = self.life.paths["credentials"].read_bytes()
        with self.assertRaises((OSError, self.s.Refused)):
            self.run_action("sync")
        self.assertEqual(self.life.paths["credentials"].read_bytes(), before)

    def test_shell_help_and_inventory_agree(self):
        result = subprocess.run(["bash", str(SCRIPT), "help"], capture_output=True, text=True, check=True)
        wrapper = subprocess.run(["bash", str(ROOT / "scripts/osw-adapter.sh"), "help"],
                                 capture_output=True, text=True, check=True)
        for cmd in ("uninstall", "recover", "--registration-token-stdin"):
            self.assertIn(cmd, result.stdout)
            self.assertIn(cmd, wrapper.stdout)
        for removed in ("authorize-mailcow-admin", "revoke-mailcow-admin", "list-mailcow-admins"):
            self.assertNotIn(removed, result.stdout)
        self.assertEqual(tuple(adapter_manifest.FILES), self.s.ASSETS)

    def test_install_update_same_content_sync_rollback_uninstall(self):
        self.install()
        self.assertTrue(self.life.state()["active"])
        self.assertEqual(stat.S_IMODE(self.life.paths["credentials"].stat().st_mode), 0o600)
        self.assertIn(self.s.REF, self.life.read("reference"))
        self.assertEqual(self.activate.call_count, 1)
        self.manifest = self.make_manifest("b" * 40)
        self.fetch.reset_mock()
        self.run_action("update")
        self.assertEqual(self.activate.call_count, 1)
        self.assertFalse(any(call.args[0].startswith("https://raw.") for call in self.fetch.call_args_list))
        self.settings = self.make_settings("disabled")
        self.fetch.reset_mock()
        self.run_action("sync")
        self.assertEqual(self.activate.call_count, 2)
        self.assertFalse(any("adapter-manifest" in call.args[0] or call.args[0].startswith("https://raw.")
                             for call in self.fetch.call_args_list))
        self.assets[self.s.FILES[0]] = b"updated module"
        self.assets[self.s.SCRIPT] += b"\n# new script\n"
        self.manifest = self.make_manifest("c" * 40)
        self.run_action("update")
        self.assertEqual(self.root_script.read_bytes(), self.assets[self.s.SCRIPT])
        self.assertEqual(self.life.load("active")[0]["source_commit"], "c" * 40)
        self.run_action("rollback")
        self.assertEqual(self.root_script.read_bytes(), SCRIPT.read_bytes())
        self.assertEqual(self.life.load("active")[0]["source_commit"], "a" * 40)
        self.assertEqual(self.life.credentials()["key"], self.key)
        with self.life.paths["reference"].open("ab") as stream:
            stream.write(b"# foreign later edit\n")
        self.run_action("uninstall")
        self.assertEqual(self.life.read("reference"), b"# unrelated setting\n# foreign later edit\n")
        self.assertFalse(self.life.state()["active"])
        self.assertTrue(self.root_script.exists())
        self.assertEqual(self.life.credentials()["key"], self.key)
        self.run_action("uninstall", "--all")
        self.assertFalse(self.life.store.exists())
        self.assertFalse(self.root_script.exists())
        self.assertTrue((self.root / "docker-compose.yml").exists())

    def test_foreign_override_preserved_on_uninstall_and_full_removal(self):
        original = b"services:\n  rspamd-mailcow:\n    environment:\n      EXAMPLE: value\n    volumes:\n      - /srv/example:/example:ro\n  postfix-mailcow:\n    restart: always\n"
        path = self.life.paths["override"]
        path.write_bytes(original)
        path.chmod(0o640)
        self.install()
        self.assertIn(self.s.OVERRIDE_BEGIN.encode(), path.read_bytes())
        self.assertEqual(self.life.base_override(True), original)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
        updated = path.read_bytes().replace(b"EXAMPLE: value", b"EXAMPLE: changed")
        path.write_bytes(updated)
        self.run_action("uninstall", "--all")
        self.assertEqual(path.read_bytes(), original.replace(b"EXAMPLE: value", b"EXAMPLE: changed"))
        self.assertFalse(self.life.store.exists())
        self.assertEqual(self.delta.call_count, 2)

    def test_override_ambiguous_format_is_refused_without_changes(self):
        original = b"services: {rspamd-mailcow: {volumes: []}}\n"
        path = self.life.paths["override"]
        path.write_bytes(original)
        with self.assertRaises(self.s.Refused):
            self.install()
        self.assertEqual(path.read_bytes(), original)
        self.activate.assert_not_called()

    def test_runtime_cache_and_admin_report_contract(self):
        from core.adapter_runtime import RuntimeReport
        self.install()
        report = RuntimeReport.model_validate(self.reports.call_args.args[2])
        self.assertEqual(report.event, "install")
        self.assertEqual(report.last_sync_result, "success")
        self.assertEqual(report.applied_config_revision, self.settings["config_revision"])
        self.assertEqual(stat.S_IMODE(self.life.runtime_cache.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.life.runtime_cache.parent.stat().st_mode), 0o755)
        mounts = self.s.strict_json(self.life.override())["services"]["rspamd-mailcow"]["volumes"]
        self.assertTrue(next(m for m in mounts if m["target"] == "/etc/opensigweave-policy")["read_only"])
        self.assertFalse(next(m for m in mounts if m["target"] == "/etc/opensigweave-policy/runtime")["read_only"])
        cache = self.life.runtime_cache / "policy.json"
        cache.write_bytes(self.s.canonical(self.policy))
        cache.chmod(0o600)
        self.run_action("sync")
        self.assertTrue(cache.exists())
        self.run_action("verify")
        self.assertEqual(RuntimeReport.model_validate(self.reports.call_args.args[2]).event, "verify")
        self.run_action("uninstall", "--all")
        self.assertEqual(RuntimeReport.model_validate(self.reports.call_args.args[2]).installation_state, "uninstalled")
        self.assertFalse(cache.exists())

    def test_failed_activation_automatically_restores_prior_generation(self):
        self.install()
        previous = self.life.load("active")[0]
        original = self.root_script.read_bytes()
        self.assets[self.s.SCRIPT] += b"\n# candidate\n"
        self.manifest = self.make_manifest("b" * 40)
        self.activate.side_effect = [self.s.Refused("activation failed"), None]
        with self.assertRaisesRegex(self.s.Refused, "activation failed"):
            self.run_action("update")
        self.assertEqual(self.life.load("active")[0], previous)
        self.assertEqual(self.root_script.read_bytes(), original)
        self.assertFalse(self.life.journal.exists())

    def test_temporary_configtest_diagnostic_survives_rollback_failure(self):
        self.activate.side_effect = self.s.Refused(
            "OSW-ADP-032 operation=install stage=temporary_rspamd_configtest "
            "reason=compose_exit_status exit_status=1 diagnostic=rspamd_configtest_failed "
            "action=inspect_compose_and_rspamd_state_read_only"
        )
        rollback_failure = self.s.Refused(
            "OSW-ADP-031 phase=rollback reason=unsafe_recovery_permission "
            "action=preserve_quarantine_and_review_host_state"
        )

        with patch.object(self.s.Lifecycle, "recover", side_effect=rollback_failure):
            with self.assertRaises(self.s.Refused) as raised:
                self.install()

        self.assertIn("original_stage=temporary_rspamd_configtest", str(raised.exception))
        self.assertIn("original_diagnostic=rspamd_configtest_failed", str(raised.exception))
        self.assertTrue(self.life.journal.exists())

    def test_local_compose_debug_stderr_survives_rollback_failure(self):
        self.s.COMPOSE_DEBUG_FAILURES.clear()
        self.activate.side_effect = lambda active: self.real_activate(self.life, active)
        stderr = b"rspamadm configtest: cannot open /etc/rspamd/local.d/opensigweave.conf: permission denied\n"
        command = ["docker", "--host", "unix:///var/run/docker.sock", "compose", "run"]
        rollback_failure = self.s.Refused(
            "OSW-ADP-031 phase=rollback reason=unsafe_recovery_permission "
            "action=preserve_transaction_and_review_host_state"
        )

        with patch.object(self.s.Lifecycle, "recover", side_effect=rollback_failure), \
             patch.object(self.s.subprocess, "run", return_value=subprocess.CompletedProcess(
                 command, 1, b"", stderr)):
            with self.assertRaises(self.s.Refused) as raised:
                self.install(debug=True)

        self.assertIn("phase=rollback", str(raised.exception))
        report = self.s._compose_debug_output()
        self.assertIn("adapter_revision=" + self.manifest["source_commit"], report)
        self.assertIn("stage=temporary_rspamd_configtest", report)
        self.assertIn("cannot open /etc/rspamd/local.d/opensigweave.conf", report)
        self.assertTrue(self.life.journal.exists())

    def test_bad_manifest_or_download_never_activates(self):
        self.manifest["installable"] = False
        with self.assertRaisesRegex(self.s.Refused, "not installable"):
            self.install()
        self.assertFalse(self.life.store.exists())
        self.manifest["installable"] = True
        self.assets[self.s.FILES[0]] = b"tampered"
        with self.assertRaisesRegex(self.s.Refused, "SHA-256 mismatch"):
            self.install()
        self.activate.assert_not_called()
        self.assertFalse(self.life.store.exists())

    def test_manifest_strict_origin_and_duplicates(self):
        for change in ("https://evil.example/asset", "https://raw.githubusercontent.com/VeiglbergTech/OpenSigWeave/dev/adapters/mailcow/rspamd/opensigweave.lua"):
            bad = copy.deepcopy(self.manifest)
            bad["files"][0]["url"] = change
            with self.assertRaises(self.s.Refused):
                self.s.validate_manifest(bad)

    def test_existing_generation_manifest_keeps_legacy_paths_for_rollback(self):
        legacy = copy.deepcopy(self.manifest)
        identity = []
        generation = self.life.store / "rollback"
        generation.mkdir(parents=True)
        for row, logical in zip(legacy["files"], self.s.FILES):
            row["path"] = logical
            row["url"] = (f"https://raw.githubusercontent.com/{self.s.REPOSITORY}/"
                          f"{legacy['source_commit']}/{logical}")
            payload = self.assets[logical]
            (generation / logical).parent.mkdir(parents=True, exist_ok=True)
            (generation / logical).write_bytes(payload)
            identity.append({key: row[key] for key in ("path", "size", "sha256")})
        legacy["content_sha256"] = self.s.sha(self.s.canonical(identity))
        (generation / "manifest.json").write_bytes(self.s.canonical(legacy))
        (generation / "settings.json").write_bytes(self.s.canonical(self.settings))

        with self.assertRaisesRegex(self.s.Refused, "Unexpected adapter file inventory"):
            self.s.validate_manifest(legacy)
        loaded, settings = self.life.load("rollback")
        self.assertEqual(loaded, legacy)
        self.assertEqual(settings, self.settings)
        with self.assertRaisesRegex(self.s.Refused, "Duplicate"):
            self.s.strict_json(b'{"key":1,"key":2}')
        with self.assertRaises(self.s.Refused):
            self.s.endpoint("https://user:password@engine.example.test/api/v1/engine/signatures/")

    def test_foreign_files_and_modified_reference_are_not_removed(self):
        self.install()
        foreign = self.life.store / "foreign.txt"
        foreign.write_text("keep")
        with self.assertRaisesRegex(self.s.Refused, "Foreign file"):
            self.run_action("uninstall", "--all")
        self.assertEqual(foreign.read_text(), "keep")
        foreign.unlink()
        self.life.paths["override"].write_bytes(b"# foreign replacement\n")
        with self.assertRaisesRegex(self.s.Refused, "Changed Compose override"):
            self.run_action("uninstall", "--all")
        self.assertEqual(self.life.paths["override"].read_bytes(), b"# foreign replacement\n")

    def test_symlink_and_tampered_software_refused(self):
        self.install()
        module = self.life.paths["active/" + self.s.FILES[0]]
        module.unlink()
        module.symlink_to(self.life.paths["credentials"])
        with self.assertRaises(OSError):
            self.run_action("verify")
        module.unlink()
        module.write_bytes(b"modified")
        with self.assertRaisesRegex(self.s.Refused, "integrity mismatch|Unsafe managed file"):
            self.run_action("verify")

    def test_release_channel_mismatch_refused(self):
        self.install()
        self.manifest.update(channel="stable", engine_version="2026.12")
        with self.assertRaisesRegex(self.s.Refused, "channel differs"):
            self.run_action("update")
        self.assertEqual(self.life.load("active")[0]["channel"], "beta")

    def test_interrupted_transaction_refuses_external_edits_and_recovers(self):
        self.install()
        before = self.life.read("reference")
        after = before + b"# candidate\n"
        journal = {"schema": 1, "old_active": True, "new_active": True, "recreate": False,
                   "rows": {"reference": {"before": base64.b64encode(before).decode(),
                                          "after": base64.b64encode(after).decode(), "mode": 0o644}}}
        self.s.atomic(self.life.journal, self.s.canonical(journal))
        self.life.paths["reference"].write_bytes(b"# foreign edit\n")
        with self.assertRaisesRegex(self.s.Refused, "External change"):
            self.run_action("rollback")
        self.assertTrue(self.life.journal.exists())
        self.assertEqual(self.life.read("reference"), b"# foreign edit\n")
        self.life.paths["reference"].write_bytes(after)
        self.run_action("rollback")
        self.assertFalse(self.life.journal.exists())
        self.assertEqual(self.life.read("reference"), before)

    def test_interrupted_uninstall_recovers_0664_override_and_preserves_metadata(self):
        self.install()
        self.activate.reset_mock()
        path = self.life.paths["override"]
        original = self.life.legacy_override()
        path.write_bytes(original)
        path.chmod(0o664)
        named_uid = 65534 if os.getuid() != 65534 else 65533
        acl_entries = (
            (0x01, 0x06, 0xFFFFFFFF),  # ACL_USER_OBJ
            (0x02, 0x04, named_uid),   # ACL_USER
            (0x04, 0x04, 0xFFFFFFFF),  # ACL_GROUP_OBJ
            (0x10, 0x06, 0xFFFFFFFF),  # ACL_MASK
            (0x20, 0x04, 0xFFFFFFFF),  # ACL_OTHER
        )
        access_acl = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", *entry) for entry in acl_entries
        )
        real_getxattr, real_setxattr, real_removexattr = os.getxattr, os.setxattr, os.removexattr
        acl_by_inode = {}

        def inode_key(path_or_fd):
            info = os.fstat(path_or_fd) if isinstance(path_or_fd, int) else os.stat(path_or_fd, follow_symlinks=False)
            return info.st_dev, info.st_ino

        def fake_getxattr(path_or_fd, attribute, *, follow_symlinks=True):
            if attribute == "system.posix_acl_access":
                try:
                    return acl_by_inode[inode_key(path_or_fd)]
                except KeyError:
                    raise OSError(errno.ENODATA, "No synthetic POSIX ACL") from None
            if isinstance(path_or_fd, int):
                return real_getxattr(path_or_fd, attribute)
            return real_getxattr(path_or_fd, attribute, follow_symlinks=follow_symlinks)

        def fake_setxattr(path_or_fd, attribute, value, *, follow_symlinks=True):
            if attribute == "system.posix_acl_access":
                acl_by_inode[inode_key(path_or_fd)] = value
                return None
            if isinstance(path_or_fd, int):
                return real_setxattr(path_or_fd, attribute, value)
            return real_setxattr(path_or_fd, attribute, value, follow_symlinks=follow_symlinks)

        def fake_removexattr(path_or_fd, attribute, *, follow_symlinks=True):
            if attribute == "system.posix_acl_access":
                acl_by_inode.pop(inode_key(path_or_fd), None)
                return None
            if isinstance(path_or_fd, int):
                return real_removexattr(path_or_fd, attribute)
            return real_removexattr(path_or_fd, attribute, follow_symlinks=follow_symlinks)

        acl_by_inode[inode_key(path)] = access_acl
        path.chmod(0o664)
        original_stat = path.stat()
        journal_records = []

        def fail_first_activation(_active, **_kwargs):
            if not journal_records:
                journal_records.append(json.loads(self.life.journal.read_bytes()))
                raise self.s.Refused("synthetic activation failure")

        self.activate.side_effect = fail_first_activation
        with patch.object(self.s, "MAILCOW_ROOT", self.root), \
             patch.object(os, "getxattr", side_effect=fake_getxattr), \
             patch.object(os, "setxattr", side_effect=fake_setxattr), \
             patch.object(os, "removexattr", side_effect=fake_removexattr):
            with self.assertRaisesRegex(self.s.Refused, "synthetic activation failure"):
                self.life.transaction({"override": None}, True, False, True)

        row = journal_records[0]["rows"]["override"]
        self.assertEqual(row["mode"], 0o664)
        self.assertIsNone(row["after"])
        self.assertEqual(row["override_metadata"],
                         {"uid": original_stat.st_uid, "gid": original_stat.st_gid,
                          "access_acl": access_acl.hex()})
        self.assertEqual(path.read_bytes(), self.life.override())
        restored = path.stat()
        self.assertEqual((restored.st_uid, restored.st_gid, stat.S_IMODE(restored.st_mode)),
                         (original_stat.st_uid, original_stat.st_gid, 0o664))
        self.assertEqual(acl_by_inode[inode_key(path)], access_acl)
        self.assertFalse(self.life.journal.exists())

    def test_legacy_mode_only_journal_recovers_missing_0664_override(self):
        path = self.life.paths["override"]
        self.assertFalse(path.exists())
        original = b"services: {}\n"
        journal = {"schema": 1, "old_active": False, "new_active": False, "recreate": False,
                   "rows": {"override": {"before": base64.b64encode(original).decode(),
                                           "after": None, "mode": 0o664}}}
        self.life.store.mkdir(mode=0o700)
        self.s.harden_osw_directory(self.life.store, 0o700)
        self.s.atomic(self.life.journal, self.s.canonical(journal))

        with patch.object(self.s, "MAILCOW_ROOT", self.root):
            self.life.recover(activate_runtime=False)

        self.assertEqual(path.read_bytes(), original)
        info = path.stat()
        self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)),
                         (self.s.OWNER, os.getgid(), 0o664))
        self.assertFalse(self.life.journal.exists())

    def test_legacy_mode_only_journal_keeps_more_restrictive_override_mode(self):
        path = self.life.paths["override"]
        original = b"services: {}\n"
        after = b"services: { x-osw: true }\n"
        path.write_bytes(after)
        path.chmod(0o600)
        journal = {"schema": 1, "old_active": False, "new_active": False, "recreate": False,
                   "rows": {"override": {"before": base64.b64encode(original).decode(),
                                           "after": base64.b64encode(after).decode(), "mode": 0o664}}}
        self.life.store.mkdir(mode=0o700)
        self.s.harden_osw_directory(self.life.store, 0o700)
        self.s.atomic(self.life.journal, self.s.canonical(journal))

        with patch.object(self.s, "MAILCOW_ROOT", self.root):
            self.life.recover(activate_runtime=False)

        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertFalse(self.life.journal.exists())

    def test_recovery_rejects_unsafe_override_and_other_group_writable_targets(self):
        cases = (("override", 0o666), ("state", 0o664))
        for name, mode in cases:
            with self.subTest(name=name, mode=oct(mode)):
                path = self.life.paths[name]
                path.unlink(missing_ok=True)
                original = b"synthetic previous content\n"
                journal = {"schema": 1, "old_active": False, "new_active": False, "recreate": False,
                           "rows": {name: {"before": base64.b64encode(original).decode(),
                                           "after": None, "mode": mode}}}
                self.life.store.mkdir(mode=0o700)
                self.s.harden_osw_directory(self.life.store, 0o700)
                self.s.atomic(self.life.journal, self.s.canonical(journal))

                with patch.object(self.s, "MAILCOW_ROOT", self.root), \
                     self.assertRaises(self.s.Refused) as raised:
                    self.life.recover(activate_runtime=False)

                self.assertIn("reason=unsafe_recovery_permission", str(raised.exception))
                self.assertFalse(path.exists())
                self.assertTrue(self.life.journal.exists())
                self.s.atomic(self.life.journal, None)
                self.life.remove_empty_directories()

    def test_effective_mount_conflicts_and_read_only_requirements(self):
        config = {"name": "mailcow", "services": {"rspamd-mailcow": {"volumes": []}}}
        with patch.object(self.s, "compose", side_effect=lambda *args: self.s.canonical(config)):
            self.assertEqual(self.real_config(self.life, False), "mailcow")
            volumes = self.s.strict_json(self.life.override())["services"]["rspamd-mailcow"]["volumes"]
            config["services"]["rspamd-mailcow"]["volumes"] = volumes
            self.assertEqual(self.real_config(self.life, True), "mailcow")
            volumes[0]["read_only"] = False
            with self.assertRaisesRegex(self.s.Refused, "Conflicting"):
                self.real_config(self.life, True)
            volumes[0]["read_only"] = True
            config["services"]["foreign"] = {"volumes": [{"type": "bind", "source": str(self.life.store), "target": "/foreign"}]}
            with self.assertRaisesRegex(self.s.Refused, "Foreign bind"):
                self.real_config(self.life, True)
            config["services"].pop("foreign")
            config["services"]["rspamd-mailcow"]["volumes"] = volumes + [{
                "type": "bind", "source": str(self.root / "foreign-runtime"),
                "target": "/usr/lib/rspamd", "read_only": False,
            }]
            with self.assertRaisesRegex(self.s.Refused, "temporary Rspamd initialization path"):
                self.real_config(self.life, True)

    def test_live_mount_check_does_not_trust_effective_config_alone(self):
        self.install()
        volumes = self.s.strict_json(self.life.override())["services"]["rspamd-mailcow"]["volumes"]
        row = {"State": {"Running": True, "StartedAt": "2026-01-01T00:00:00Z"}, "HostConfig": {"Privileged": False},
               "Config": {"Labels": {"com.docker.compose.project": "mailcow", "com.docker.compose.service": "rspamd-mailcow"}},
               "Mounts": [{"Type": "bind", "Source": v["source"], "Destination": v["target"], "RW": not v["read_only"]} for v in volumes]}
        def accepted_heartbeat():
            state = self.life.state()
            manifest, settings = self.life.load("active")
            marker = {"schema": 1, "event": "heartbeat", "installation_id": state["installation_id"],
                      "source_commit": manifest["source_commit"], "content_sha256": manifest["content_sha256"],
                      "applied_config_revision": settings["config_revision"], "observed_at": int(time.time() * 1000)}
            self.life.runtime_heartbeat.write_bytes(self.s.canonical(marker))
            self.life.runtime_heartbeat.chmod(0o600)
        accepted_heartbeat()
        def healthy_compose(root, *args):
            if args[-2:] == ("configdump", "-m"):
                return b"Modules enabled: opensigweave\nModules disabled (failed): \n"
            if args[-1] == "configtest":
                return b"config ok\n"
            return b"a" * 64

        def healthy_docker(command, **kwargs):
            return types.SimpleNamespace(stdout=self.s.canonical([row]), stderr=b"")

        with patch.object(self.s, "compose", side_effect=healthy_compose), \
             patch.object(self.s.subprocess, "run", side_effect=healthy_docker):
            self.real_verify_live(self.life, "mailcow", True)
            row["State"]["StartedAt"] = "2026-01-01T00:00:00"
            with self.assertRaisesRegex(self.s.Refused, "startup timezone"):
                self.real_verify_live(self.life, "mailcow", True)
            row["State"]["StartedAt"] = "2026-01-01T00:00:00Z"
            row["Mounts"][0]["RW"] = True
            with self.assertRaisesRegex(self.s.Refused, "Active Rspamd adapter mount differs"):
                self.real_verify_live(self.life, "mailcow", True)
            row["Mounts"][0]["RW"] = False
            row["Mounts"] = [mount for mount in row["Mounts"]
                             if mount["Destination"] != "/etc/opensigweave-policy"]
            with self.assertRaisesRegex(self.s.Refused, "Active Rspamd adapter mount count differs"):
                self.real_verify_live(self.life, "mailcow", True)
            row["Mounts"] = [{"Type": "bind", "Source": volume["source"],
                              "Destination": volume["target"], "RW": not volume["read_only"]}
                             for volume in volumes]
        self.life.runtime_heartbeat.unlink()
        self.life.worker = {"rspamd_version": "4.3.2-dev"}
        self.life._warned_rspamd_version = False
        warning = io.StringIO()
        with patch.object(self.s, "compose", side_effect=healthy_compose), \
             patch.object(self.s.subprocess, "run", side_effect=healthy_docker), \
             patch.object(self.s.time, "monotonic", side_effect=[0, 16]), \
             contextlib.redirect_stderr(warning), \
             self.assertRaisesRegex(self.s.Refused, "controller runtime heartbeat"):
            self.real_verify_live(self.life, "mailcow", True)
        self.assertEqual(warning.getvalue(), "", "unknown version warning requires successful heartbeat")

    def test_adapter_mounts_helper_lua_from_one_read_only_directory(self):
        volumes = self.s.strict_json(self.life.override())["services"]["rspamd-mailcow"]["volumes"]
        by_target = {volume["target"]: volume for volume in volumes}
        helper_targets = {
            "/etc/rspamd/lua/opensigweave_cid.lua",
            "/etc/rspamd/lua/opensigweave_domain_policy.lua",
            "/etc/rspamd/lua/opensigweave_mime.lua",
            "/etc/rspamd/lua/opensigweave_runtime.lua",
        }
        self.assertTrue(helper_targets.isdisjoint(by_target))
        for target in ("/etc/osw-adapter/lua", "/etc/opensigweave-runtime"):
            self.assertEqual(by_target[target]["source"], str(self.life.store / "active/rspamd"))
            self.assertTrue(by_target[target]["read_only"])
        self.assertEqual(by_target["/etc/rspamd/plugins.d/opensigweave.lua"]["source"],
                         str(self.life.paths["active/" + self.s.FILES[0]]))
        self.install()
        module_dir = self.life.store / "active/rspamd"
        self.assertEqual(stat.S_IMODE(module_dir.stat().st_mode), 0o755)
        self.assertEqual(module_dir.stat().st_uid, self.s.OWNER)

    def test_compose_inventory_accepts_old_and_new_complete_mount_layouts(self):
        for layout in self.life.override_layouts():
            with self.subTest(targets=tuple(sorted(layout))):
                value = {"name": "mailcow", "services": {
                    "rspamd-mailcow": {"volumes": list(layout.values())}}}
                with patch.object(self.s, "compose_at", return_value=self.s.canonical(value)):
                    self.assertEqual(self.real_config(self.life, True), "mailcow")

    def test_live_container_verification_accepts_legacy_mounts_for_upgrade(self):
        self.install()
        layout = self.life.override_layouts()[1]
        row = {"State": {"Running": True, "StartedAt": "2026-01-01T00:00:00Z"}, "HostConfig": {"Privileged": False},
               "Config": {"Labels": {"com.docker.compose.project": "mailcow", "com.docker.compose.service": "rspamd-mailcow"}},
               "Mounts": [{"Type": "bind", "Source": volume["source"], "Destination": volume["target"],
                           "RW": not volume["read_only"]} for volume in layout.values()]}
        def healthy_compose(root, *args):
            if args[-2:] == ("configdump", "-m"):
                return b"Modules enabled: opensigweave\nModules disabled (failed): \n"
            if args[-1] == "configtest":
                return b"config ok\n"
            return b"a" * 64

        def healthy_docker(command, **kwargs):
            return types.SimpleNamespace(stdout=self.s.canonical([row]), stderr=b"")

        manifest, settings = self.life.load("active")
        marker = {"schema": 1, "event": "heartbeat", "installation_id": self.life.state()["installation_id"],
                  "source_commit": manifest["source_commit"], "content_sha256": manifest["content_sha256"],
                  "applied_config_revision": settings["config_revision"], "observed_at": int(time.time() * 1000)}
        self.life.runtime_heartbeat.write_bytes(self.s.canonical(marker))
        self.life.runtime_heartbeat.chmod(0o600)

        with patch.object(self.s, "compose", side_effect=healthy_compose), \
             patch.object(self.s.subprocess, "run", side_effect=healthy_docker):
            self.real_verify_live(self.life, "mailcow", True)

    def test_legacy_override_is_replaced_without_losing_foreign_bytes(self):
        path = self.life.paths["override"]
        foreign = b"# administrator-owned Compose settings\n"
        legacy = foreign + self.life.override_block(0, "services", self.life.legacy_override())
        path.write_bytes(legacy)
        self.assertEqual(self.life.base_override(True), foreign)
        migrated = self.life.combined_override(self.life.base_override(True))
        self.assertIn(foreign, migrated)
        self.assertIn(b"/etc/osw-adapter/lua", migrated)
        self.assertNotIn(b"/etc/rspamd/lua/opensigweave_mime.lua", migrated)

    def test_candidate_delta_accepts_exact_legacy_to_directory_mount_migration(self):
        old_layout, new_layout = self.life.override_layouts()[1], self.life.override_layouts()[0]
        baseline = {"name": "mailcow", "services": {
            "rspamd-mailcow": {"image": "rspamd:4.2.3", "volumes": list(old_layout.values())}}}
        candidate = {"name": "mailcow", "services": {
            "rspamd-mailcow": {"image": "rspamd:4.2.3", "volumes": list(new_layout.values())}}}
        with patch.object(self.s, "compose_at", side_effect=[
                self.s.canonical(baseline), self.s.canonical(candidate)]):
            self.real_delta(self.life, self.life.legacy_override(), self.life.override(), True, True)

    def test_legacy_interrupted_transaction_without_override_row_normalizes_layout(self):
        self.install()
        override = self.life.paths["override"]
        override.write_bytes(self.life.legacy_override())
        before = self.life.read("state")
        module_dir = self.life.store / "active/rspamd"
        module_dir.chmod(0o700)
        after = self.s.canonical(dict(self.life.state(), active=False))
        journal = {"schema": 1, "old_active": True, "new_active": True, "recreate": True,
                   "rows": {"state": {"before": base64.b64encode(before).decode(),
                                      "after": base64.b64encode(after).decode(),
                                      "mode": stat.S_IMODE(self.life.paths["state"].stat().st_mode)}}}
        self.s.atomic(self.life.journal, self.s.canonical(journal))
        self.life.recover()
        targets = {row["target"] for row in
                   self.s.strict_json(override.read_bytes())["services"]["rspamd-mailcow"]["volumes"]}
        self.assertIn("/etc/osw-adapter/lua", targets)
        self.assertNotIn("/etc/rspamd/lua/opensigweave_mime.lua", targets)
        self.assertEqual(stat.S_IMODE(module_dir.stat().st_mode), 0o755)
        self.assertFalse(self.life.journal.exists())

    def test_install_repair_and_update_migrate_legacy_mounts(self):
        self.install()
        override = self.life.paths["override"]
        override.write_bytes(self.life.legacy_override())
        self.run_action("repair")
        current = self.s.strict_json(override.read_bytes())["services"]["rspamd-mailcow"]["volumes"]
        current_targets = {row["target"] for row in current}
        self.assertIn("/etc/osw-adapter/lua", current_targets)
        self.assertNotIn("/etc/rspamd/lua/opensigweave_mime.lua", current_targets)

        override.write_bytes(self.life.legacy_override())
        self.assets[self.s.FILES[0]] = b"updated Lua generation\n"
        self.manifest = self.make_manifest("b" * 40)
        self.run_action("update")
        current = self.s.strict_json(override.read_bytes())["services"]["rspamd-mailcow"]["volumes"]
        current_targets = {row["target"] for row in current}
        self.assertIn("/etc/osw-adapter/lua", current_targets)
        self.assertNotIn("/etc/rspamd/lua/opensigweave_mime.lua", current_targets)

    def test_rollback_migrates_legacy_mounts_and_failed_update_recovers_safely(self):
        self.install()
        original_manifest = self.life.load("active")[0]
        self.assets[self.s.FILES[0]] = b"updated Lua generation\n"
        self.manifest = self.make_manifest("b" * 40)
        self.run_action("update")
        override = self.life.paths["override"]
        override.write_bytes(self.life.legacy_override())
        self.run_action("rollback")
        self.assertEqual(self.life.load("active")[0], original_manifest)
        self.assertIn(b"/etc/osw-adapter/lua", override.read_bytes())

        override.write_bytes(self.life.legacy_override())
        self.assets[self.s.FILES[0]] = b"second Lua generation\n"
        self.manifest = self.make_manifest("c" * 40)
        self.activate.side_effect = [self.s.Refused("synthetic activation failure"), None]
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                self.s.Refused, "synthetic activation failure"):
            self.s.main(str(self.root_script), ["update"])
        self.assertEqual(self.life.load("active")[0], original_manifest)
        migrated_targets = {row["target"] for row in
                            self.s.strict_json(override.read_bytes())["services"]["rspamd-mailcow"]["volumes"]}
        self.assertIn("/etc/osw-adapter/lua", migrated_targets)
        self.assertNotIn("/etc/rspamd/lua/opensigweave_mime.lua", migrated_targets)

    def test_failed_first_install_restores_original_files(self):
        self.activate.side_effect = [self.s.Refused("activation failed"), None]
        with self.assertRaisesRegex(self.s.Refused, "activation failed"):
            self.install()
        self.assertFalse(self.life.store.exists())
        self.assertFalse(self.life.paths["override"].exists())
        self.assertEqual(self.life.read("reference"), b"# unrelated setting\n")
        self.assertEqual(self.root_script.read_bytes(), SCRIPT.read_bytes())
