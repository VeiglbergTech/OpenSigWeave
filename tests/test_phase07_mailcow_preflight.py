"""Read-only isolated Mailcow capacity preflight security/regression tests."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts import phase07_mailcow_preflight as check

SHA = "a" * 40


class CapacityPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "compose.yaml").write_text("services: {}\n")
        cfg = self.root / "data/conf/rspamd/rspamd.conf.local"
        cfg.parent.mkdir(parents=True)
        self.cfg = cfg
        self.cfg.write_text(
            check.BEGIN + "\n"
            'opensigweave {\n'
            ' engine_api_key = "NEVER-LEAK-TEST-KEY";\n'
            ' max_message_size_mib = 100;\n'
            ' max_output_size_mib = 120;\n'
            '}\n' + check.END + "\n")
        self.state = self.root / "state.json"
        module_hashes = {}
        for source, target in check.REQUIRED_ADAPTER_FILES.items():
            file = self.root / "data/conf/rspamd" / target
            file.parent.mkdir(parents=True, exist_ok=True)
            data = ("-- isolated synthetic Lua " + source + "\n").encode()
            file.write_bytes(data)
            module_hashes[source] = hashlib.sha256(data).hexdigest()
        self.state.write_text(json.dumps({
            "root": str(self.root),
            "revision": SHA,
            "files": module_hashes,
            "adapter_settings": {
                "max_message_size_mib": 100,
                "max_output_size_mib": 120,
            },
        }))
        self.state.chmod(0o600)
        self.called = []

    def runner(self, argv, cwd):
        self.called.append(tuple(argv))
        args = " ".join(argv)
        outputs = {
            "rspamadm configtest": "config ok",
            "rspamadm configdump -m": "Modules enabled: opensigweave, other\n"
                                           "Modules disabled (failed): \n",
            "rspamd -v": "Rspamd version 4.2.3\n",
            "postconf -h smtpd_milters": "inet:rspamd-mailcow:11332\n",
            "postconf -h message_size_limit": str(125 * check.MIB),
        }
        for suffix, result in outputs.items():
            if args.endswith(suffix):
                return subprocess.CompletedProcess(argv, 0, stdout=result, stderr="")
        raise AssertionError("unexpected command")

    def inspect(self, runner=None):
        return check.inspect(self.root, self.state, SHA, 100, 120, runner or self.runner)

    def test_matching_configuration_can_only_authorize_manual_stage(self):
        status, report = self.inspect()
        self.assertEqual(status, 0, report)
        self.assertEqual(report["result"], "READY_FOR_MANUAL_STAGING_TEST_ONLY")
        self.assertEqual(report["rspamd_version"], "4.2.3")
        self.assertIsNone(report["rspamd_compatibility_warning"])
        self.assertTrue(report["checks"]["managed_file_hashes"])
        self.assertTrue(report["checks"]["rspamd_runtime_capabilities"])
        self.assertFalse(report["native_smtp_tested"])
        self.assertFalse(report["recipient_dkim_verified"])
        self.assertFalse(report["production_approved"])
        self.assertEqual(len(self.called), 5)
        self.assertNotIn("NEVER-LEAK-TEST-KEY", json.dumps(report))

        def packaged_version(argv, cwd):
            result = self.runner(argv, cwd)
            if argv[-2:] == ["rspamd", "-v"]:
                result.stdout = "Rspamd daemon version 4.2.3-1\n"
            return result
        status, packaged = self.inspect(packaged_version)
        self.assertEqual(status, 0, packaged)
        self.assertIsNone(packaged["rspamd_compatibility_warning"])

    def test_unknown_versions_need_full_runtime_capability_evidence(self):
        for version in ("4.3.2-dev", "5.0.0", "6.2.1-rc.3"):
            with self.subTest(version=version):
                def compatible(argv, cwd):
                    result = self.runner(argv, cwd)
                    if argv[-2:] == ["rspamd", "-v"]:
                        result.stdout = f"Rspamd daemon version {version}\n"
                    return result
                status, report = self.inspect(compatible)
                self.assertEqual(status, 0, report)
                self.assertEqual(report["rspamd_version"], version)
                self.assertIn("runtime capability checks passed", report["rspamd_compatibility_warning"])

        def malformed(argv, cwd):
            result = self.runner(argv, cwd)
            if argv[-2:] == ["rspamd", "-v"]:
                result.stdout = "Rspamd daemon version 4.3.x-dev\n"
            return result
        status, report = self.inspect(malformed)
        self.assertEqual(status, 1)
        self.assertFalse(report["checks"]["rspamd_version_observed"])
        self.assertIsNone(report["rspamd_compatibility_warning"])

        def incompatible(argv, cwd):
            result = self.runner(argv, cwd)
            if argv[-2:] == ["rspamd", "-v"]:
                result.stdout = "Rspamd daemon version 4.3.2-dev\n"
            if argv[-2:] == ["rspamadm", "configtest"]:
                result.returncode = 1
            return result
        status, report = self.inspect(incompatible)
        self.assertEqual(status, 1)
        self.assertFalse(report["checks"]["rspamd_runtime_capabilities"])
        self.assertIsNone(report["rspamd_compatibility_warning"])

    def test_changed_or_symlinked_adapter_is_not_a_pinned_revision(self):
        target = self.root / "data/conf/rspamd/lua/opensigweave_mime.lua"
        target.write_text("-- modified by unauthorized local operator")
        status, report = self.inspect()
        self.assertEqual(status, 1)
        self.assertFalse(report["checks"]["managed_file_hashes"])
        self.assertFalse(self.called)
        target.unlink()
        actual = self.root / "different.lua"
        actual.write_text("-- unrelated")
        target.symlink_to(actual)
        status, report = self.inspect()
        self.assertEqual(status, 1)
        self.assertFalse(report["checks"]["managed_file_hashes"])
        self.assertFalse(self.called)

    def test_missing_limits_never_count_as_100_mib(self):
        self.cfg.write_text(check.BEGIN + "\nopensigweave {\n}\n" + check.END)
        status, report = self.inspect()
        self.assertEqual(status, 1)
        self.assertFalse(report["checks"]["size_configuration_matches_state"])
        self.assertFalse(self.called)

    def test_duplicate_or_malformed_limits_block_without_exec(self):
        original = self.cfg.read_text()
        for replacement in (
            "max_message_size_mib = 100;\n max_message_size_mib = 100;",
            "max_message_size_mib = 0;",
            "max_message_size_mib = 150;",
            "max_message_size_mib = 99.5;",
            "max_message_size_mib = 99;\n max_output_size_mib = 98;",
        ):
            with self.subTest(replacement=replacement):
                self.cfg.write_text(original.replace(
                    "max_message_size_mib = 100;", replacement))
                status, _ = self.inspect()
                self.assertEqual(status, 1)
                self.assertFalse(self.called)
        self.cfg.write_text(original)

    def test_symlink_or_group_readable_state_is_rejected(self):
        self.state.chmod(0o640)
        status, _ = self.inspect()
        self.assertEqual(status, 1)
        self.state.chmod(0o600)
        other = self.root / "real.json"
        self.state.rename(other)
        self.state.symlink_to(other)
        status, _ = self.inspect()
        self.assertEqual(status, 1)
        self.assertFalse(self.called)

    def test_wrong_revision_and_incomplete_policy_fail_closed(self):
        status, _ = check.inspect(self.root, self.state, "b" * 40,
                                  100, 120, self.runner)
        self.assertEqual(status, 1)
        self.assertFalse(self.called)
        self.state.write_text(json.dumps({
            "root": str(self.root),
            "revision": SHA,
            "files": {source: "a" * 64 for source in check.REQUIRED_ADAPTER_FILES},
            "adapter_settings": {"max_message_size_mib": 100},
        }))
        status, _ = self.inspect()
        self.assertEqual(status, 1)
        self.assertFalse(self.called)

    def test_insufficient_postfix_max_message_is_blocked(self):
        def runner(argv, cwd):
            response = self.runner(argv, cwd)
            if argv[-1] == "message_size_limit":
                response.stdout = str(100 * check.MIB)
            return response
        status, report = check.inspect(self.root, self.state, SHA, 100, 120, runner)
        self.assertEqual(status, 1)
        self.assertFalse(report["checks"]["postfix_output_size"])

    def test_missing_rspamd_plugin_is_blocked(self):
        def runner(argv, cwd):
            response = self.runner(argv, cwd)
            if argv[-2:] == ["configdump", "-m"]:
                response.stdout = "Modules enabled: other\nModules disabled (failed): opensigweave\n"
            return response
        status, report = check.inspect(self.root, self.state, SHA, 100, 120, runner)
        self.assertEqual(status, 1)
        self.assertFalse(report["checks"]["rspamd_plugin_enabled"])

    def test_error_output_is_not_reflected(self):
        def runner(argv, cwd):
            return subprocess.CompletedProcess(argv, 1,
                stdout="SECRET-MUST-NOT-BE-PRINTED", stderr="NEVER-LEAK-TEST-KEY")
        status, report = check.inspect(self.root, self.state, SHA, 100, 120, runner)
        self.assertEqual(status, 1)
        self.assertNotIn("SECRET-MUST-NOT-BE-PRINTED", json.dumps(report))
        self.assertNotIn("NEVER-LEAK-TEST-KEY", json.dumps(report))

    def test_no_live_actions_in_code(self):
        source = (Path(__file__).parents[1] /
                  "adapters/mailcow/phase07_mailcow_preflight.py").read_text()
        self.assertNotIn("docker compose restart", source)
        self.assertNotIn("smtplib.SMTP", source)
        self.assertNotIn("docker compose up", source)


if __name__ == "__main__":
    unittest.main()
