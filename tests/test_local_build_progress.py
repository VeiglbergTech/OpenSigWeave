"""Focused regressions for safe live local image-build progress."""
from __future__ import annotations

from io import StringIO
from pathlib import Path
import os
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import deploy_common as common


class LocalBuildProgressTests(unittest.TestCase):
    def test_build_phase_reports_only_structured_buildkit_steps(self):
        self.assertEqual(
            common._compose_build_phase(
                "#5 [opensigweave 2/6] RUN synthetic-build-detail"
            ),
            "BuildKit step 2/6",
        )
        self.assertEqual(
            common._compose_build_phase(
                "#1 [internal] load build definition from synthetic-private-path"
            ),
            "Preparing build context",
        )
        self.assertIsNone(
            common._compose_build_phase("synthetic-build-detail with no progress marker")
        )

    def test_noninteractive_progress_is_live_static_and_secret_safe(self):
        output = StringIO()
        command = (
            sys.executable,
            "-c",
            "print('#5 [opensigweave 2/6] RUN synthetic-build-detail', flush=True)",
        )
        with patch.object(common.sys, "stdout", output):
            result = common.run_with_progress(*command, timeout=5)
        rendered = output.getvalue()
        self.assertEqual(result, "")
        self.assertIn("BuildKit step 2/6", rendered)
        self.assertIn("elapsed", rendered)
        self.assertNotIn("synthetic-build-detail", rendered)
        self.assertNotIn("\r", rendered)

    def test_interactive_progress_uses_an_ascii_spinner(self):
        class TerminalOutput(StringIO):
            def isatty(self):
                return True

        output = TerminalOutput()
        command = (
            sys.executable,
            "-c",
            "print('#5 [opensigweave 2/6] RUN synthetic-build-detail', flush=True)",
        )
        with patch.object(common.sys, "stdout", output):
            common.run_with_progress(*command, timeout=5)
        rendered = output.getvalue()
        self.assertRegex(rendered, r"\rBuild [|/\\-]")
        self.assertNotIn("synthetic-build-detail", rendered)

    def test_compose_streams_only_local_build_actions(self):
        with patch.dict(os.environ, {"COMPOSE_FILE": "compose.yaml"}), \
             patch.object(common, "run_with_progress", return_value="") as progress, \
             patch.object(common, "docker", return_value="") as captured:
            common.compose("build", "--pull", "opensigweave", timeout=3600)
            first = progress.call_args
            self.assertIn("--progress=plain", first.args)
            self.assertIn("--ansi=never", first.args)
            self.assertEqual(first.kwargs["timeout"], 3600)

            common.compose("up", "-d", "--build", "--wait", "opensigweave", timeout=1800)
            self.assertEqual(progress.call_count, 2)
            self.assertIn("--progress=plain", progress.call_args.args)
            self.assertEqual(progress.call_args.kwargs["timeout"], 1800)

            common.compose("config", "--quiet", timeout=120)
            captured.assert_called_once_with("compose", "config", "--quiet", timeout=120)

    def test_failure_and_timeout_keep_deployment_exit_code_without_echoing_output(self):
        failure_output = StringIO()
        with patch.object(common.sys, "stdout", failure_output):
            with self.assertRaises(common.DeploymentError) as failure:
                common.run_with_progress(
                    sys.executable,
                    "-c",
                    "import sys; print('synthetic-build-detail'); sys.exit(7)",
                    timeout=5,
                )
        self.assertEqual(failure.exception.code, 3)
        self.assertNotIn("synthetic-build-detail", failure_output.getvalue())
        self.assertNotIn("synthetic-build-detail", str(failure.exception))

        timeout_output = StringIO()
        with patch.object(common.sys, "stdout", timeout_output):
            with self.assertRaises(common.DeploymentError) as timeout:
                common.run_with_progress(
                    sys.executable,
                    "-c",
                    "import time; time.sleep(2)",
                    timeout=0.1,
                )
        self.assertEqual(timeout.exception.code, 3)


if __name__ == "__main__":
    unittest.main()
