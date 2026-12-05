"""Release version, main provenance, workflow and no-cost runner tests."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import release_tags


class VersionTests(unittest.TestCase):
    def test_alpha_sequence(self):
        self.assertEqual(release_tags.parse_release_tag("2026.11-alpha"),
                         ("2026.11-alpha", "alpha"))
        self.assertEqual(release_tags.parse_release_tag("2026.11-alpha1"),
                         ("2026.11-alpha1", "alpha"))
        self.assertEqual(release_tags.parse_release_tag("2026.11-alpha2"),
                         ("2026.11-alpha2", "alpha"))

    def test_beta_and_latest_are_separate(self):
        self.assertEqual(release_tags.parse_release_tag("2026.11-beta"),
                         ("2026.11-beta", "beta"))
        self.assertEqual(release_tags.parse_release_tag("2026.11-beta1"),
                         ("2026.11-beta1", "beta"))
        self.assertEqual(release_tags.parse_release_tag("2026.11"),
                         ("2026.11", "latest"))

    def test_rejects_invalid_versions(self):
        for invalid in (
            "2026.11-alpha0", "2026.11-alpha01", "2026.13-alpha",
            "2026.00", "v2026.11-alpha", "2026.11-rc",
            "2026.11-alpha-1", "2026.11-alpha;exit",
        ):
            with self.subTest(tag=invalid):
                with self.assertRaises(ValueError):
                    release_tags.parse_release_tag(invalid)

    @patch.object(release_tags, "github_get")
    def test_main_head_must_match_tag_commit(self, get):
        get.return_value = {"object": {"sha": "a" * 40}}
        self.assertTrue(release_tags.main_matches_sha("secret", "a" * 40))
        self.assertFalse(release_tags.main_matches_sha("secret", "b" * 40))

    @patch.object(release_tags, "github_get")
    def test_does_not_accept_dev_or_pr_checks(self, get):
        revision = "c" * 40
        get.return_value = {"workflow_runs": [
            {"head_sha": revision, "head_branch": "dev", "event": "push",
             "status": "completed", "conclusion": "success"},
            {"head_sha": revision, "head_branch": "main", "event": "pull_request",
             "status": "completed", "conclusion": "success"},
        ]}
        self.assertEqual(release_tags.workflow_state("secret", "tests.yml", revision),
                         "waiting")
        get.return_value["workflow_runs"].append(
            {"head_sha": revision, "head_branch": "main", "event": "push",
             "status": "completed", "conclusion": "success"}
        )
        self.assertEqual(release_tags.workflow_state("secret", "tests.yml", revision),
                         "success")

    def test_image_only_compose_and_explicit_build_overlay(self):
        root = Path(__file__).resolve().parents[1]
        release = (root / "compose.yaml").read_text()
        self.assertIn("ghcr.io/veiglbergtech/opensigweave:", release)
        self.assertNotIn("    build:", release)
        overlay = (root / "compose.build.yaml").read_text()
        self.assertIn("    build:", overlay)
        # Local builds are explicit (compose build / up --build); Alembic
        # one-off containers must not start another image build.
        self.assertIn("pull_policy: never", overlay)
        self.assertIn("org.opencontainers.image.revision:", overlay)

    def test_installer_publish_has_read_only_verifier_before_scoped_write_job(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/publish-release-installer.yml").read_text()
        verify, publish = workflow.split("  package:", 1)
        self.assertIn("  verify:", verify)
        self.assertNotIn("contents: write", verify)
        self.assertIn("ref: main", verify)
        self.assertIn("merge-base", verify)
        self.assertIn("GH_TOKEN: ${{ github.token }}", verify)
        self.assertIn("REVISION: ${{ steps.gate.outputs.revision }}", verify)
        self.assertNotIn('REVISION="$(git rev-parse HEAD)"', verify)
        self.assertIn("environment: ghcr-release", publish)
        self.assertIn("    needs: verify", publish)
        self.assertIn("contents: write", publish)
        self.assertIn("ref: ${{ needs.verify.outputs.revision }}", publish)
        self.assertIn("Reconfirm approved tag", publish)
        self.assertIn("Verify the already-published version-specific GHCR image", publish)
        self.assertNotIn("self-hosted", workflow)

    def test_release_publish_uses_separate_ephemeral_runner_and_approval(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/publish-ghcr.yml").read_text()
        self.assertEqual(workflow.count("    runs-on: ubuntu-latest"), 2)
        self.assertNotIn("self-hosted", workflow)
        self.assertIn("ref: main", workflow)
        self.assertIn("environment: ghcr-release", workflow)
        self.assertIn("needs: verify", workflow)
        self.assertIn("ref: ${{ needs.verify.outputs.revision }}", workflow)
        self.assertIn("scripts/release_tags.py", workflow)
        self.assertIn("Reconfirm tagged commit and protected main", workflow)
        self.assertNotIn("upload-artifact", workflow)
        self.assertIn("packages: write", workflow)
        self.assertNotIn("contents: write", workflow)

    @patch.object(release_tags.subprocess, 'check_output')
    def test_release_tag_matches_trusted_main_checkout(self, command):
        revision = 'a' * 40
        command.side_effect = [revision, revision]
        with patch.dict(release_tags.os.environ, {
            'GITHUB_REF_NAME': '2026.11-alpha',
            'GITHUB_REF': 'refs/tags/2026.11-alpha',
            'GITHUB_REPOSITORY': release_tags.REPOSITORY,
            'GH_TOKEN': 'test-token',
            'GITHUB_OUTPUT': '/dev/null',
        }):
            with patch.object(release_tags, 'wait_for_main_gates'):
                self.assertEqual(release_tags.main(), 0)

    @patch.object(release_tags.subprocess, 'check_output')
    def test_release_tag_differing_from_main_is_rejected(self, command):
        command.side_effect = ['a' * 40, 'b' * 40]
        with patch.dict(release_tags.os.environ, {
            'GITHUB_REF_NAME': '2026.11-alpha',
            'GITHUB_REF': 'refs/tags/2026.11-alpha',
            'GITHUB_REPOSITORY': release_tags.REPOSITORY,
            'GH_TOKEN': 'test-token',
        }):
            with patch.object(release_tags, 'wait_for_main_gates') as wait:
                self.assertEqual(release_tags.main(), 1)
                wait.assert_not_called()


if __name__ == "__main__":
    unittest.main()
