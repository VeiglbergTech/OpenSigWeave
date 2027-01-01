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
        self.assertEqual(release_tags.parse_release_tag("2026.11-sec1"),
                         ("2026.11-sec1", "latest"))
        self.assertEqual(release_tags.parse_release_tag("2026.11.1"),
                         ("2026.11.1", "latest"))
        self.assertEqual(release_tags.parse_release_tag("2026.11-sec1-rehearsal1"),
                         ("2026.11-sec1-rehearsal1", "rehearsal"))
        self.assertEqual(release_tags.parse_release_tag("2026.11.1-rehearsal2"),
                         ("2026.11.1-rehearsal2", "rehearsal"))
        self.assertEqual(release_tags.parse_release_tag("2026.11-rehearsal1"),
                         ("2026.11-rehearsal1", "rehearsal"))
        sec_info = release_tags.classify_release_tag("2026.11-sec1")
        self.assertEqual(sec_info["base_stable_tag"], "2026.11")
        self.assertTrue(sec_info["is_security_patch"])
        self.assertFalse(sec_info["is_rehearsal"])
        rehearsal_info = release_tags.classify_release_tag("2026.11-sec1-rehearsal1")
        self.assertEqual(rehearsal_info["alias"], "rehearsal")
        self.assertTrue(rehearsal_info["is_security_patch"])
        self.assertTrue(rehearsal_info["is_rehearsal"])

    def test_rejects_invalid_versions(self):
        for invalid in (
            "2026.11-alpha0", "2026.11-alpha01", "2026.13-alpha",
            "2026.00", "v2026.11-alpha", "2026.11-rc",
            "2026.11-alpha-1", "2026.11-alpha;exit",
            "2026.11-sec0", "2026.11-sec01", "2026.11-sec",
            "2026.11.0", "2026.11.01", "2026.11-rehearsal0",
            "2026.11-rehearsal", "2026.11-alpha1-rehearsal1",
            "2026.11-alpha-sec1", "2026.11-sec1.1", "2026.11.0-sec1",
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
                    ".github/workflows/release.yml").read_text()
        verifier, publisher = workflow.split("  verify_installer:\n", 1)[1].split(
            "  package:\n", 1)
        self.assertNotIn("contents: write", verifier)
        self.assertIn("ref: main", verifier)
        self.assertIn("merge-base", verifier)
        self.assertIn("GH_TOKEN: ${{ github.token }}", verifier)
        self.assertIn("REVISION: ${{ steps.gate.outputs.revision }}", verifier)
        self.assertNotIn('REVISION="$(git rev-parse HEAD)"', verifier)
        self.assertIn("environment: ghcr-release", publisher)
        self.assertIn("    needs: verify_installer", publisher)
        self.assertIn("contents: write", publisher)
        self.assertIn("ref: ${{ needs.verify_installer.outputs.revision }}", publisher)
        self.assertIn("Reconfirm approved tag", publisher)
        self.assertIn("Verify the already-published version-specific GHCR image", publisher)
        self.assertIn("github.event_name == 'release'", verifier)
        self.assertNotIn("self-hosted", workflow)

    def test_release_publish_uses_separate_ephemeral_runner_and_approval(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/release.yml").read_text()
        ghcr = workflow.split("  verify:\n", 1)[1].split("  verify_installer:\n", 1)[0]
        self.assertEqual(ghcr.count("    runs-on: ubuntu-latest"), 2)
        self.assertNotIn("self-hosted", workflow)
        self.assertIn("ref: main", ghcr)
        self.assertIn("environment: ghcr-release", ghcr)
        self.assertIn("needs: verify", ghcr)
        self.assertIn("ref: ${{ needs.verify.outputs.revision }}", ghcr)
        self.assertIn("scripts/release_tags.py", ghcr)
        self.assertIn("Reconfirm tagged commit and protected main", ghcr)
        self.assertNotIn("upload-artifact", ghcr)
        self.assertIn("packages: write", ghcr)
        self.assertNotIn("contents: write", ghcr)
        self.assertIn("github.event_name == 'push'", ghcr)
        self.assertNotIn("  pull_request:", workflow)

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


    @patch.object(release_tags.subprocess, 'run')
    def test_security_tag_ancestry_checks(self, run_cmd):
        base_sha = 'a' * 40
        patch_sha = 'b' * 40
        run_cmd.side_effect = [
            type('P', (), {'returncode': 0, 'stdout': base_sha + '\n'})(),
            type('P', (), {'returncode': 0, 'stdout': ''})(),
        ]
        self.assertEqual(
            release_tags.verify_security_tag_ancestry('2026.11-sec1', patch_sha),
            base_sha,
        )
        run_cmd.side_effect = [
            type('P', (), {'returncode': 1, 'stdout': ''})(),
        ]
        with self.assertRaisesRegex(RuntimeError, 'requires existing base stable tag'):
            release_tags.verify_security_tag_ancestry('2026.11-sec1', patch_sha)
        run_cmd.side_effect = [
            type('P', (), {'returncode': 1, 'stdout': ''})(),
        ]
        self.assertIsNone(
            release_tags.verify_security_tag_ancestry('2026.11-sec1-rehearsal1', patch_sha)
        )
        run_cmd.side_effect = [
            type('P', (), {'returncode': 0, 'stdout': base_sha + '\n'})(),
        ]
        with self.assertRaisesRegex(RuntimeError, 'patched commit beyond'):
            release_tags.verify_security_tag_ancestry('2026.11-sec1', base_sha)
        run_cmd.side_effect = [
            type('P', (), {'returncode': 0, 'stdout': base_sha + '\n'})(),
            type('P', (), {'returncode': 1, 'stdout': ''})(),
        ]
        with self.assertRaisesRegex(RuntimeError, 'does not descend from'):
            release_tags.verify_security_tag_ancestry('2026.11.1-sec1', patch_sha)

    def test_dual_arch_manifest_verification_atomic_alias_and_watch(self):
        root = Path(__file__).resolve().parents[1]
        release_yml = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")
        publish_amd64, rest = release_yml.split("  publish_amd64:\n", 1)[1].split("  publish_arm64:\n", 1)
        publish_arm64, publish_tail = rest.split("  publish:\n", 1)
        publish = publish_tail.split("  verify_installer:\n", 1)[0]
        self.assertIn("runs-on: ubuntu-24.04", publish_amd64)
        self.assertIn("runs-on: ubuntu-24.04-arm", publish_arm64)
        for leg in (publish_amd64, publish_arm64):
            self.assertIn("needs: verify", leg)
            self.assertIn("environment: ghcr-release", leg)
            self.assertIn('docker manifest inspect "$IMAGE_NAME:$VERSION"', leg)
            self.assertNotIn('docker manifest inspect "$IMAGE_NAME:$VERSION-$ARCH"', leg)
            self.assertIn("manifest_digest: ${{ steps.push.outputs.manifest_digest }}", leg)
            self.assertIn("config_digest: ${{ steps.push.outputs.config_digest }}", leg)
            self.assertIn("scripts/verify_release_manifest.py verify-local-evidence", leg)
            self.assertIn("scripts/verify_release_manifest.py verify-pushed-arch", leg)
            self.assertIn('--github-output "$GITHUB_OUTPUT"', leg)
        self.assertIn("needs: [verify, publish_amd64, publish_arm64]", publish)
        self.assertNotIn("environment: ghcr-release", publish)
        self.assertIn("EXPECTED_AMD64_MANIFEST_DIGEST: ${{ needs.publish_amd64.outputs.manifest_digest }}", publish)
        self.assertIn("EXPECTED_AMD64_CONFIG_DIGEST: ${{ needs.publish_amd64.outputs.config_digest }}", publish)
        self.assertIn("EXPECTED_ARM64_MANIFEST_DIGEST: ${{ needs.publish_arm64.outputs.manifest_digest }}", publish)
        self.assertIn("EXPECTED_ARM64_CONFIG_DIGEST: ${{ needs.publish_arm64.outputs.config_digest }}", publish)
        self.assertIn('--expected-manifest-digest "$expected_manifest"', publish)
        self.assertIn("verify-multiarch-index", publish)
        self.assertIn("verify-alias-parity", publish)
        self.assertLess(
            publish.index("verify-multiarch-index"),
            publish.index('docker buildx imagetools create -t "$IMAGE_NAME:$ALIAS"'),
        )
        self.assertIn("scripts/security_release_train.py lead-time", publish)
        self.assertIn('wc -l)" -eq 15', release_yml)

        security_yml = (root / ".github/workflows/security.yml").read_text(encoding="utf-8")
        self.assertIn("cron: '*/30 * * * *'", security_yml)
        self.assertIn("cancel-in-progress: true", security_yml)
        self.assertIn("tumbleweed-security-watch:", security_yml)
        watch_job = security_yml.split("  tumbleweed-security-watch:\n", 1)[1]
        self.assertIn("scripts/security_release_train.py monitor", watch_job)
        for forbidden in ("packages: write", "contents: write", "docker push", "git tag"):
            self.assertNotIn(forbidden, watch_job)


if __name__ == "__main__":
    unittest.main()
