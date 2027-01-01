"""Regression gates for optional, targeted post-update image cleanup."""
from __future__ import annotations

from contextlib import nullcontext, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, call

from scripts import lifecycle_cleanup as cleanup
from scripts.lifecycle_metadata import atomic_write


def records():
    before = {
        "schema": 1,
        "channel": "beta",
        "version": "2026.12-beta",
        "git_commit": "a" * 40,
        "image_id": "sha256:" + "a" * 64,
        "registry_digest": None,
        "database_schema_version": "0012",
        "filesystem_layout_version": "1",
        "effective_compose_sha256": "b" * 64,
        "compose_project": "osw-example",
        "last_successful_operation": "install",
    }
    after = {**before, "git_commit": "c" * 40,
             "image_id": "sha256:" + "c" * 64,
             "last_successful_operation": "update"}
    return before, after


class CleanupEligibilityTests(unittest.TestCase):
    def test_only_same_channel_schema_layout_and_project_are_eligible(self):
        old, current = records()
        self.assertIsNone(cleanup.eligibility(old, current))
        for changed in (
            {"channel": "stable"},
            {"version": "2026.11-beta"},
            {"image_id": old["image_id"]},
            {"compose_project": "foreign"},
            {"database_schema_version": "0023"},
            {"filesystem_layout_version": "2"},
        ):
            with self.subTest(changed=changed):
                self.assertIsNotNone(cleanup.eligibility(old, {**current, **changed}))
        self.assertIsNotNone(cleanup.eligibility(
            {**old, "channel": "stable"}, {**current, "channel": "stable"}))

    def test_interactive_confirmation_requires_exact_yes(self):
        old, current = records()
        for answer in ("", "n", "N", "yes", "no", " y "):
            # In non-destructive mode only a single literal y authorizes.
            with self.subTest(answer=answer), patch.object(cleanup, "_safe_remove") as remove:
                result = cleanup.offer_cleanup(
                    old, current, metadata_path=Path("/unneeded"),
                    journal_path=Path("/unneeded"), interactive=True,
                    prompt=lambda _: answer,
                )
                if answer == " y ":
                    self.assertEqual(result, "removed")
                    remove.assert_called_once()
                else:
                    self.assertEqual(result, "retained")
                    remove.assert_not_called()

    def test_default_noninteractive_and_eof_never_delete(self):
        old, current = records()
        with patch.object(cleanup, "_safe_remove") as remove:
            self.assertEqual(cleanup.offer_cleanup(
                old, current, metadata_path=Path("/unneeded"),
                journal_path=Path("/unneeded"), interactive=False,
                prompt=lambda _: "y",
            ), "retained")
            self.assertEqual(cleanup.offer_cleanup(
                old, current, metadata_path=Path("/unneeded"),
                journal_path=Path("/unneeded"), interactive=True,
                prompt=lambda _: (_ for _ in ()).throw(EOFError()),
            ), "retained")
            remove.assert_not_called()

    def test_explicit_cleanup_is_opt_in_even_without_tty(self):
        old, current = records()
        with patch.object(cleanup, "_safe_remove") as remove:
            self.assertEqual(cleanup.offer_cleanup(
                old, current, metadata_path=Path("/unneeded"),
                journal_path=Path("/unneeded"), explicit=True,
                interactive=False,
            ), "removed")
            remove.assert_called_once()

    def test_failed_cleanup_never_changes_completed_operation_result(self):
        old, current = records()
        output = StringIO()
        with patch.object(cleanup, "_safe_remove", side_effect=RuntimeError("secret details")), redirect_stdout(output):
            self.assertEqual(cleanup.offer_cleanup(
                old, current, metadata_path=Path("/unneeded"),
                journal_path=Path("/unneeded"), explicit=True,
            ), "retained")
        self.assertIn("OSW-CLN-004", output.getvalue())
        self.assertNotIn("secret details", output.getvalue())

    def test_scoped_cleanup_prompt_warns_before_default_no_confirmation(self):
        old, current = records()
        output = StringIO()

        def decline(question):
            self.assertIn("local quick-recovery option", output.getvalue())
            self.assertIn("previous OpenSigWeave Beta application image", question)
            self.assertTrue(question.strip().endswith("[y/N]"))
            return ""

        with patch.object(cleanup, "_safe_remove") as remove, redirect_stdout(output):
            self.assertEqual(cleanup.offer_cleanup(
                old, current, metadata_path=Path("/unneeded"), journal_path=Path("/unneeded"),
                interactive=True, prompt=decline,
            ), "retained")
        remove.assert_not_called()

    def test_bounded_cleanup_reasons_are_reported(self):
        old, current = records()
        for error, code in (
            (cleanup.CleanupRefused("A stopped container still uses the image"), "OSW-CLN-002"),
            (cleanup.ImageRemovalFailed("Docker rejected the non-forced removal"), "OSW-CLN-003"),
        ):
            with self.subTest(code=code):
                output = StringIO()
                with patch.object(cleanup, "_safe_remove", side_effect=error), redirect_stdout(output):
                    self.assertEqual(cleanup.offer_cleanup(
                        old, current, metadata_path=Path("/unneeded"), journal_path=Path("/unneeded"), explicit=True,
                    ), "retained")
                self.assertIn(code, output.getvalue())
                self.assertIn(str(error), output.getvalue())


class CleanupDockerSafetyTests(unittest.TestCase):
    def _invoke(self, *, retained_tags="null", retained_digests="null",
                additional_container=False, old_revision_override=None,
                interrupted=False, dirty_metadata=False, health_error=None):
        old, current = records()
        docker_calls = []
        old_id = old["image_id"]
        current_id = current["image_id"]
        cid = "b" * 64
        stopped_id = "d" * 64

        def docker(*args):
            docker_calls.append(args)
            if args[:2] == ("image", "inspect"):
                selector = args[3]
                if selector == "{{.Id}}":
                    return old_id
                if selector == '{{ index .Config.Labels "org.opencontainers.image.revision" }}':
                    return old_revision_override or old["git_commit"]
                if selector == '{{range .Config.Env}}{{println .}}{{end}}':
                    return ("OSW_RELEASE_SHA=" + old["git_commit"]
                            + "\nOSW_RELEASE_TAG=2026.12-beta")
                if selector == "{{json .RepoTags}}":
                    return retained_tags
                if selector == "{{json .RepoDigests}}":
                    return retained_digests
                raise AssertionError(args)
            if args[:2] == ("container", "ls"):
                return cid + ("\n" + stopped_id if additional_container else "")
            if args[:2] == ("container", "inspect"):
                return old_id if args[-1] == stopped_id else current_id
            if args[:2] == ("image", "rm"):
                if args != ("image", "rm", old_id):
                    raise AssertionError("Unsafe image deletion " + repr(args))
                return old_id
            raise AssertionError("Unexpected Docker invocation: " + repr(args))

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / ".opensigweave"
            file = folder / "lifecycle.json"
            journal = folder / "lifecycle-transaction.json"
            atomic_write(file, {**current, "image_id": old_id} if dirty_metadata else current)
            if interrupted:
                journal.write_text("pending", encoding="utf-8")
            with patch.dict("os.environ", {}, clear=True), patch.object(
                    cleanup.host, "exclusive_lock", return_value=nullcontext()), patch.object(
                    cleanup, "read_update_journal", return_value=None), patch.object(
                    cleanup.host, "bundle_mode", return_value=False), patch.object(
                    cleanup.host, "current_channel", return_value="beta"), patch.object(
                    cleanup.host, "pristine"), patch.object(
                    cleanup.host, "current_sha", return_value=current["git_commit"]), patch.object(
                    cleanup.host, "git", return_value="") as git, patch.object(
                    cleanup.host, "parse_env", return_value={}), patch.object(
                    cleanup.host, "healthcheck", side_effect=health_error), patch.object(
                    cleanup.host, "compose", return_value=cid), patch.object(
                    cleanup.host, "docker", side_effect=docker):
                status = cleanup.offer_cleanup(
                    old, current, metadata_path=file,
                    journal_path=journal, explicit=True,
                )
            return status, docker_calls, git.call_args_list

    def test_host_command_failures_report_a_fixed_reason_without_details(self):
        failure = cleanup.host.DeploymentError("docker failed: secret details")
        with self.assertRaises(cleanup.CleanupRefused) as raised:
            with cleanup._refusal("Previous image is missing or Docker could not inspect it"):
                raise failure
        self.assertEqual(str(raised.exception), "Previous image is missing or Docker could not inspect it")

        with redirect_stdout(StringIO()) as output:
            status, actions, _ = self._invoke(health_error=failure)
        self.assertEqual(status, "retained")
        self.assertIn("OSW-CLN-002", output.getvalue())
        self.assertIn("Running deployment did not pass its health checks", output.getvalue())
        self.assertNotIn("secret details", output.getvalue())
        self.assertFalse(any(action[:2] == ("image", "rm") for action in actions))

    def test_deletes_only_unreferenced_untagged_previous_image(self):
        status, actions, git_calls = self._invoke()
        self.assertEqual(status, "removed")
        self.assertEqual(actions.count(("image", "rm", "sha256:" + "a" * 64)), 1)
        self.assertEqual(git_calls, [call("cat-file", "-e", "a" * 40 + "^{commit}")])
        self.assertNotIn(("image", "prune"), actions)

    def test_dangling_docker_placeholder_is_not_a_named_retained_tag(self):
        status, actions, _ = self._invoke(retained_tags='["<none>:<none>"]')
        self.assertEqual(status, "removed")
        self.assertIn(("image", "rm", "sha256:" + "a" * 64), actions)

    def test_keeps_previous_image_when_any_stopped_container_uses_it(self):
        status, actions, _ = self._invoke(additional_container=True)
        self.assertEqual(status, "retained")
        self.assertFalse(any(args[:2] == ("image", "rm") for args in actions))

    def test_keeps_retained_tags_or_registry_digests(self):
        for overrides in ({"retained_tags": '["opensigweave-beta:old"]'},
                          {"retained_digests": '["ghcr.io/veiglbergtech/opensigweave@sha256:abc"]'}):
            with self.subTest(overrides=overrides):
                status, actions, _ = self._invoke(**overrides)
                self.assertEqual(status, "retained")
                self.assertFalse(any(args[:2] == ("image", "rm") for args in actions))

    def test_rejects_mismatched_release_provenance(self):
        status, actions, _ = self._invoke(old_revision_override="d" * 40)
        self.assertEqual(status, "retained")
        self.assertFalse(any(args[:2] == ("image", "rm") for args in actions))

    def test_rejects_pending_journal_or_changed_persisted_metadata(self):
        for variant in ({"interrupted": True}, {"dirty_metadata": True}):
            with self.subTest(variant=variant):
                status, actions, _ = self._invoke(**variant)
                self.assertEqual(status, "retained")
                self.assertFalse(any(args[:2] == ("image", "rm") for args in actions))


if __name__ == "__main__":
    unittest.main()
