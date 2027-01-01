"""Conservative, post-commit cleanup of one superseded OSW application image.

A successful deployment MUST NOT be rolled back because cleanup cannot run.
The Docker daemon is the final authority: never force removal or prune.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import sys
from typing import Callable

try:
    from scripts import deploy_common as host
    from scripts.lifecycle_metadata import read as read_metadata
    from scripts.lifecycle_legacy import read_update_journal
except ImportError:
    import deploy_common as host
    from lifecycle_metadata import read as read_metadata
    from lifecycle_legacy import read_update_journal

IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}\Z")
COMMIT = re.compile(r"[a-f0-9]{40}\Z")
CONTAINER_ID = re.compile(r"[a-f0-9]{12,64}\Z")
OVERRIDES = (
    "OSW_IMAGE_REF", "OSW_LOCAL_IMAGE", "OSW_PULL_POLICY", "COMPOSE_FILE",
    "COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_CONTEXT",
)


class CleanupRefused(ValueError):
    """Old image cannot be deleted with verified, same-channel provenance."""


class ImageRemovalFailed(CleanupRefused):
    """Docker could not complete the non-forced image removal."""


@contextmanager
def _refusal(reason: str):
    """Replace a host command failure with a fixed reason, never its output."""
    try:
        yield
    except host.DeploymentError:
        raise CleanupRefused(reason) from None


def eligibility(previous: dict, installed: dict) -> str | None:
    """Return a refusal reason, or None for a candidate worth checking.

    This is only preliminary filtering. Eligibility does NOT authorize Docker
    deletion: the live checks must be rerun under the deployment lock.
    """
    if previous.get("channel") not in ("beta", "stable") or previous.get("channel") != installed.get("channel"):
        return "Different release channels; retain the previous channel image"
    old_id, active_id = previous.get("image_id"), installed.get("image_id")
    if not isinstance(old_id, str) or not IMAGE_ID.fullmatch(old_id):
        return "Missing verified previous image identity"
    if not isinstance(active_id, str) or not IMAGE_ID.fullmatch(active_id):
        return "Missing verified active image identity"
    if old_id == active_id:
        return "The installed image ID did not change"
    if not isinstance(previous.get("git_commit"), str) or not COMMIT.fullmatch(previous["git_commit"]):
        return "Previous source revision has no verified identity"
    if not isinstance(installed.get("git_commit"), str) or not COMMIT.fullmatch(installed["git_commit"]):
        return "Active source revision has no verified identity"
    if (not previous.get("compose_project")
            or previous["compose_project"] != installed.get("compose_project")):
        return "Compose project changed; previous image may belong to another installation"
    if previous.get("filesystem_layout_version") != installed.get("filesystem_layout_version"):
        return "Filesystem layout changed; preserve the recovery image"
    if previous.get("database_schema_version") != installed.get("database_schema_version"):
        return "Database schema changed; preserve the recovery image"
    # No approved Stable registry artifact/digest recovery path yet. Avoid
    # misleading Stable cleanup support until a published Stable exists.
    if previous["channel"] == "stable":
        return "Stable image cleanup requires independently verified digest recovery support"
    if any(record.get("version") != host.BETA_ENGINE_TAG for record in (previous, installed)):
        return "Unverified Beta release version; retain the recovery image"
    return None


def _json_image_field(image: str, template: str) -> list:
    raw = host.docker("image", "inspect", "--format", template, image).strip()
    value = json.loads(raw)
    if value is None:
        return []
    if not isinstance(value, list):
        raise CleanupRefused("Cannot verify retained image references")
    return value


def _assert_unreferenced(image: str) -> None:
    # Docker's list includes stopped as well as running containers, across
    # every Compose project. A hidden or malformed ID must fail closed.
    containers = host.docker("container", "ls", "--all", "--quiet", "--no-trunc").splitlines()
    if len(containers) > 1024:
        raise CleanupRefused("Cannot safely inventory all Docker containers")
    for cid in containers:
        if not CONTAINER_ID.fullmatch(cid):
            raise CleanupRefused("Cannot verify Docker container inventory")
        actual = host.docker("container", "inspect", "--format", "{{.Image}}", cid).strip()
        if not IMAGE_ID.fullmatch(actual):
            raise CleanupRefused("Cannot verify a container's immutable image identity")
        if actual == image:
            raise CleanupRefused("Another running or stopped container still uses the previous image")


def _safe_remove(previous: dict, installed: dict, metadata_path: Path, journal_path: Path) -> None:
    reason = eligibility(previous, installed)
    if reason:
        raise CleanupRefused(reason)
    with host.exclusive_lock():
        if journal_path.exists() or journal_path.is_symlink() or read_update_journal() is not None:
            raise CleanupRefused("Unresolved deployment journal; recovery image retained")
        persisted = read_metadata(metadata_path)
        if persisted is None:
            raise CleanupRefused("Installed lifecycle metadata missing")
        for field in ("channel", "version", "git_commit", "image_id", "database_schema_version",
                      "filesystem_layout_version", "effective_compose_sha256", "compose_project"):
            if persisted.get(field) != installed.get(field):
                raise CleanupRefused("Installed lifecycle identity changed after successful update")
        if any(key in os.environ for key in OVERRIDES):
            raise CleanupRefused("Unsafe external Docker/Compose environment override")
        if host.bundle_mode() or host.current_channel() != "beta":
            raise CleanupRefused("No verified Beta source checkout for image recovery")
        host.pristine()
        if host.current_sha() != installed["git_commit"]:
            raise CleanupRefused("Installed source revision no longer matches Git checkout")
        # Ensure the previous Git object is still available for an exact
        # manual rebuild. This alone does not establish schema compatibility.
        with _refusal("Previous source commit is unavailable for a manual rebuild"):
            host.git("cat-file", "-e", previous["git_commit"] + "^{commit}")
        environment = host.parse_env(host.ROOT / ".env")
        with _refusal("Running deployment did not pass its health checks"):
            host.healthcheck(environment)
        current_container = host.compose("ps", "-q", "opensigweave").strip()
        if not CONTAINER_ID.fullmatch(current_container):
            raise CleanupRefused("Cannot identify healthy running application container")
        active_id = host.docker(
            "container", "inspect", "--format", "{{.Image}}", current_container
        ).strip()
        if active_id != installed["image_id"]:
            raise CleanupRefused("Active container does not use the committed image identity")
        old_id = previous["image_id"]
        with _refusal("Previous image is missing or Docker could not inspect it"):
            actual_id = host.docker("image", "inspect", "--format", "{{.Id}}", old_id).strip()
        if actual_id != old_id:
            raise CleanupRefused("Previous immutable image identity could not be verified")
        revision = host.docker(
            "image", "inspect", "--format",
            '{{ index .Config.Labels "org.opencontainers.image.revision" }}', old_id,
        ).strip()
        variables = host.docker(
            "image", "inspect", "--format",
            '{{range .Config.Env}}{{println .}}{{end}}', old_id,
        ).splitlines()
        if (revision != previous["git_commit"]
                or "OSW_RELEASE_SHA=" + previous["git_commit"] not in variables
                or "OSW_RELEASE_TAG=" + host.BETA_ENGINE_TAG not in variables):
            raise CleanupRefused("Previous image lacks verified OSW Beta release provenance")
        # Retained named tags or registry digests are part of another
        # deployment's recovery references, even when no container uses them.
        for template in ("{{json .RepoTags}}", "{{json .RepoDigests}}"):
            refs = _json_image_field(old_id, template)
            # Docker sometimes renders a dangling image as <none>:<none>
            # instead of an empty RepoTags array. This is not a retained tag.
            placeholder = "<none>:<none>" if "RepoTags" in template else "<none>@<none>"
            if any(not isinstance(ref, str) or ref != placeholder for ref in refs):
                raise CleanupRefused("Previous image still has a named tag or registry digest")
        _assert_unreferenced(old_id)
        # Recheck just before a targeted deletion. Docker image rm without
        # --force will also reject a concurrent container reference.
        _assert_unreferenced(old_id)
        try:
            host.docker("image", "rm", old_id)
        except host.DeploymentError:
            raise ImageRemovalFailed("Docker rejected the non-forced removal of the previous image") from None


def offer_cleanup(
    previous: dict,
    installed: dict,
    *,
    metadata_path: Path,
    journal_path: Path,
    explicit: bool = False,
    interactive: bool | None = None,
    prompt: Callable[[str], str] = input,
) -> str:
    """Prompt for one safe removal only AFTER a verified metadata commit.

    Return retained/removed. Any cleanup refusal or Docker error is
    non-fatal to the already successful deployment.
    """
    reason = eligibility(previous, installed)
    if reason:
        host.info("OSW-CLN-001 · Previous image retained: " + reason)
        return "retained"
    if not explicit:
        if interactive is None:
            interactive = sys.stdin.isatty()
        if not interactive:
            host.info("Previous image retained. No cleanup was authorized in this non-interactive session.")
            return "retained"
        host.warn("Removing this image removes the local quick-recovery option for the previous Beta revision.")
        try:
            if prompt("Remove the previous OpenSigWeave Beta application image if it is unused? [y/N] ").strip().lower() != "y":
                host.info("Previous image retained.")
                return "retained"
        except (EOFError, KeyboardInterrupt):
            host.info("Previous image retained.")
            return "retained"
    else:
        host.warn("Removing this image removes the local quick-recovery option for the previous Beta revision.")
    try:
        _safe_remove(previous, installed, metadata_path, journal_path)
    except ImageRemovalFailed as error:
        host.warn(f"OSW-CLN-003 · Previous image retained: {error}")
        return "retained"
    except CleanupRefused as error:
        host.warn(f"OSW-CLN-002 · Previous image retained: {error}")
        return "retained"
    except Exception:
        # Never leak Docker stderr or secrets, and never undo a successful
        # deployment because an optional cleanup couldn't be performed.
        host.warn("OSW-CLN-004 · Previous image retained: cleanup verification did not complete")
        return "retained"
    host.ok("Removed the unused, verified previous OpenSigWeave Beta application image")
    return "removed"
