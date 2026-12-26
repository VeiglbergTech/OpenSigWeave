"""Engine-owned host preferences and copy-only, verified administrative commands."""
from __future__ import annotations

from pathlib import PurePosixPath
import re
import shlex
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.adapter_runtime import AdapterSettings, digest
from core.adapter_manifest import REPOSITORY, COMMIT, VERSION, MAX_FILE

ACTIONS = ("install", "update", "sync", "status", "verify", "rollback", "uninstall", "uninstall-all", "repair")
Action = Literal["install", "update", "sync", "status", "verify", "rollback", "uninstall", "uninstall-all", "repair"]
SCRIPT = "adapters/mailcow/osw-adapter.sh"
DEFAULT_MAILCOW_ROOT = "/opt/mailcow"


class HostSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    root: str = Field(default=DEFAULT_MAILCOW_ROOT, max_length=512)
    policy_sync_interval_seconds: int = Field(default=30, ge=30, le=3600)
    adapter_settings: AdapterSettings | None = None

    @field_validator("root")
    @classmethod
    def validate_root(cls, value: str) -> str:
        value = value.strip() or DEFAULT_MAILCOW_ROOT
        if value and not value.startswith("//"):
            value = value.rstrip("/") or "/"
        if value and (not re.fullmatch(r"/[A-Za-z0-9_./-]+", value)
                      or value.startswith("//") or ".." in PurePosixPath(value).parts
                      or str(PurePosixPath(value)) != value or value == "/"):
            raise ValueError("Invalid absolute Mailcow directory")
        return value


def host_settings(value) -> HostSettings:
    """Read only current preferences from an older persisted JSON record."""
    if value is None:
        return HostSettings()
    if not isinstance(value, dict):
        raise ValueError("Invalid saved host settings")
    return HostSettings.model_validate({key: value[key] for key in HostSettings.model_fields if key in value})


class CommandRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Action
    config_revision: str = Field(pattern=r"^[a-f0-9]{64}$", min_length=64, max_length=64)
    source_commit: str | None = Field(default=None, pattern=r"^[a-f0-9]{40}$", min_length=40, max_length=40)
    content_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$", min_length=64, max_length=64)


def legacy_summary(stored, root, *, now):
    """Keep the old host binding and timestamps, never promote legacy trust."""
    result = {"status": "not_reported", "installation_state": "unknown", "integrity": "unknown",
              "configuration_status": "unknown", "compatibility": "not_currently_verified",
              "update_status": "unknown", "update_available": None,
              "smtp_verified": False, "evidence": "host_self_reported"}
    if not stored:
        return result
    from core.adapter_status import AdapterStatusReport, root_digest
    try:
        report = AdapterStatusReport.model_validate(stored["report"])
        received = stored["received_at"]
        if type(received) is not int or not 0 < received <= now + 300:
            return dict(result, status="invalid_evidence")
        if stored.get("conflict"):
            return dict(result, status="host_conflict")
        if not root or report.root_sha256 != root_digest(root):
            return dict(result, status="configuration_changed")
        return dict(result, status="stale" if now-received > 900 else "legacy_reported",
                    installation_state="legacy", reported_at=report.observed_at, last_contact_at=received,
                    installed_revision=report.revision, policy_version=report.policy_version,
                    sync_result=stored.get("last_sync_result"), last_successful_sync_at=stored.get("last_successful_sync_at"))
    except (ValueError, KeyError, TypeError, AttributeError):
        return dict(result, status="invalid_evidence")


def command_options(desired, target, report, *, key_available: bool):
    """Descriptors only: no credential, script body or executable command."""
    options = dict.fromkeys(ACTIONS, False)
    if not desired:
        return options, "Save a valid Mailcow directory and Engine HTTPS endpoint."
    for action in ACTIONS[2:]:
        if action != "repair":
            options[action] = True
    if report.get("status") in ("host_conflict", "invalid_evidence"):
        return options, "Review the reported host binding before installing or updating."
    if report.get("update_status") == "channel_mismatch" or (target and report.get("channel") and report["channel"] != target.get("channel")):
        return options, "Review the installed channel on the host before installing or updating."
    if not target or not target.get("manifest_verified"):
        return options, "The Engine source manifest is unavailable or invalid."
    if not target.get("installable"):
        return options, "Installation is not released for this Engine build."
    if not key_available:
        return options, "The Engine credential is unavailable."
    options["repair"] = True
    if report.get("update_status") == "local_review_required":
        return options, "Integrity requires review. Repair can replace owned files from the verified Engine source."
    options["install"] = True
    options["update"] = True
    return options, "Beta testing enabled — not approved for production."


def command_blocker_code(desired, target, report, *, key_available):
    """Classify a rejected command without weakening command_options gates."""
    if not desired:
        return "missing_configuration"
    if report.get("status") in ("host_conflict", "invalid_evidence"):
        return "host_binding"
    if report.get("update_status") == "channel_mismatch" or (
            target and report.get("channel") and report["channel"] != target.get("channel")):
        return "channel_mismatch"
    if not target or not target.get("manifest_verified"):
        return "manifest_unavailable"
    if not target.get("installable"):
        return "channel_unavailable"
    if not key_available:
        return "credential_unavailable"
    if report.get("update_status") == "local_review_required":
        return "integrity_review"
    return "command_unavailable"


def local_command(root, action):
    if action not in ACTIONS[1:] or HostSettings(root=root).root != root or not root:
        raise ValueError("Invalid local command")
    command = "sudo -- " + shlex.quote(root + "/osw-adapter.sh")
    return command + (" uninstall --all" if action == "uninstall-all" else " " + action)


def install_command(desired, manifest, *, action="install", replace_credential=False):
    """Render the exact-source, three-line install/repair/update block. It never contains a token."""
    if action not in ("install", "repair", "update"):
        raise ValueError("Invalid bootstrap action")
    if type(replace_credential) is not bool or (replace_credential and action != "repair"):
        raise ValueError("Credential replacement is available only for repair")
    settings = desired["settings"]
    root = HostSettings(root=settings["mailcow_root"]).root
    endpoint = settings["engine_url"]
    parsed = urlsplit(endpoint)
    if (not root or parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path != "/api/v1/engine/signatures/"
            or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", parsed.netloc)
            or parsed.netloc.endswith(":") or parsed.port == 0):
        raise ValueError("Invalid configured endpoint")
    revision, version, channel = (manifest[k] for k in ("source_commit", "engine_version", "channel"))
    if (manifest.get("installable") is not True or manifest.get("repository") != REPOSITORY
            or not COMMIT.fullmatch(revision) or not VERSION.fullmatch(version)
            or channel != ("beta" if "-beta" in version else "stable")):
        raise ValueError("Unapproved installation target")
    row = next(item for item in manifest["files"] if item["path"] == SCRIPT)
    url = f"https://raw.githubusercontent.com/{REPOSITORY}/{revision}/{SCRIPT}"
    size, sha = row["size"], row["sha256"]
    if (row["url"] != url or type(size) is not int or not 0 < size <= MAX_FILE
            or not re.fullmatch(r"[a-f0-9]{64}", sha)):
        raise ValueError("Invalid bootstrap integrity metadata")
    # Exactly three shell lines, chained so nothing runs after a failed step.
    # Root owns the temporary directory (the adapter requires a root-owned
    # bootstrap script). The registration token is prompted for by the script
    # on the terminal; it is never part of this text, argv, env or logs.
    q = shlex.quote
    if action == "update":
        options = f"update --root {q(root)}"
    else:
        replacement = " --replace-credential" if replace_credential else ""
        options = (f"{action} --root {q(root)} --engine-url {q(endpoint)} --registration-token-prompt{replacement} "
                   f"--commit {q(revision)} --channel {q(channel)} --engine-version {q(version)} --script-sha256 {q(sha)}")
    return "\n".join((
        'd=$(sudo mktemp -d /tmp/.osw-adapter.XXXXXX) && { sudo curl --proto =https --tlsv1.2 --fail --silent --show-error '
        f'--max-redirs 0 --noproxy \'*\' --max-filesize {size} -o "$d/osw-adapter.sh" {q(url)} && \\',
        f'printf \'%s  %s\\n\' {q(sha)} "$d/osw-adapter.sh" | sudo sha256sum -c - >/dev/null && sudo chmod 700 "$d/osw-adapter.sh" && \\',
        f'sudo "$d/osw-adapter.sh" {options}; }}; rc=$?; [ -z "$d" ] || sudo rm -rf "$d"; (exit $rc)',
    ))

