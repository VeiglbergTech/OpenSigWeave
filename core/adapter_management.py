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
SCRIPT = "scripts/osw-adapter.sh"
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


def install_command(desired, manifest, key, *, action="install"):
    """Render a root-only, exact-source install or repair bootstrap."""
    if action not in ("install", "repair"):
        raise ValueError("Invalid bootstrap action")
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
            or channel != ("beta" if "-beta" in version else "stable")
            or not re.fullmatch(r"[!-~]{32,4096}", key)):
        raise ValueError("Unapproved installation target or unavailable key")
    row = next(item for item in manifest["files"] if item["path"] == SCRIPT)
    url = f"https://raw.githubusercontent.com/{REPOSITORY}/{revision}/{SCRIPT}"
    size, sha = row["size"], row["sha256"]
    if (row["url"] != url or type(size) is not int or not 0 < size <= MAX_FILE
            or not re.fullmatch(r"[a-f0-9]{64}", sha)):
        raise ValueError("Invalid bootstrap integrity metadata")
    # repr of validated scalar values is data, never caller-provided Python code.
    # The key exists only in stdin and private process memory, not argv or env.
    return "sudo -- /usr/bin/python3 -I - <<'OSW_INSTALL'\n" + f"""import errno, grp, hashlib, hmac, os, pwd, ssl, stat, subprocess, tempfile
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, HTTPSHandler, HTTPRedirectHandler
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
def root_group_only():
    # Root group is privileged; reject unknown NSS sources or non-root members.
    try:
        # Remote/non-enumerable NSS providers cannot establish membership here.
        rules = {{}}
        with open("/etc/nsswitch.conf", encoding="utf-8") as stream:
            for line in stream:
                name, sep, sources = line.split("#", 1)[0].partition(":")
                if sep and name.strip() in ("passwd", "group", "initgroups"):
                    rules[name.strip()] = sources.split()
        if not all(rules.get(name) and all(source in ("files", "systemd")
                   for source in rules[name]) for name in ("passwd", "group")):
            return False
        if "initgroups" in rules and not all(source in ("files", "systemd")
                                            for source in rules["initgroups"]):
            return False
        group = grp.getgrgid(0)
        if group.gr_name != "root" or any(member != "root" for member in group.gr_mem):
            return False
        if any(entry.gr_gid == 0 and any(member != "root" for member in entry.gr_mem)
               for entry in grp.getgrall()):
            return False
        for user in pwd.getpwall():
            if user.pw_uid != 0 and (user.pw_gid == 0 or 0 in os.getgrouplist(user.pw_name, user.pw_gid)):
                return False
        return pwd.getpwnam("root").pw_uid == 0
    except (OSError, KeyError, ValueError, UnicodeError):
        return False


def safe_root_group_directory(directory, info):
    if info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o002:
        return False
    # Reject extended/default POSIX ACLs, including unreadable ACL metadata.
    # Linux mode bits alone cannot identify named ACL principals.
    for attribute in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            os.getxattr(directory, attribute, follow_symlinks=False)
        except OSError as error:
            if error.errno != errno.ENODATA:
                return False
        else:
            return False
    return root_group_only()

stage = "OSW-BST-001"
try:
    os.umask(0o077)
    root = Path({root!r})
    if os.geteuid() != 0:
        raise ValueError()
    stage = "OSW-BST-002"
    for directory in reversed((root, *root.parents)):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o002:
            raise ValueError()
        if info.st_mode & 0o020 and not safe_root_group_directory(directory, info):
            raise ValueError()
    stage = "OSW-BST-003"
    opener = build_opener(ProxyHandler({{}}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")))
    with opener.open({url!r}, timeout=30) as response:
        if response.status != 200:
            raise ValueError()
        raw = response.read({size + 1})
    stage = "OSW-BST-004"
    if len(raw) != {size} or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), {sha!r}):
        raise ValueError()
    stage = "OSW-BST-005"
    with tempfile.TemporaryDirectory(prefix=".osw-bootstrap-", dir=root) as directory:
        script = Path(directory) / "osw-adapter.sh"
        with script.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o700)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        stage = "OSW-BST-006"
        subprocess.run([str(script), {action!r}, "--root", str(root), "--engine-url", {endpoint!r},
                        "--key-stdin", "--commit", {revision!r}, "--channel", {channel!r},
                        "--engine-version", {version!r}, "--script-sha256", {sha!r}],
                       input={key!r}.encode("ascii") + b"\\n", check=True)
except (OSError, ValueError, subprocess.SubprocessError):
    raise SystemExit("OpenSigWeave bootstrap refused or failed: " + stage + "; no success claimed.") from None
""" + "OSW_INSTALL"
