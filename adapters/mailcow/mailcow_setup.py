#!/usr/bin/env python3
"""Root-operated, agentless Mailcow adapter setup.

Run from the Mailcow Compose checkout. Only a pinned, SHA-256-verified source
directory is accepted by the UI-generated bootstrap. This tool manages only
its named Rspamd files and a delimited section in rspamd.conf.local.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

if __package__:
    from . import mailcow_policy_mount as mount
    from scripts import adapter_lock
else:
    import mailcow_policy_mount as mount
    import adapter_lock

FILES = {
    "rspamd/opensigweave.lua": "plugins.d/opensigweave.lua",
    "rspamd/opensigweave_mime.lua": "lua/opensigweave_mime.lua",
    "rspamd/opensigweave_cid.lua": "lua/opensigweave_cid.lua",
    "rspamd/opensigweave_domain_policy.lua": "lua/opensigweave_domain_policy.lua",
}
BEGIN = "# BEGIN OpenSigWeave managed Mailcow adapter"
END = "# END OpenSigWeave managed Mailcow adapter"
RUNTIME = Path("/usr/local/lib/opensigweave-mailcow")
SECRET = Path("/etc/opensigweave-mailcow/engine.key")
STATE = Path("/etc/opensigweave-mailcow/install-state.json")
LEGACY_BACKUP = Path("/etc/opensigweave-mailcow/legacy-backup.json")
UPDATE_BACKUP = Path("/etc/opensigweave-mailcow/previous-managed.json")
JOURNAL = Path("/etc/opensigweave-mailcow/transaction-pending.json")
SERVICE = Path("/etc/systemd/system/opensigweave-mailcow-policy.service")
TIMER = Path("/etc/systemd/system/opensigweave-mailcow-policy.timer")
POLICY_REL = "local.d/opensigweave-policy/policy.json"
LEGACY_POLICY_TARGET = "/etc/rspamd/local.d/opensigweave-policy/policy.json"
MOUNT_HELPER = "scripts/mailcow_policy_mount.py"
LOCK_HELPER = "scripts/adapter_lock.py"
MANAGER_HELPER = "scripts/osw_adapter.py"
LIFECYCLE_HELPER = "scripts/mailcow_lifecycle.py"
PACKAGE_HELPER = "scripts/adapter_package.py"
DISTRIBUTION_HELPER = "scripts/adapter_distribution.py"
TRUST_HELPER = "scripts/adapter_trust.py"
COMPOSE_SNAPSHOT_HELPER = "scripts/mailcow_compose_snapshot.py"
ACL_TRUST_HELPER = "scripts/mailcow_acl_trust.py"
RSPAMD_RUNTIME_HELPER = "scripts/mailcow_rspamd_runtime.py"
SOURCE_PATHS = {
    **{name: "adapters/mailcow/" + name for name in FILES},
    "scripts/sync_domain_policy.py": "adapters/mailcow/sync_domain_policy.py",
    "scripts/mailcow_setup.py": "adapters/mailcow/mailcow_setup.py",
    "scripts/mailcow_lifecycle.py": "adapters/mailcow/mailcow_lifecycle.py",
    "scripts/mailcow_policy_mount.py": "adapters/mailcow/mailcow_policy_mount.py",
    "scripts/mailcow_compose_snapshot.py": "adapters/mailcow/mailcow_compose_snapshot.py",
    "scripts/mailcow_acl_trust.py": "adapters/mailcow/mailcow_acl_trust.py",
    "scripts/mailcow_rspamd_runtime.py": "adapters/mailcow/mailcow_rspamd_runtime.py",
}
LAUNCHER = Path("/usr/local/bin/osw-adapter")
STORAGE_ROOT: Path | None = None
STORAGE_IGNORE = b"# OpenSigWeave managed local data; never commit secrets or backups\n*\n"
ENGINE_SUFFIX = "/api/v1/engine/signatures/"
MAX_SIZE = 1024 * 1024
COMMIT = re.compile(r"[a-f0-9]{40}\Z")


def digest(data: bytes) -> str:
    """SHA-256 for nonsecret adapter file integrity only."""
    return hashlib.sha256(data).hexdigest()


QUIET_COMMANDS = False


def run(args: list[str], cwd: Path | None = None) -> None:
    options = {}
    if len(args) > 1 and args[0] == sys.executable and args[1] == str(RUNTIME / "sync_domain_policy.py"):
        options.update(adapter_lock.sync_subprocess_options())
    if QUIET_COMMANDS:
        options.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
    if len(args) >= 3 and args[:2] == ["docker", "compose"] and cwd is not None:
        if __package__:
            from . import mailcow_compose_snapshot as snapshot
        else:
            import mailcow_compose_snapshot as snapshot
        if snapshot.approved(cwd):
            args = snapshot.command(cwd, args[2:])
            options["env"] = snapshot.environment()
    subprocess.run(args, cwd=cwd, check=True, **options)


def _control_reference(path: Path) -> Path | None:
    if STORAGE_ROOT is None:
        return None
    if path == LAUNCHER:
        return STORAGE_ROOT / "bin/osw-adapter"
    if path in (SERVICE, TIMER):
        return STORAGE_ROOT / "systemd" / path.name
    if path == STORAGE_ROOT.parents[2] / mount.OVERRIDE_NAME:
        return STORAGE_ROOT / "compose" / mount.OVERRIDE_NAME
    return None


def protected_managed_file(path: Path) -> bytes | None:
    target = _control_reference(path)
    return (mount.read_reference(path, target) if target is not None
            else mount._protected_regular(path))


def remove_managed_file(path: Path, *, missing_ok: bool = False) -> None:
    target = _control_reference(path)
    if target is not None:
        mount.remove_reference(path, target, missing_ok=missing_ok)
    else:
        path.unlink(missing_ok=missing_ok)


def adapter_file(root: Path, rel: str) -> Path:
    return ((STORAGE_ROOT / "rspamd") if STORAGE_ROOT is not None else
            (root / "data/conf/rspamd")) / rel


def rspamd_references(root: Path) -> list[str]:
    """Inventory only exact relative links; never follow foreign Rspamd paths."""
    if STORAGE_ROOT is None:
        return []
    found = []
    for rel in FILES.values():
        link = root / "data/conf/rspamd" / rel
        _safe_parents(link)
        if os.path.lexists(link):
            expected = os.path.relpath(adapter_file(root, rel), link.parent)
            if not link.is_symlink() or os.readlink(link) != expected:
                raise ValueError("Foreign Rspamd adapter reference")
            found.append(rel)
    return sorted(found)


def set_rspamd_references(root: Path, names: list[str]) -> None:
    if STORAGE_ROOT is None:
        if names:
            raise ValueError("Central Rspamd references require local storage")
        return
    if len(set(names)) != len(names) or not set(names) <= set(FILES.values()):
        raise ValueError("Invalid Rspamd reference inventory")
    existing = rspamd_references(root)
    for rel in FILES.values():
        link = root / "data/conf/rspamd" / rel
        if rel in existing and rel not in names:
            link.unlink()
            mount._fsync_directory(link.parent)
        elif rel in names and rel not in existing:
            target = adapter_file(root, rel)
            if checked_regular(target) is None:
                raise ValueError("Central Rspamd module is absent")
            link.parent.mkdir(parents=True, exist_ok=True)
            _safe_parents(link)
            os.symlink(os.path.relpath(target, link.parent), link)
            mount._fsync_directory(link.parent)


def _size_limit(path: Path) -> int:
    # The transaction journal includes the previous checkpoint in base64.
    # Individual config, policy and executable files retain the 1 MiB cap.
    if path == JOURNAL:
        return 16 * MAX_SIZE
    if path == UPDATE_BACKUP:
        return 6 * MAX_SIZE
    return MAX_SIZE


def checked_regular(path: Path) -> bytes | None:
    if _control_reference(path) is not None:
        return protected_managed_file(path)
    if STORAGE_ROOT is not None and path.is_relative_to(STORAGE_ROOT):
        if not os.path.lexists(path):
            return None
        mount._trusted_directory(path.parent)
        return mount._protected_regular(path, limit=_size_limit(path))
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(meta.st_mode):
        raise ValueError(f"Refusing non-regular file: {path}")
    if meta.st_size > _size_limit(path):
        raise ValueError(f"Refusing oversized file: {path}")
    return path.read_bytes()


def _safe_parents(path: Path) -> None:
    parent = path.parent
    while parent != parent.parent:
        if parent.is_symlink():
            raise ValueError("Refusing symlinked Mailcow destination parent")
        parent = parent.parent


def atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    if len(data) > _size_limit(path):
        raise ValueError("Managed file exceeds its recovery size limit")
    _safe_parents(path)
    target = _control_reference(path)
    if target is not None:
        checked_regular(path)
        if not os.path.lexists(path):
            mount.create_reference(path, target)
        atomic(target, data, mode)
        return
    if STORAGE_ROOT is not None and path.is_relative_to(STORAGE_ROOT):
        mount._trusted_directory(path.parent, create=True)
    checked_regular(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".osw-stage-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        mount._fsync_directory(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def root_only() -> None:
    if os.geteuid() != 0:
        raise ValueError("Run as root using sudo; no Docker socket or network mode changes are needed")


def mailcow_root(value: str) -> Path:
    requested = Path(value)
    if not requested.is_absolute() or ".." in requested.parts:
        raise ValueError("Expected an absolute normalized Mailcow root")
    # Reject replaced/symlinked ancestors before any root-run Docker Compose.
    mount._trusted_directory(requested, mailcow_root=requested)
    root = requested.resolve(strict=True)
    if root != requested:
        raise ValueError(f"OSW-BST-002 path={requested} reason=SYMLINKED_MAILCOW_ROOT")
    compose = root / "docker-compose.yml"
    if not compose.is_file() and (root / "compose.yaml").is_file():
        compose = root / "compose.yaml"
    if not compose.is_file():
        raise ValueError("Run this command from the Mailcow Docker Compose directory")
    if mount._protected_regular(compose) is None:
        raise ValueError("Missing protected Mailcow Compose file")
    rspamd = root / "data/conf/rspamd"
    mount._trusted_directory(rspamd, mailcow_root=root)
    # This subprocess interprets root-run project configuration: never start
    # it before verifying the containing directories and input file.
    if __package__:
        from . import mailcow_compose_snapshot as snapshot
    else:
        import mailcow_compose_snapshot as snapshot
    if snapshot.approved(root):
        present = "rspamd-mailcow" in snapshot.read(root)["services"]
    else:
        services = subprocess.run(["docker", "compose", "config", "--services"],
                                  cwd=root, capture_output=True, text=True, check=True)
        present = "rspamd-mailcow" in services.stdout.splitlines()
    if not present:
        raise ValueError("Current Compose project has no rspamd-mailcow service")
    return root


def installed_storage_root(module_file: str) -> Path | None:
    runtime = Path(module_file).absolute().parent
    if runtime.parts[-4:] == ("data", "conf", "osw-adapter", "runtime"):
        return runtime.parents[3]
    return None


def configure_storage(root: Path, *, fresh: bool = False) -> bool:
    """Bind private/control paths to one validated Mailcow root.

    Existing global installations retain their layout until an explicit,
    journaled migration is available. Never initialize a second trust store.
    """
    global STORAGE_ROOT, RUNTIME, SECRET, STATE, LEGACY_BACKUP, UPDATE_BACKUP, JOURNAL
    if __package__:
        from scripts import osw_adapter as manager
    else:
        import osw_adapter as manager
    base = root / "data/conf/osw-adapter"
    if STORAGE_ROOT is not None:
        if STORAGE_ROOT != base:
            raise ValueError("Adapter storage already bound to another Mailcow root")
        return True
    legacy = any(os.path.lexists(p) for p in (
        RUNTIME, SECRET, STATE, LEGACY_BACKUP, UPDATE_BACKUP, JOURNAL,
        manager.CONFIG, manager.PUBLISHER_TRUST, manager.RELEASE_HISTORY,
        manager.BACKUP_DIR, mount.POLICY_DIRECTORY,
        Path("/usr/local/lib/opensigweave-adapter/releases"),
        Path("/var/lib/opensigweave-adapter/private/installed-release.json"),
        Path("/var/lib/opensigweave-adapter/private/status-installation-id"),
    ))
    if legacy:
        if os.path.lexists(base):
            raise ValueError("Both legacy and local adapter storage exist; explicit migration required")
        return False
    if not os.path.lexists(base):
        if not fresh:
            return False
        # Older manually installed Lua/policy resources need legacy adoption,
        # not implicit replacement by a second set of references.
        rspamd = root / "data/conf/rspamd"
        if any(os.path.lexists(rspamd / rel) for rel in (*FILES.values(), POLICY_REL)):
            return False
        current = checked_regular(rspamd / "rspamd.conf.local") or b""
        if BEGIN.encode() in current or re.search(rb"(?m)^\s*opensigweave\s*\{", current):
            return False
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", str(root)):
        raise ValueError("Unsupported Mailcow storage path")
    if os.path.lexists(LAUNCHER):
        content = mount.read_reference(LAUNCHER, base / "bin/osw-adapter")
        if content is None:
            if not os.path.lexists(base / "private/transaction-pending.json"):
                raise ValueError("Untracked global launcher reference")
        elif content != launcher_bytes(runtime=base / "runtime") or stat.S_IMODE(LAUNCHER.stat().st_mode) != 0o755:
            raise ValueError("Global launcher belongs to another installation")
    pkg, distribution, trust = manager._signed_modules()
    mount._trusted_directory(base, create=fresh)
    ignore = base / ".gitignore"
    existing_ignore = mount._protected_regular(ignore)
    if existing_ignore is None:
        if not fresh or any(base.iterdir()):
            raise ValueError("Unmarked adapter storage; explicit review required")
        mount._create_exclusive(ignore, STORAGE_IGNORE)
    elif existing_ignore != STORAGE_IGNORE:
        raise ValueError("Local adapter Git exclusion has changed")
    STORAGE_ROOT = base
    RUNTIME = base / "runtime"
    SECRET = base / "private/engine.key"
    STATE = base / "private/install-state.json"
    LEGACY_BACKUP = base / "private/legacy-backup.json"
    UPDATE_BACKUP = base / "private/previous-managed.json"
    JOURNAL = base / "private/transaction-pending.json"
    manager.CONFIG = base / "config/config.json"
    manager.BACKUP_DIR = base / "backups"
    manager.PUBLISHER_TRUST = base / "trust/publisher.json"
    manager.RELEASE_HISTORY = base / "trust/accepted-releases.json"
    trust.TRUST_FILE = manager.PUBLISHER_TRUST
    distribution.TRUST_STATE = manager.RELEASE_HISTORY
    distribution.RELEASES = base / "releases"
    distribution.INSTALLED_RELEASE = base / "private/installed-release.json"
    mount.POLICY_DIRECTORY = base / "policy"
    mount.STORAGE_ROOT = base
    mount.RSPAMD_DIRECTORY = base / "rspamd"
    mount.OVERRIDE_SOURCE = base / "compose" / mount.OVERRIDE_NAME
    if fresh:
        for folder in (base / "private", base / "config", base / "trust"):
            manager._secure_dir(folder, create=True, private=True)
    return True


def engine_url(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path != ENGINE_SUFFIX
            or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", parsed.netloc)):
        raise ValueError("Use the configured HTTPS signature endpoint, with a trusted certificate")
    return value


def load_state() -> dict | None:
    data = checked_regular(STATE)
    if data is None:
        return None
    value = json.loads(data)
    if (not isinstance(value, dict)
            or not {"root", "revision", "engine_url", "files", "sync_hash"} <= set(value)
            or set(value) - {"root", "revision", "engine_url", "files", "sync_hash",
                             "failure_policy", "adapter_settings", "legacy_backup_sha256",
                             "update_backup_sha256", "activation_status", "installer_hash",
                             "service_hash", "timer_hash", "mount_hash", "override_hash", "management_revision", "lock_hash", "manager_hash", "lifecycle_hash", "launcher_hash",
                             "package_hash", "distribution_hash", "trust_hash", "protected_key_sha256",
                             "compose_snapshot_hash", "acl_trust_hash", "rspamd_runtime_hash"}
            or not COMMIT.fullmatch(value["revision"])
            or not isinstance(value["sync_hash"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["sync_hash"])
            or ("failure_policy" in value and value["failure_policy"] not in ("enabled", "disabled"))
            or ("adapter_settings" in value and not valid_adapter_settings(value["adapter_settings"]))
            or ("legacy_backup_sha256" in value and not re.fullmatch(
                r"[a-f0-9]{64}", str(value["legacy_backup_sha256"])))
            or ("update_backup_sha256" in value and not re.fullmatch(
                r"[a-f0-9]{64}", str(value["update_backup_sha256"])))
            or ("protected_key_sha256" in value and not re.fullmatch(
                 r"[a-f0-9]{64}", str(value["protected_key_sha256"])))
             or ("protected_key_sha256" in value and "mount_hash" not in value)
             or ("installer_hash" in value and not re.fullmatch(
                r"[a-f0-9]{64}", str(value["installer_hash"])))
            or any(name in value and not re.fullmatch(r"[a-f0-9]{64}", str(value[name]))
                   for name in ("service_hash", "timer_hash", "mount_hash", "override_hash", "lock_hash",
                                "manager_hash", "lifecycle_hash", "launcher_hash",
                                "package_hash", "distribution_hash", "trust_hash",
                                 "compose_snapshot_hash", "acl_trust_hash", "rspamd_runtime_hash"))
            or (any(name in value for name in ("package_hash", "distribution_hash", "trust_hash"))
                and not all(name in value for name in ("package_hash", "distribution_hash", "trust_hash",
                                                       "manager_hash", "lifecycle_hash", "launcher_hash")))
            or (any(name in value for name in ("manager_hash", "lifecycle_hash", "launcher_hash"))
                and not all(name in value for name in ("manager_hash", "lifecycle_hash", "launcher_hash", "lock_hash")))
            or ("management_revision" in value and not COMMIT.fullmatch(str(value["management_revision"])))
            or ("override_hash" in value and "mount_hash" not in value)
            or ("activation_status" in value and value["activation_status"] not in
                ("prepared", "configured-unverified", "uncertain"))
            or not isinstance(value["files"], dict) or set(value["files"]) != set(FILES)
            or not all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v)
                       for v in value["files"].values())):
        raise ValueError("Invalid installer state; manual recovery required")
    return value



def valid_adapter_settings(settings: object) -> bool:
    if not isinstance(settings, dict):
        return False
    required = {"inline_images", "max_response_size", "timeout"}
    optional_size = {"max_message_size_mib", "max_output_size_mib"}
    if not required <= set(settings) or set(settings) - (required | {"system_mail_senders"} | optional_size):
        return False
    # The two wire-byte settings are one atomic policy, not independently
    # optional knobs. Never round floats or accept bool as an integer.
    if optional_size & set(settings):
        if not optional_size <= set(settings):
            return False
        incoming = settings["max_message_size_mib"]
        outgoing = settings["max_output_size_mib"]
        if (type(incoming) is not int or type(outgoing) is not int
                or not (1 <= incoming <= 100 and incoming <= outgoing <= 125)):
            return False
    senders = settings.get("system_mail_senders", [])
    if not isinstance(senders, list) or len(senders) > 64:
        return False
    allowed_mailbox = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9][a-z0-9.\-]*\.[a-z]{2,63}\Z")
    if any(not isinstance(s, str) or not allowed_mailbox.fullmatch(s) for s in senders):
        return False
    if len(set(senders)) != len(senders):
        return False
    return (settings["inline_images"] in ("external", "cid")
            and type(settings["max_response_size"]) is int
            and 1024 <= settings["max_response_size"] <= 8388608
            and type(settings["timeout"]) in (int, float)
            and 0.5 <= settings["timeout"] <= 15.0)


def extract_unmanaged_config(config: str, expected_url: str) -> tuple[str, dict]:
    """Accept only a simple, standalone legacy UCL block; never guess at custom code.

    Unrecognized/nested options refuse migration rather than silently dropping
    settings or accepting a different Engine URL or secret.
    """
    if BEGIN in config or END in config:
        raise ValueError("This is not an unmanaged OpenSigWeave configuration")
    starts = list(re.finditer(r"(?m)^[ \t]*opensigweave[ \t]*\{[ \t]*(?:#.*)?$", config))
    if len(starts) != 1:
        raise ValueError("Expected exactly one standalone unmanaged opensigweave block")
    start = starts[0]
    tail = config[start.end():]
    closing = re.search(r"(?m)^[ \t]*\}[ \t]*;?[ \t]*(?:#.*)?$", tail)
    if not closing:
        raise ValueError("Unmanaged OpenSigWeave block has no standalone closing brace")
    body = tail[:closing.start()]
    if "{" in body or "}" in body:
        raise ValueError("Nested or complex legacy OpenSigWeave configuration requires manual review")
    options: dict[str, object] = {}
    allowed = {"api_url", "engine_api_key", "failure_policy", "inline_images",
               "max_response_size", "timeout", "system_mail_senders",
               "max_message_size_mib", "max_output_size_mib", "domain_policy_file"}
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        match = re.fullmatch(r"([a-z_][a-z_0-9]*)\s*=\s*(.+?)\s*;\s*(?:#.*)?", stripped)
        if not match or match.group(1) not in allowed or match.group(1) in options:
            raise ValueError("Unexpected, duplicate or unsafe unmanaged OpenSigWeave option")
        try:
            value = json.loads(match.group(2))
        except (ValueError, TypeError):
            raise ValueError("Unsupported unmanaged OpenSigWeave value syntax") from None
        options[match.group(1)] = value
    if options.get("api_url") != expected_url:
        raise ValueError("Unmanaged Engine URL differs from the verified migration target")
    if ("domain_policy_file" in options and
            options["domain_policy_file"] != "/etc/rspamd/local.d/opensigweave-policy/policy.json"):
        raise ValueError("Unmanaged domain policy path differs from managed destination")
    key = options.get("engine_api_key")
    if (not isinstance(key, str) or len(key) < 32 or
            any(ord(c) < 33 or ord(c) > 126 for c in key)):
        raise ValueError("Invalid unmanaged Engine key; inspect locally without sharing it")
    policy = options.get("failure_policy", "disabled")
    if policy not in ("enabled", "disabled"):
        raise ValueError("Unrecognized legacy failure policy; explicit manual review needed")
    settings = {
        "inline_images": options.get("inline_images", "external"),
        "max_response_size": options.get(
            "max_response_size", 6291456 if options.get("inline_images") == "cid" else 65536),
        "timeout": options.get("timeout", 5.0),
    }
    if "system_mail_senders" in options:
        settings["system_mail_senders"] = options["system_mail_senders"]
    # Do NOT shadow the verified Engine API key loaded earlier; its value
    # must survive adoption and root-only backup intact.
    for size_key in ("max_message_size_mib", "max_output_size_mib"):
        if size_key in options:
            settings[size_key] = options[size_key]
    if not valid_adapter_settings(settings):
        raise ValueError("Legacy adapter settings outside supported bounds")
    remaining = config[:start.start()] + tail[closing.end():]
    if re.search(r"(?m)^\s*opensigweave\s*\{", remaining):
        raise ValueError("Duplicate unmanaged OpenSigWeave configuration")
    return remaining.rstrip(), {
        "engine_api_key": key, "failure_policy": policy, "adapter_settings": settings,
    }


def _legacy_archive(root: Path, config: bytes | None) -> bytes:
    """Snapshot only known files to a root-only archive; no arbitrary paths."""
    records = {"rspamd.conf.local": None if config is None else base64.b64encode(config).decode("ascii")}
    for rel in FILES.values():
        raw = checked_regular(root / "data/conf/rspamd" / rel)
        records[rel] = None if raw is None else base64.b64encode(raw).decode("ascii")
    policy = checked_regular(root / "data/conf/rspamd" / POLICY_REL)
    if policy is not None:
        records[POLICY_REL] = base64.b64encode(policy).decode("ascii")
    return (json.dumps({"version": 2 if policy is not None else 1, "files": records}, sort_keys=True) + "\n").encode()


def _restore_legacy(root: Path, payload: bytes, *, preserve_policy: bool = False) -> None:
    data = json.loads(payload)
    if not isinstance(data, dict) or data.get("version") not in (1, 2):
        raise ValueError("Invalid legacy backup format")
    expected = {"rspamd.conf.local", *FILES.values()}
    if data["version"] == 2:
        expected.add(POLICY_REL)
    files = data.get("files")
    if not isinstance(files, dict) or set(files) != expected:
        raise ValueError("Legacy backup path inventory mismatch")
    decoded = {}
    for rel, encoded in files.items():
        if encoded is not None and not isinstance(encoded, str):
            raise ValueError("Invalid legacy backup entry")
        decoded[rel] = None if encoded is None else base64.b64decode(encoded, validate=True)
    for rel, contents in decoded.items():
        if preserve_policy and rel == POLICY_REL:
            continue
        destination = root / "data/conf/rspamd" / rel
        if contents is None:
            destination.unlink(missing_ok=True)
        else:
            atomic(destination, contents, 0o600 if rel == "rspamd.conf.local" else 0o644)


def managed_block(url: str, secret: str, failure_policy: str = "enabled",
                  adapter_settings: dict | None = None, *, external: bool = False,
                  key_from_mount: bool = False) -> str:
    if failure_policy not in ("enabled", "disabled"):
        raise ValueError("Failure Policy must be enabled or disabled")
    if key_from_mount and not external:
        raise ValueError("Protected Engine key requires the external policy mount")
    settings = adapter_settings or {"inline_images": "external",
                                   "max_response_size": 6291456, "timeout": 5.0}
    if not valid_adapter_settings(settings):
        raise ValueError("Invalid adapter settings")
    # JSON string quoting is valid UCL quoting and cannot inject a new section.
    return (BEGIN + "\n"
            + "opensigweave {\n"
            + "  api_url = " + json.dumps(url) + ";\n"
            + ("  engine_api_key_file = " + json.dumps(mount.KEY_TARGET + "/engine.key") + ";\n"
               if key_from_mount else "  engine_api_key = " + json.dumps(secret) + ";\n")
            + "  failure_policy = " + json.dumps(failure_policy) + ";\n"
            + "  domain_policy_file = " + json.dumps(
                mount.POLICY_TARGET + "/" + mount.POLICY_FILENAME if external
                else LEGACY_POLICY_TARGET) + ";\n"
            + "  inline_images = " + json.dumps(settings["inline_images"]) + ";\n"
            + "  max_response_size = " + json.dumps(settings["max_response_size"]) + ";\n"
            + "  timeout = " + json.dumps(settings["timeout"]) + ";\n"
            + ("  max_message_size_mib = " + json.dumps(settings["max_message_size_mib"]) + ";\n"
               if "max_message_size_mib" in settings else "")
            + ("  max_output_size_mib = " + json.dumps(settings["max_output_size_mib"]) + ";\n"
               if "max_output_size_mib" in settings else "")
            + ("  system_mail_senders = " + json.dumps(settings["system_mail_senders"]) + ";\n"
               if "system_mail_senders" in settings else "")
            + "}\n" + END)


def split_config(existing: str, state: dict | None, key: str | None = None) -> tuple[str, str | None]:
    nstart, nend = existing.count(BEGIN), existing.count(END)
    if nstart != nend or nstart > 1:
        raise ValueError("Conflicting OpenSigWeave managed block markers; refusing update")
    old = None
    if nstart:
        head, remaining = existing.split(BEGIN, 1)
        body, tail = remaining.split(END, 1)
        old = BEGIN + body + END
        if not state:
            raise ValueError("Existing managed block has no trusted installation state")
        if key is None:
            key = _key(create=False)
        # Reconstruct the entire expected block from the root-only key and
        # saved endpoint. No password-derived hash or MAC is ever stored.
        if not hmac.compare_digest(old, managed_block(engine_url(state["engine_url"]), key, state.get("failure_policy", "enabled"),
                                             state.get("adapter_settings"),
                                              external=bool(state.get("override_hash") or state.get("protected_key_sha256")),
                                              key_from_mount=bool(state.get("protected_key_sha256")))):
            raise ValueError("Existing managed configuration was changed; refusing to overwrite")
        existing = head + tail
    if re.search(r"(?m)^\s*opensigweave\s*\{", existing):
        raise ValueError("Unmanaged/duplicate OpenSigWeave configuration exists; migrate it manually")
    return existing.rstrip(), old


def _key(*, create: bool = True) -> str:
    _safe_parents(SECRET)
    previous = checked_regular(SECRET)
    if previous is not None:
        meta = SECRET.stat()
        if (stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_nlink != 1
                or (os.geteuid() == 0 and meta.st_uid != 0)):
            raise ValueError("Engine key file must be root-owned with mode 0600")
        value = previous.decode("utf-8").strip()
        if len(value) < 32 or any(ch.isspace() or ord(ch) < 33 for ch in value):
            raise ValueError("Invalid saved ENGINE_API_KEY")
        return value
    if not create:
        raise ValueError("Managed Engine key is missing; explicit recovery required")
    if not sys.stdin.isatty():
        raise ValueError("First installation needs a TTY for masked secret entry")
    value = getpass.getpass("Paste ENGINE_API_KEY (input hidden): ").strip()
    if len(value) < 32 or any(ch.isspace() or ord(ch) < 33 for ch in value):
        raise ValueError("ENGINE_API_KEY must contain at least 32 non-whitespace characters")
    SECRET.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(SECRET, (value + "\n").encode(), 0o600)
    return value


def _verify_protected_key(state: dict, key: str | None = None) -> None:
    """Verify staged external Engine key against the protected local key."""
    expected_sha = state.get("protected_key_sha256")
    if not expected_sha:
        return
    mount.verify_staged_engine_key(expected_sha)
    material = ((key if key is not None else _key(create=False)) + "\n").encode("ascii")
    if not hmac.compare_digest(mount.key_digest(material), expected_sha):
        raise ValueError("OSW-BST-002 path=" + str(mount.KEY_DIRECTORY / mount.PROTECTED_KEY_NAME)
                         + " reason=PROTECTED_KEY_MISMATCH")


def _policy_path(root: Path, state: dict | None = None) -> Path:
    return (mount.POLICY_DIRECTORY / mount.POLICY_FILENAME if state and state.get("override_hash")
            else root / "data/conf/rspamd" / POLICY_REL)


def _legacy_policy_untrusted(root: Path) -> bool:
    """Owner drift is evidence of an untrusted snapshot, never proof of validity."""
    path = root / "data/conf/rspamd" / POLICY_REL
    _safe_parents(path)
    try:
        directory, info = path.parent.lstat(), path.lstat()
    except FileNotFoundError:
        return False
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_mode & 0o022
            or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_nlink != 1):
        raise ValueError("Unsafe legacy policy path; manual review required")
    return os.geteuid() == 0 and (directory.st_uid != 0 or info.st_uid != 0)


def launcher_bytes(*, runtime: Path | None = None) -> bytes:
    # Isolated Python ignores PYTHONPATH, user site packages and the working
    # directory. Check all runtime files and ancestors before importing.
    content = b"""#!/usr/bin/python3 -IB
import os
from pathlib import Path
import stat
import sys
runtime = Path("/usr/local/lib/opensigweave-mailcow")
try:
    for directory in (runtime, *runtime.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError
    for name in ("osw_adapter.py", "mailcow_lifecycle.py", "mailcow_setup.py",
                 "mailcow_policy_mount.py", "adapter_lock.py", "sync_domain_policy.py"):
        info = (runtime / name).lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or info.st_nlink != 1):
            raise ValueError
except (OSError, ValueError):
    print("osw-adapter: unsafe or incomplete installed runtime", file=sys.stderr)
    raise SystemExit(5)
sys.path.insert(0, str(runtime))
from osw_adapter import main
raise SystemExit(main())
"""
    if runtime is not None or STORAGE_ROOT is not None:
        content = content.replace(b'"/usr/local/lib/opensigweave-mailcow"', json.dumps(str(runtime or RUNTIME)).encode("ascii"))
    return content


def _verify_managed_launcher(state: dict) -> None:
    if state.get("launcher_hash"):
        mount._trusted_directory(LAUNCHER.parent)
        content = protected_managed_file(LAUNCHER)
        if (content is None or content != launcher_bytes()
                or digest(content) != state["launcher_hash"]
                or stat.S_IMODE(LAUNCHER.stat().st_mode) != 0o755):
            raise ValueError("Missing or modified global adapter launcher")


def _manager_assets() -> tuple:
    return (
        (RUNTIME / "osw_adapter.py", MANAGER_HELPER, "manager_hash", 0o644),
        (RUNTIME / "mailcow_lifecycle.py", LIFECYCLE_HELPER, "lifecycle_hash", 0o644),
        (RUNTIME / "adapter_package.py", PACKAGE_HELPER, "package_hash", 0o644),
        (RUNTIME / "adapter_distribution.py", DISTRIBUTION_HELPER, "distribution_hash", 0o644),
        (RUNTIME / "adapter_trust.py", TRUST_HELPER, "trust_hash", 0o644),
        (RUNTIME / "mailcow_compose_snapshot.py", COMPOSE_SNAPSHOT_HELPER, "compose_snapshot_hash", 0o644),
        (RUNTIME / "mailcow_acl_trust.py", ACL_TRUST_HELPER, "acl_trust_hash", 0o644),
        (RUNTIME / "mailcow_rspamd_runtime.py", RSPAMD_RUNTIME_HELPER, "rspamd_runtime_hash", 0o644),
    )


def _verify_mount_helper(state: dict) -> None:
    if state.get("manager_hash"):
        mount._trusted_directory(RUNTIME)
    for label, name, description in (
        ("mount_hash", "mailcow_policy_mount.py", "policy mount helper"),
        ("lock_hash", "adapter_lock.py", "lifecycle lock helper"),
        ("manager_hash", "osw_adapter.py", "adapter manager"),
        ("lifecycle_hash", "mailcow_lifecycle.py", "Mailcow lifecycle backend"),
        ("package_hash", "adapter_package.py", "signed package verifier"),
        ("distribution_hash", "adapter_distribution.py", "release distribution"),
        ("trust_hash", "adapter_trust.py", "publisher trust"),
        ("compose_snapshot_hash", "mailcow_compose_snapshot.py", "protected Compose helper"),
        ("acl_trust_hash", "mailcow_acl_trust.py", "Mailcow ACL trust helper"),
        ("rspamd_runtime_hash", "mailcow_rspamd_runtime.py", "protected Rspamd runtime helper"),
    ):
        if state.get(label):
            content = checked_regular(RUNTIME / name)
            if content is None or digest(content) != state[label]:
                raise ValueError("Missing or modified managed " + description)
    _verify_managed_launcher(state)


def _check_mount_plan(root: Path, state: dict | None) -> None:
    mount.KEY_MOUNT_ENABLED = bool(state and state.get("protected_key_sha256"))
    recorded = state.get("override_hash") if state else None
    mount.plan_override(root, recorded_sha=recorded)
    mount.verify_effective_config(mount.effective_config(root), required=bool(recorded))
    if not recorded and os.path.lexists(mount.POLICY_DIRECTORY / mount.POLICY_FILENAME):
        raise ValueError("Untracked external policy file; explicit recovery required")


def sync_policy(root: Path, url: str, *, dry_run: bool = False,
                external: bool | None = None) -> None:
    script = RUNTIME / "sync_domain_policy.py"
    if checked_regular(script) is None:
        raise ValueError("Domain synchronization helper is missing")
    policy_url = url.removesuffix(ENGINE_SUFFIX) + "/api/v1/mail/domain-policy"
    if external is None:
        external = bool((load_state() or {}).get("override_hash"))
    destination = (mount.POLICY_DIRECTORY / mount.POLICY_FILENAME if external
                   else root / "data/conf/rspamd" / POLICY_REL)
    command = [sys.executable, str(script), "--url", policy_url,
               "--key-file", str(SECRET), "--output", str(destination)]
    if dry_run:
        command.append("--dry-run")
    run(command)



# Only these paths are ever included in a transaction; no arbitrary extraction.
# The 0600 snapshots can include the protected Engine key and must stay local.
def _transaction_paths(root: Path) -> dict[str, Path]:
    base = root / "data/conf/rspamd"
    return {
        "config": base / "rspamd.conf.local",
        **{"adapter:" + src: adapter_file(root, rel) for src, rel in FILES.items()},
        "policy": base / POLICY_REL,
        "runtime:sync": RUNTIME / "sync_domain_policy.py",
        "runtime:installer": RUNTIME / "mailcow_setup.py",
        "state": STATE,
        "key": SECRET,
        "legacy": LEGACY_BACKUP,
        "service": SERVICE,
        "timer": TIMER,
        "update-backup": UPDATE_BACKUP,
        "external-policy": mount.POLICY_DIRECTORY / mount.POLICY_FILENAME,
        **({"external-engine-key": mount.KEY_DIRECTORY / mount.PROTECTED_KEY_NAME}
           if mount.KEY_MOUNT_ENABLED else {}),
        "override": root / mount.OVERRIDE_NAME,
        "runtime:mount": RUNTIME / "mailcow_policy_mount.py",
        "runtime:lock": RUNTIME / "adapter_lock.py",
        "runtime:manager": RUNTIME / "osw_adapter.py",
        "runtime:lifecycle": RUNTIME / "mailcow_lifecycle.py",
        "runtime:package": RUNTIME / "adapter_package.py",
        "runtime:distribution": RUNTIME / "adapter_distribution.py",
        "runtime:trust": RUNTIME / "adapter_trust.py",
        "launcher": LAUNCHER,
    }


def _snapshot(root: Path, *, key_rollback_sha256: str | None = None,
              key_migration: dict | None = None) -> bytes:
    entries = {}
    preserve_legacy = _legacy_policy_untrusted(root)
    for label, path in _transaction_paths(root).items():
        # The old Mailcow-owned file may be attacker-writable by its owner.
        # Never copy its bytes into trusted storage or replace its ownership.
        contents = (None if label == "policy" and preserve_legacy else
                    mount._protected_regular(path, limit=4097) if label == "external-engine-key"
                    else checked_regular(path))
        entries[label] = None if contents is None else base64.b64encode(contents).decode("ascii")
    snapshot = {"version": 7 if mount.KEY_MOUNT_ENABLED else (5 if STORAGE_ROOT is None else 6),
                "root": str(root), "files": entries,
                "preserve_legacy_policy": preserve_legacy}
    if mount.KEY_MOUNT_ENABLED:
        snapshot["local_storage"] = STORAGE_ROOT is not None
    if key_migration is not None:
        if not mount.KEY_MOUNT_ENABLED or set(key_migration) != {"old_override_sha256", "new_override_sha256"}:
            raise ValueError("Invalid protected-key migration journal metadata")
        snapshot["protected_key_migration"] = key_migration
    if mount.KEY_MOUNT_ENABLED:
        digest_value = key_rollback_sha256
        if digest_value is None:
            current = load_state()
            digest_value = current.get("protected_key_sha256") if current else None
        if not isinstance(digest_value, str) or not re.fullmatch(r"[a-f0-9]{64}", digest_value):
            raise ValueError("Missing tracked protected key recovery identity")
        snapshot["key_rollback_sha256"] = digest_value
    if STORAGE_ROOT is not None:
        snapshot["rspamd_references"] = rspamd_references(root)
    return (json.dumps(snapshot, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _previous_revision(snapshot: bytes) -> bytes:
    """Keep one rollback generation. Preserve the full journal for recovery."""
    record = json.loads(snapshot)
    files = record["files"]
    if files["update-backup"] is None:
        return snapshot
    state = json.loads(base64.b64decode(files["state"], validate=True))
    state.pop("update_backup_sha256", None)
    files["state"] = base64.b64encode((json.dumps(state, sort_keys=True) + "\n").encode()).decode()
    files["update-backup"] = None
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _restore_snapshot(root: Path, payload: bytes, *, retain: tuple[str, ...] = (),
                      validate_only: bool = False) -> None:
    data = json.loads(payload)
    if not isinstance(data, dict):
        raise ValueError("Invalid or foreign Mailcow recovery snapshot")
    version = data.get("version")
    mount.KEY_MOUNT_ENABLED = version == 7
    paths = _transaction_paths(root)
    if (version not in (1, 2, 3, 4, 5, 6, 7)
            or (version == 6 and STORAGE_ROOT is None)
            or (version == 7 and (type(data.get("local_storage")) is not bool
                                   or data["local_storage"] != (STORAGE_ROOT is not None)))
            or (version in (1, 2, 3, 4, 5) and STORAGE_ROOT is not None)):
        raise ValueError("Invalid or foreign Mailcow recovery snapshot")
    required = {"version", "root", "files"}
    if data["version"] == 7:
        required.add("local_storage")
    if data["version"] == 6 or (data["version"] == 7 and STORAGE_ROOT is not None):
        required.add("rspamd_references")
        refs = data.get("rspamd_references")
        if (not isinstance(refs, list) or not all(isinstance(item, str) for item in refs)
                or len(set(refs)) != len(refs) or not set(refs) <= set(FILES.values())):
            raise ValueError("Invalid central Rspamd recovery references")
        rspamd_references(root)
    migration = data.get("protected_key_migration")
    if migration is not None:
        if (version != 7 or not isinstance(migration, dict)
                or set(migration) != {"old_override_sha256", "new_override_sha256"}
                or any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value)
                       for value in migration.values())):
            raise ValueError("Invalid protected-key migration checkpoint")
        required.add("protected_key_migration")
    if data["version"] == 7:
        required.add("key_rollback_sha256")
        if not isinstance(data.get("key_rollback_sha256"), str) or not re.fullmatch(
                r"[a-f0-9]{64}", data["key_rollback_sha256"]):
            raise ValueError("Invalid protected key recovery identity")
    if data["version"] < 5:
        for name in ("runtime:package", "runtime:distribution", "runtime:trust"):
            paths.pop(name)
    if data["version"] < 4:
        for name in ("runtime:manager", "runtime:lifecycle", "launcher"):
            paths.pop(name)
    if data["version"] == 1:
        paths = {k: v for k, v in paths.items() if k not in
                 {"external-policy", "override", "runtime:mount", "runtime:lock"}}
    else:
        if data["version"] == 2:
            paths.pop("runtime:lock")
        required.add("preserve_legacy_policy")
        if type(data.get("preserve_legacy_policy")) is not bool:
            raise ValueError("Invalid legacy policy recovery metadata")
        if data["preserve_legacy_policy"]:
            retain = (*retain, "policy")
    if (not required <= set(data) or set(data) - required - {"runtime_recovery"}
            or data["root"] != str(root) or not isinstance(data["files"], dict)
            or set(data["files"]) != set(paths)):
        raise ValueError("Invalid or foreign Mailcow recovery snapshot")
    records = {}
    for label, path in paths.items():
        encoded = data["files"][label]
        if encoded is not None and not isinstance(encoded, str):
            raise ValueError("Invalid recovery entry")
        raw = None if encoded is None else base64.b64decode(encoded, validate=True)
        if raw is not None and len(raw) > _size_limit(path):
            raise ValueError("Oversized recovery entry")
        # Validate all target types before modifying any file.
        if label not in retain:
            _safe_parents(path)
            current = (mount._protected_regular(path, limit=4097)
                       if label == "external-engine-key" else checked_regular(path))
            if label == "external-engine-key" and current is not None:
                expected_key = (data["key_rollback_sha256"] if encoded is None
                                else digest(raw))
                mount.verify_staged_engine_key(expected_key)
            if label == "launcher":
                if any(value is not None and value != launcher_bytes() for value in (raw, current)):
                    raise ValueError("Foreign or changed adapter launcher; refusing recovery")
            if label == "override":
                expected = mount.override_bytes()
                if migration is not None:
                    if (raw is None or digest(raw) != migration["old_override_sha256"]
                            or digest(expected) != migration["new_override_sha256"]
                            or current not in (raw, expected)):
                        raise ValueError("Protected-key migration Compose override changed; refusing recovery")
                    # The pathname is still independently protected; old/new
                    # bytes are accepted only with the journaled digests.
                    mount._trusted_directory(path.parent)
                else:
                    if (raw is not None and raw != expected) or (current is not None and current != expected):
                        raise ValueError("Foreign or changed Compose override; refusing recovery")
                    if STORAGE_ROOT is not None or raw is not None or current is not None:
                        mount.plan_override(root, recorded_sha=digest(expected) if current is not None else None,
                                            allow_pending_reference=STORAGE_ROOT is not None)
        records[label] = raw
    if validate_only:
        return
    for label, path in paths.items():
        if label in retain:
            continue
        raw = records[label]
        if label == "external-engine-key":
            if raw is None:
                if os.path.lexists(path):
                    mount.discard_staged_engine_key(data["key_rollback_sha256"])
            elif not os.path.lexists(path):
                if not raw.endswith(b"\n"):
                    raise ValueError("Invalid external Engine key recovery material")
                created, created_sha = mount.stage_protected_engine_key(raw[:-1].decode("ascii"))
                if not hmac.compare_digest(created_sha, digest(raw)):
                    raise ValueError("Protected Engine key recovery integrity mismatch")
            continue
        if label == "override":
            if migration is not None:
                if raw != checked_regular(path):
                    destination = mount.OVERRIDE_SOURCE or path
                    mount._trusted_directory(destination.parent)
                    atomic(destination, raw, 0o644)
                continue
            if STORAGE_ROOT is not None:
                mount.restore_pending_override(root, raw)
                continue
            if raw is None and path.exists():
                mount.remove_owned_override(root, digest(mount.override_bytes()))
            elif raw is not None and not path.exists():
                mount._create_exclusive(path, raw)
            continue
        if raw is None:
            remove_managed_file(path, missing_ok=True)
        else:
            mode = (0o600 if label in {"config", "state", "key", "legacy",
                                      "update-backup"} else
                    0o755 if label in ("runtime:installer", "launcher") else 0o644)
            atomic(path, raw, mode)
    if data["version"] == 6 or (data["version"] == 7 and STORAGE_ROOT is not None):
        set_rspamd_references(root, data["rspamd_references"])


def _require_no_pending_transaction() -> None:
    if checked_regular(JOURNAL) is not None:
        raise ValueError("Interrupted Mailcow transaction: run 'recover' and inspect status first")
    if __package__:
        from . import mailcow_compose_snapshot as snapshot
    else:
        import mailcow_compose_snapshot as snapshot
    if snapshot.has_pending():
        raise ValueError(
            "OSW-BST-002 code=OSW-SNP-002 reason=COMPOSE_SNAPSHOT_REPLACEMENT_PENDING: "
            "run 'recover' or '--recover-replacement' first"
        )


def _timer_runtime() -> dict:
    if checked_regular(TIMER) is None:
        return {"timer_enabled": False, "timer_active": False, "recreate": False}
    results = {}
    for action, field, accepted, positive in (
        ("is-enabled", "timer_enabled", {"enabled", "disabled", "linked"} if STORAGE_ROOT is not None
         else {"enabled", "disabled"}, "enabled"),
        ("is-active", "timer_active", {"active", "inactive", "failed"}, "active"),
    ):
        result = subprocess.run(["systemctl", action, TIMER.name], capture_output=True,
                                text=True, timeout=30, check=False)
        answer = result.stdout.strip()
        if answer not in accepted:
            raise ValueError("Unable to establish prior policy timer state")
        results[field] = answer == positive
    results["recreate"] = False
    return results


def _runtime_journal(snapshot: bytes, runtime: dict) -> bytes:
    data = json.loads(snapshot)
    data["runtime_recovery"] = runtime
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _stop_policy_units() -> None:
    if checked_regular(TIMER) is not None:
        run(["systemctl", "stop", TIMER.name])
    if checked_regular(SERVICE) is not None:
        run(["systemctl", "stop", SERVICE.name])


def _disable_timer(*, stop: bool = False) -> None:
    if STORAGE_ROOT is None:
        run(["systemctl", "disable", *(["--now"] if stop else []), TIMER.name])
        return
    # systemctl disable removes the *primary* linked unit as well as Wants
    # links when the unit is outside the search path. Preserve the journaled
    # primary reference; remove only our known activation link.
    if stop and checked_regular(TIMER) is not None:
        run(["systemctl", "stop", TIMER.name])
    target = _control_reference(TIMER)
    if target is None:
        raise ValueError("Missing timer reference target")
    wanted = TIMER.parent / "timers.target.wants" / TIMER.name
    if os.path.lexists(wanted):
        mount._trusted_directory(wanted.parent)
        if (not wanted.is_symlink() or wanted.lstat().st_uid != 0
                or os.readlink(wanted) not in (str(target), str(TIMER))):
            raise ValueError("Unrecognized policy timer activation link")
        wanted.unlink()
        mount._fsync_directory(wanted.parent)
    run(["systemctl", "daemon-reload"])
    result = subprocess.run(["systemctl", "is-enabled", TIMER.name], capture_output=True,
                            text=True, timeout=30, check=False)
    if result.stdout.strip() not in ("linked", "disabled", "not-found"):
        raise ValueError("Policy timer remains enabled or its status is uncertain")


def _restore_timer_runtime(runtime: dict) -> None:
    run(["systemctl", "daemon-reload"])
    if checked_regular(TIMER) is not None:
        if runtime["timer_enabled"] and runtime["timer_active"]:
            run(["systemctl", "enable", "--now", TIMER.name])
        else:
            if runtime["timer_enabled"]:
                run(["systemctl", "enable", TIMER.name])
            else:
                _disable_timer()
            run(["systemctl", "start" if runtime["timer_active"] else "stop", TIMER.name])


def _runtime_restore(root: Path, payload: bytes) -> None:
    data = json.loads(payload)
    runtime = data.get("runtime_recovery")
    if (not isinstance(runtime, dict) or set(runtime) !=
            {"timer_enabled", "timer_active", "recreate"}
            or any(type(value) is not bool for value in runtime.values())):
        raise ValueError("Invalid runtime recovery metadata")
    # Refuse to discard foreign Rspamd changes made since the journal.
    raw = data["files"]["config"]
    prior = base64.b64decode(raw, validate=True).decode("utf-8") if raw else ""
    current_bytes = checked_regular(root / "data/conf/rspamd/rspamd.conf.local")
    current = current_bytes.decode("utf-8") if current_bytes is not None else ""
    def unrelated(config):
        if config.count(BEGIN) != config.count(END) or config.count(BEGIN) > 1:
            raise ValueError("Conflicting managed config during runtime recovery")
        if BEGIN in config:
            first, rest = config.split(BEGIN, 1)
            _, last = rest.split(END, 1)
            return (first + last).rstrip()
        return config.rstrip()
    if unrelated(prior) != unrelated(current):
        # An interrupted explicit uninstall can have restored the exact
        # original manual configuration. Accept only the archived bytes.
        legacy = data["files"].get("legacy")
        archived_config = None
        if legacy:
            legacy_data = json.loads(base64.b64decode(legacy, validate=True))
            encoded = legacy_data["files"].get("rspamd.conf.local")
            if encoded:
                archived_config = base64.b64decode(encoded, validate=True).decode("utf-8")
        if current != archived_config:
            raise ValueError("Unrelated Rspamd configuration changed; refusing runtime recovery")
    # Never overwrite the old Mailcow-owned policy. Preserve the active
    # external snapshot across rollback, but restore it if it was removed
    # as part of an interrupted explicit uninstall/cross-layout rollback.
    retain = ("policy",)
    migration = data.get("protected_key_migration")
    if migration is not None:
        # Keep the new key accessible until the previous running container
        # and override have been restored. Do not remove it mid-recreate.
        retain += ("external-engine-key",)
    if (data["files"].get("override") is not None
            and checked_regular(mount.POLICY_DIRECTORY / mount.POLICY_FILENAME) is not None):
        retain += ("external-policy",)
    _restore_snapshot(root, payload, retain=retain, validate_only=True)
    _stop_policy_units()
    if checked_regular(TIMER) is not None and data["files"]["timer"] is None:
        _disable_timer()
    _restore_snapshot(root, payload, retain=retain)
    if migration is not None:
        # The snapshot restores the previous inline-key installation.
        mount.KEY_MOUNT_ENABLED = False
    if runtime["recreate"]:
        run(["docker", "compose", "up", "-d", "--no-deps", "--force-recreate",
             "rspamd-mailcow"], root)
        run(["docker", "compose", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest"], root)
        state = load_state()
        if state and state.get("override_hash"):
            _verify_active_mount(root, state["override_hash"])
        else:
            _verify_no_active_mount(root)
    _restore_timer_runtime(runtime)
    if migration is not None:
        expected_sha = data["key_rollback_sha256"]
        target = mount.KEY_DIRECTORY / mount.PROTECTED_KEY_NAME
        if os.path.lexists(target):
            mount.discard_staged_engine_key(expected_sha)


def recover(root: Path) -> None:
    """Explicit, operator-owned recovery after interruption; never implicit."""
    if __package__:
        from . import mailcow_compose_snapshot as snapshot
    else:
        import mailcow_compose_snapshot as snapshot
    recovered_snapshot = False
    if snapshot.has_pending():
        snapshot.recover_replacement(root)
        recovered_snapshot = True
    payload = checked_regular(JOURNAL)
    if payload is None:
        if recovered_snapshot:
            print("Recovered previous protected Compose snapshot; validate Rspamd and SMTP before acceptance")
            return
        raise ValueError("No interrupted Mailcow transaction to recover")
    data = json.loads(payload)
    if "runtime_recovery" in data:
        _runtime_restore(root, payload)
    else:
        _restore_snapshot(root, payload)
    JOURNAL.unlink()
    print("Pre-transaction state restored; validate Rspamd and SMTP before acceptance")


def _assert_source(source: Path, revision: str) -> dict[str, bytes]:
    """Accept only a pinned, independently SHA-256-verified source directory.

    The admin's bootstrap validates the published release digest. The local
    helper also accepts a source SHA manifest for a second integrity check.
    """
    if not COMMIT.fullmatch(revision):
        raise ValueError("A pinned 40-character release revision is required")
    files = (*FILES, "scripts/sync_domain_policy.py", "scripts/mailcow_setup.py", MOUNT_HELPER,
             LOCK_HELPER, MANAGER_HELPER, LIFECYCLE_HELPER, PACKAGE_HELPER,
             DISTRIBUTION_HELPER, TRUST_HELPER, COMPOSE_SNAPSHOT_HELPER,
             ACL_TRUST_HELPER, RSPAMD_RUNTIME_HELPER)
    values = {}
    source_names = {name: SOURCE_PATHS.get(name, name) for name in files}
    for name in files:
        payload = checked_regular(source / source_names[name])
        if payload is None:
            raise ValueError("Missing verified release artifact: " + source_names[name])
        values[name] = payload
    manifest = source / ".opensigweave-mailcow-source.json"
    raw_manifest = checked_regular(manifest)
    if raw_manifest is None:
        raise ValueError("Missing verified Mailcow release source hash manifest")
    metadata = json.loads(raw_manifest)
    if (not isinstance(metadata, dict) or set(metadata) != {"revision", "files"}
            or metadata["revision"] != revision or not isinstance(metadata["files"], dict)
            or set(metadata["files"]) != set(source_names.values())
            or any(not isinstance(metadata["files"][source_names[name]], str)
                   or not hmac.compare_digest(metadata["files"][source_names[name]], digest(values[name]))
                   for name in files)):
        raise ValueError("Verified Mailcow release source hash mismatch")
    return values


def diff(root: Path, source: Path, revision: str) -> None:
    """Review file hashes without exposing the Engine key or modifying Mailcow."""
    _require_no_pending_transaction()
    values = _assert_source(source, revision)
    previous = load_state()
    if previous:
        status(root, allow_legacy_migration=True)
    elif checked_regular(root / "data/conf/rspamd/rspamd.conf.local") is not None:
        print("No managed state; manual legacy adoption requires explicit review")
    _check_mount_plan(root, previous)
    for src, rel in FILES.items():
        old = checked_regular(adapter_file(root, rel))
        new = values[src]
        print(f"{rel}: " + ("unchanged" if old == new else
                           f"change sha256 {digest(old) if old else 'absent'} -> {digest(new)}"))
    print(f"Release revision: {revision}; only OpenSigWeave-owned files are in scope")
    print("Secret, policy content, SMTP acceptance and effective running config are not displayed")

def _verify_managed_units(state: dict) -> None:
    for label, path in (("service_hash", SERVICE), ("timer_hash", TIMER)):
        recorded = state.get(label)
        if recorded:
            contents = checked_regular(path)
            if contents is None or not hmac.compare_digest(digest(contents), recorded):
                raise ValueError("Managed systemd unit missing or locally modified: " + path.name)


def _require_legacy_backup(state: dict) -> None:
    if state.get("legacy_backup_sha256"):
        content = checked_regular(LEGACY_BACKUP)
        if content is None or not hmac.compare_digest(
                digest(content), state["legacy_backup_sha256"]):
            raise ValueError("Legacy recovery backup is missing or modified")


def status(root: Path, *, allow_legacy_migration: bool = False) -> None:
    _require_no_pending_transaction()
    state = load_state()
    if not state or state["root"] != str(root):
        raise ValueError("This Mailcow installation has no matching managed state")
    _require_legacy_backup(state)
    _verify_managed_units(state)
    _verify_mount_helper(state)
    _verify_protected_key(state)
    if state.get("override_hash"):
        _check_mount_plan(root, state)
        if state.get("activation_status") == "configured-unverified":
            _verify_active_mount(root, state["override_hash"])
    if state.get("update_backup_sha256"):
        backup = checked_regular(UPDATE_BACKUP)
        if backup is None or not hmac.compare_digest(
                digest(backup), state["update_backup_sha256"]):
            raise ValueError("Managed update rollback checkpoint missing or modified")
    if STORAGE_ROOT is not None and rspamd_references(root) != (sorted(FILES.values()) if state.get("override_hash") else []):
        raise ValueError("Incomplete Rspamd adapter reference inventory")
    for source, rel in FILES.items():
        current = checked_regular(adapter_file(root, rel))
        if current is None or digest(current) != state["files"][source]:
            raise ValueError("Missing or modified Rspamd adapter: " + rel)
    helper = checked_regular(RUNTIME / "sync_domain_policy.py")
    if helper is None or digest(helper) != state["sync_hash"]:
        raise ValueError("Missing or modified synchronization helper")
    if state.get("installer_hash"):
        installer = checked_regular(RUNTIME / "mailcow_setup.py")
        if installer is None or digest(installer) != state["installer_hash"]:
            raise ValueError("Missing or locally modified managed installer")
    conf = (root / "data/conf/rspamd/rspamd.conf.local").read_text()
    split_config(conf, state)
    policy_path = _policy_path(root, state)
    if not state.get("override_hash") and _legacy_policy_untrusted(root):
        if not allow_legacy_migration:
            raise ValueError("Legacy policy ownership changed; authenticated migration required")
        print("Legacy policy is untrusted; a fresh authenticated policy is required for activation")
    elif checked_regular(policy_path) is None:
        if state.get("activation_status") == "prepared":
            print("Local domain policy PENDING; will be installed during explicit activation")
        else:
            raise ValueError("Missing installed local domain policy; cannot claim configured status")
    else:
        run([sys.executable, str(RUNTIME / "sync_domain_policy.py"), "--status",
             "--output", str(policy_path)])
    print("Configured file hashes validated; activation_status="
          + state.get("activation_status", "unknown-legacy") + "; SMTP delivery NOT tested")


def prepare(root: Path, source: Path, revision: str, url: str,
            failure_policy: str | None = None, adopt_unmanaged: bool = False,
            system_senders: list[str] | None = None,
            max_message_size_mib: int | None = None,
            max_output_size_mib: int | None = None,
            confirm_isolated_capacity_test: bool = False, *, engine_key: str | None = None,
            protected_engine_key: bool = False) -> None:
    _require_no_pending_transaction()
    values = _assert_source(source, revision)
    url = engine_url(url)
    policy_was_requested = failure_policy is not None
    previous = load_state()
    if previous:
        _verify_protected_key(previous)
    if protected_engine_key and (previous is not None or adopt_unmanaged):
        raise ValueError("Protected Engine key opt-in requires a fresh managed installation")
    if STORAGE_ROOT is not None:
        if adopt_unmanaged:
            raise ValueError("Manual adoption requires legacy layout until migration is supported")
        expected_refs = sorted(FILES.values()) if previous and previous.get("override_hash") else []
        if rspamd_references(root) != expected_refs:
            raise ValueError("Unexpected Rspamd references before prepare")
    if adopt_unmanaged and previous is not None:
        raise ValueError("Unmanaged adoption is only possible before managed installation")
    if failure_policy is None:
        # Legacy managed installations always generated Enabled. A repeat
        # prepare must preserve the saved choice rather than reset Disabled.
        failure_policy = previous.get("failure_policy", "enabled") if previous else "enabled"
    if failure_policy not in ("enabled", "disabled"):
        raise ValueError("Failure Policy must be enabled or disabled")
    if previous and previous["root"] != str(root):
        raise ValueError("Existing installer state refers to another Mailcow installation")
    _check_mount_plan(root, previous)
    if previous:
        _require_legacy_backup(previous)
        _verify_managed_units(previous)
        _verify_mount_helper(previous)
        if previous.get("update_backup_sha256"):
            update_checkpoint = checked_regular(UPDATE_BACKUP)
            if update_checkpoint is None or not hmac.compare_digest(
                    digest(update_checkpoint), previous["update_backup_sha256"]):
                raise ValueError("Managed update rollback checkpoint missing or modified")
        # Update must not replace a locally edited installer, even if the Lua
        # and policy helper happen to match their saved hashes.
        if previous.get("installer_hash"):
            installer = checked_regular(RUNTIME / "mailcow_setup.py")
            if installer is None or digest(installer) != previous["installer_hash"]:
                raise ValueError("Locally edited managed installer; refusing update")
    conf_path = root / "data/conf/rspamd/rspamd.conf.local"
    raw_conf = checked_regular(conf_path)
    original_conf = raw_conf.decode("utf-8") if raw_conf is not None else ""
    legacy = None
    preexisting_engine_key = None
    if adopt_unmanaged:
        rest, legacy = extract_unmanaged_config(original_conf, url)
        if policy_was_requested and failure_policy != legacy["failure_policy"]:
            raise ValueError("Migration cannot silently change the live failure policy")
        failure_policy = legacy["failure_policy"]
        if checked_regular(STATE) is not None or checked_regular(LEGACY_BACKUP) is not None:
            raise ValueError("Existing managed state or legacy backup requires review")
        preexisting_engine_key = checked_regular(SECRET)
        if preexisting_engine_key is not None:
            metadata = SECRET.stat()
            if (os.geteuid() == 0 and metadata.st_uid != 0) or stat.S_IMODE(metadata.st_mode) != 0o600:
                raise ValueError("Existing Engine key must be root-owned with mode 0600")
            expected_key = legacy["engine_api_key"].encode("utf-8")
            if not (hmac.compare_digest(preexisting_engine_key, expected_key) or
                    hmac.compare_digest(preexisting_engine_key, expected_key + b"\n")):
                raise ValueError("Existing Engine key differs from unmanaged Rspamd configuration")
        policy_path = root / "data/conf/rspamd" / POLICY_REL
        existing_policy = checked_regular(policy_path)
        if existing_policy is not None:
            # Adoption must not silently trust an arbitrary local policy. Verify
            # the full v2 digest and schema before any configuration is modified.
            # The subsequent authenticated sync remains mandatory at prepare
            # and activation; a digest alone is not source authentication.
            try:
                from .sync_domain_policy import validate_snapshot, strict_object
            except ModuleNotFoundError:
                # The standalone installer also runs as scripts/mailcow_setup.py
                # from a Mailcow working directory without repository root on sys.path.
                from sync_domain_policy import validate_snapshot, strict_object
            try:
                policy_data = json.loads(existing_policy.decode("utf-8"),
                                         object_pairs_hook=strict_object)
                validate_snapshot(policy_data, allow_legacy=True)
            except (ValueError, UnicodeError, TypeError) as exc:
                raise ValueError("Invalid existing unmanaged policy snapshot") from exc
            if policy_path.stat().st_mode & 0o022:
                raise ValueError("Existing policy snapshot must not be group/world writable")
        if TIMER.exists() or SERVICE.exists():
            raise ValueError("Existing managed policy units require manual review")
        if RUNTIME.is_symlink() or SECRET.parent.is_symlink():
            raise ValueError("Symlinked OpenSigWeave runtime or secret directory is unsafe")
    else:
        rest, old = split_config(original_conf, previous)
        if previous is None and checked_regular(
                root / "data/conf/rspamd" / POLICY_REL) is not None:
            raise ValueError("Unmanaged policy snapshot exists; explicit review required")
    adapter_settings = legacy["adapter_settings"] if legacy else (
        previous.get("adapter_settings") if previous else None)
    if (max_message_size_mib is None) != (max_output_size_mib is None):
        raise ValueError("Both input and output MiB limits must be set together")
    if max_message_size_mib is not None:
        if adopt_unmanaged:
            raise ValueError("Capacity limits must be preserved during legacy adoption; adjust in a separate reviewed update")
        adapter_settings = dict(adapter_settings or {
            "inline_images": "external", "max_response_size": 6291456,
            "timeout": 5.0,
        })
        adapter_settings["max_message_size_mib"] = max_message_size_mib
        adapter_settings["max_output_size_mib"] = max_output_size_mib
    if system_senders is not None:
        if adopt_unmanaged:
            raise ValueError("Set system mail senders after adopting the reviewed legacy installation")
        adapter_settings = dict(adapter_settings or {
            "inline_images": "external", "max_response_size": 6291456,
            "timeout": 5.0,
        })
        adapter_settings["system_mail_senders"] = system_senders
        if not valid_adapter_settings(adapter_settings):
            raise ValueError("Invalid system mail sender allowlist")
    if adapter_settings is not None and not valid_adapter_settings(adapter_settings):
        raise ValueError("Invalid Mailcow capacity or adapter settings")
    explicit_capacity_change = max_message_size_mib is not None
    adopting_increased = bool(adopt_unmanaged and adapter_settings and (
        adapter_settings.get("max_message_size_mib", 50) > 50
        or adapter_settings.get("max_output_size_mib", 50) > 50))
    increasing = bool(adapter_settings and (
        adapter_settings.get("max_message_size_mib", 50) > 50 or
        adapter_settings.get("max_output_size_mib", 50) > 50))
    if increasing and (explicit_capacity_change or adopting_increased) and not confirm_isolated_capacity_test:
        raise ValueError("Increased Mailcow limits require explicit isolated staging acknowledgment")
    for src, rel in FILES.items():
        target = adapter_file(root, rel)
        existing = checked_regular(target)
        if previous:
            if existing is None or digest(existing) != previous["files"][src]:
                raise ValueError("Missing or edited managed adapter file: " + rel)
        elif existing is not None and existing != values[src] and not adopt_unmanaged:
            raise ValueError("Unmanaged or locally edited adapter file: " + str(target))
    if previous and revision == previous["revision"]:
        if (any(digest(values[src]) != previous["files"][src] for src in FILES)
                or digest(values["scripts/sync_domain_policy.py"]) != previous["sync_hash"]
                or (previous.get("installer_hash")
                    and digest(values["scripts/mailcow_setup.py"]) != previous["installer_hash"])):
            raise ValueError("Release content hashes changed without changing pinned revision")
    # Signed bootstrap passes an authenticated, in-memory key. New secrets
    # are not persisted until the recovery journal has captured absence.
    provision_key = False
    if legacy:
        key = legacy["engine_api_key"]
        if engine_key is not None and not hmac.compare_digest(key, engine_key):
            raise ValueError("Engine key does not match adopted configuration")
    elif engine_key is not None:
        key = engine_key
        if previous or os.path.lexists(SECRET):
            if not hmac.compare_digest(_key(create=False), key):
                raise ValueError("Existing Engine key differs; refusing replacement")
        else:
            provision_key = True
    else:
        # Protected fresh installs must not create credentials before the
        # durable transaction journal. Require signed provisioning or an
        # existing protected key rather than falling back to interactive
        # nontransactional secret creation.
        key = _key(create=previous is None and not protected_engine_key)
    if len(key) < 32 or len(key) > 4096 or any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in key):
        raise ValueError("Invalid saved ENGINE_API_KEY")
    # Explicit adoption preserves the entire legacy configuration and module
    # inventory, so a failed staged deployment can restore those exact bytes.
    legacy_payload = _legacy_archive(root, raw_conf) if legacy else None
    local_sync = RUNTIME / "sync_domain_policy.py"
    existing_sync = checked_regular(local_sync)
    if previous and (existing_sync is None
                     or digest(existing_sync) != previous["sync_hash"]):
        raise ValueError("Missing or edited synchronization helper; refusing update")
    if existing_sync is not None and not previous:
        if existing_sync != values["scripts/sync_domain_policy.py"]:
            raise ValueError("Existing, unmanaged synchronization helper")
    if previous:
        old_policy_path = _policy_path(root, previous)
        untrusted_legacy = not previous.get("override_hash") and _legacy_policy_untrusted(root)
        policy_snapshot = None if untrusted_legacy else checked_regular(old_policy_path)
        if not untrusted_legacy and policy_snapshot is None and previous.get("activation_status") != "prepared":
            raise ValueError("Existing managed policy snapshot is missing")
        if policy_snapshot is not None:
            # Use the verified current helper; do not silently trust bad data.
            run([sys.executable, str(local_sync), "--status", "--output",
                 str(old_policy_path)], root)
        if untrusted_legacy:
            print("Legacy policy ownership changed; leaving it untouched until authenticated migration")
    if legacy and checked_regular(RUNTIME / "mailcow_setup.py") is not None:
        raise ValueError("Existing installer runtime requires manual review")
    local_mount = RUNTIME / "mailcow_policy_mount.py"
    if not (previous and previous.get("mount_hash")):
        existing_mount = checked_regular(local_mount)
        if existing_mount is not None and (existing_mount != values[MOUNT_HELPER]
                or local_mount.stat().st_mode & 0o022
                or (os.geteuid() == 0 and local_mount.stat().st_uid != 0)):
            raise ValueError("Untracked policy mount helper; explicit recovery required")
    if previous and revision == previous["revision"] and previous.get("mount_hash") != digest(values[MOUNT_HELPER]):
        raise ValueError("Policy mount helper changed without changing pinned revision")
    local_lock = RUNTIME / "adapter_lock.py"
    if not (previous and previous.get("lock_hash")):
        existing_lock = checked_regular(local_lock)
        if existing_lock is not None and (existing_lock != values[LOCK_HELPER]
                or local_lock.stat().st_mode & 0o022
                or (os.geteuid() == 0 and local_lock.stat().st_uid != 0)):
            raise ValueError("Untracked lifecycle lock helper; explicit recovery required")
    if previous and revision == previous["revision"] and previous.get("lock_hash") != digest(values[LOCK_HELPER]):
        raise ValueError("Lifecycle lock helper changed without changing pinned revision")
    # Verify installation destinations before touching any existing files.
    mount._trusted_directory(RUNTIME, create=True)
    mount._trusted_directory(LAUNCHER.parent)
    for path, name, label, mode in _manager_assets():
        existing = mount._protected_regular(path)
        if previous and previous.get(label):
            if existing is None or digest(existing) != previous[label]:
                raise ValueError("Missing or locally modified manager runtime")
        elif existing is not None and existing != values[name]:
            raise ValueError("Untracked manager runtime; explicit recovery required")
        if previous and revision == previous["revision"] and previous.get(label) != digest(values[name]):
            raise ValueError("Manager content changed without changing pinned revision")
    launcher = protected_managed_file(LAUNCHER)
    if launcher is not None and (launcher != launcher_bytes()
            or stat.S_IMODE(LAUNCHER.stat().st_mode) != 0o755):
        raise ValueError("Foreign or modified global adapter launcher")
    if STORAGE_ROOT is not None and launcher is None and os.path.lexists(LAUNCHER):
        raise ValueError("Untracked dangling launcher reference")
    if previous and previous.get("launcher_hash") and launcher is None:
        raise ValueError("Missing managed global adapter launcher")
    # Same-revision, intact and unchanged preparation is a true no-op:
    # no rewritten files, checkpoint, timer change or restart.
    # Never write an inline secret even transiently on protected installs.
    # An unactivated file-based adapter fails closed until its read-only bind
    # mount is verified and the Rspamd container is recreated.
    use_protected_key = bool(protected_engine_key or (previous and previous.get("protected_key_sha256")))
    block = managed_block(url, key, failure_policy, adapter_settings,
                          external=bool(use_protected_key or (previous and previous.get("override_hash"))),
                          key_from_mount=use_protected_key)
    new_config = (rest + "\n\n" if rest else "") + block + "\n"
    if previous and previous["revision"] == revision and original_conf == new_config:
        print("Already prepared at the same revision; configuration left unchanged")
        return
    # Older policy timers predate the common lock. Stop and disable them
    # before replacing the runtime; persist the former state for recovery.
    migrating_lock = bool(previous and not previous.get("lock_hash")
                          and (os.path.lexists(TIMER) or os.path.lexists(SERVICE)))
    if migrating_lock:
        if not _systemd_available() or not all(previous.get(label) for label in ("timer_hash", "service_hash")):
            raise ValueError("Legacy timer ownership cannot be proven; manual migration review required")
        _verify_managed_units(previous)
        runtime = _timer_runtime()
    else:
        runtime = None
    if protected_engine_key:
        mount.KEY_MOUNT_ENABLED = True
        # Reject any existing cross-service/volume exposure of the future
        # protected key parent BEFORE creating the credential.
        mount.verify_effective_config(mount.effective_config(root), required=False)
    if provision_key:
        mount._trusted_directory(SECRET.parent.parent)
        SECRET.parent.mkdir(mode=0o700, exist_ok=True)
        mount._trusted_directory(SECRET.parent)
    protected_digest = mount.key_digest((key + "\n").encode("ascii")) if protected_engine_key else None
    before = _snapshot(root, key_rollback_sha256=protected_digest)
    journal = _runtime_journal(before, runtime) if runtime is not None else before
    atomic(JOURNAL, journal, 0o600)
    try:
        if migrating_lock:
            _disable_timer(stop=True)
            _stop_policy_units()
        if provision_key:
            mount._trusted_directory(SECRET.parent)
            mount._create_exclusive(SECRET, (key + "\n").encode(), mode=0o600)
        if protected_engine_key:
            staged, staged_sha = mount.stage_protected_engine_key(key)
            if not hmac.compare_digest(staged_sha, protected_digest):
                raise ValueError("Protected Engine key staged digest mismatch")
        if previous:
            checkpoint = _previous_revision(before)
            atomic(UPDATE_BACKUP, checkpoint, 0o600)
        if legacy:
            atomic(LEGACY_BACKUP, legacy_payload, 0o600)
            if preexisting_engine_key is None:
                atomic(SECRET, (key + "\n").encode(), 0o600)
        # Synchronize first and fail closed: do not activate incomplete offline policies.
        try:
            RUNTIME.mkdir(mode=0o755, parents=True, exist_ok=True)
            atomic(local_sync, values["scripts/sync_domain_policy.py"], 0o644)
            atomic(local_mount, values[MOUNT_HELPER], 0o644)
            atomic(local_lock, values[LOCK_HELPER], 0o644)
            # Do not publish a new mount or replace the active policy in prepare.
            # Keep the existing layout until explicit activation.
            if not (previous and previous.get("override_hash")):
                policy_directory = root / "data/conf/rspamd/local.d/opensigweave-policy"
                if policy_directory.is_symlink():
                    raise ValueError("Refusing symlinked Rspamd OpenSigWeave policy directory")
                policy_directory.mkdir(parents=True, exist_ok=True, mode=0o755)
            sync_policy(root, url, dry_run=True)
        except Exception:
            if existing_sync is None:
                local_sync.unlink(missing_ok=True)
            else:
                atomic(local_sync, existing_sync, 0o644)
            if legacy:
                if preexisting_engine_key is None:
                    SECRET.unlink(missing_ok=True)
                LEGACY_BACKUP.unlink(missing_ok=True)
            raise
        conf_mode = stat.S_IMODE(conf_path.stat().st_mode) if raw_conf is not None else 0o644
        backup = {str(conf_path): raw_conf}
        for src, rel in FILES.items():
            path = adapter_file(root, rel)
            backup[str(path)] = checked_regular(path)
        try:
            for src, rel in FILES.items():
                atomic(adapter_file(root, rel), values[src], 0o644)
            # Config contains the secret: prevent ordinary host users from reading it.
            atomic(conf_path, new_config.encode(), 0o600)
            atomic(RUNTIME / "mailcow_setup.py", values["scripts/mailcow_setup.py"], 0o755)
            for path, name, label, mode in _manager_assets():
                atomic(path, values[name], mode)
            if launcher is None:
                # Publish exclusively: do not replace a path created after preflight.
                if STORAGE_ROOT is not None:
                    atomic(LAUNCHER, launcher_bytes(), 0o755)
                else:
                    mount._create_exclusive(LAUNCHER, launcher_bytes(), mode=0o755)
            next_state = {
                "root": str(root), "revision": revision, "engine_url": url,
                "failure_policy": failure_policy,
                "files": {src: digest(values[src]) for src in FILES},
                "sync_hash": digest(values["scripts/sync_domain_policy.py"]),
                "installer_hash": digest(values["scripts/mailcow_setup.py"]),
                "mount_hash": digest(values[MOUNT_HELPER]),
                "lock_hash": digest(values[LOCK_HELPER]),
                "manager_hash": digest(values[MANAGER_HELPER]),
                "lifecycle_hash": digest(values[LIFECYCLE_HELPER]),
                "package_hash": digest(values[PACKAGE_HELPER]),
                "distribution_hash": digest(values[DISTRIBUTION_HELPER]),
                "trust_hash": digest(values[TRUST_HELPER]),
                "compose_snapshot_hash": digest(values[COMPOSE_SNAPSHOT_HELPER]),
                "acl_trust_hash": digest(values[ACL_TRUST_HELPER]),
                "rspamd_runtime_hash": digest(values[RSPAMD_RUNTIME_HELPER]),
                "launcher_hash": digest(launcher_bytes()),
                "activation_status": "prepared",
            }
            if adapter_settings:
                next_state["adapter_settings"] = adapter_settings
            if protected_digest:
                next_state["protected_key_sha256"] = protected_digest
            if previous:
                next_state["update_backup_sha256"] = digest(checkpoint)
                for label in ("service_hash", "timer_hash", "override_hash",
                              "protected_key_sha256"):
                    if label in previous:
                        next_state[label] = previous[label]
            if legacy:
                next_state["legacy_backup_sha256"] = digest(legacy_payload)
            elif previous and previous.get("legacy_backup_sha256"):
                # Never lose the original manual-install recovery path on upgrade.
                next_state["legacy_backup_sha256"] = previous["legacy_backup_sha256"]
            atomic(STATE, (json.dumps(next_state, sort_keys=True) + "\n").encode(), 0o600)
            run(["docker", "compose", "exec", "-T", "rspamd-mailcow",
                 "rspamadm", "configtest"], root)
        except Exception:
            for path, content in backup.items():
                target = Path(path)
                if content is None:
                    target.unlink(missing_ok=True)
                else:
                    atomic(target, content, conf_mode if target == conf_path else 0o644)
            if previous is None:
                STATE.unlink(missing_ok=True)
            else:
                atomic(STATE, (json.dumps(previous, sort_keys=True) + "\n").encode(), 0o600)
            if legacy:
                (RUNTIME / "mailcow_setup.py").unlink(missing_ok=True)
                if existing_sync is None:
                    local_sync.unlink(missing_ok=True)
                SECRET.unlink(missing_ok=True)
                LEGACY_BACKUP.unlink(missing_ok=True)
            raise
        if migrating_lock:
            _restore_timer_runtime(runtime)
        print("Prepared and passed rspamadm configtest. Activation is a separate explicit step.")

    except Exception:
        # Preserve *all* original files, including synchronized policy,
        # installer runtime and previous update checkpoint. A process kill
        # keeps JOURNAL for an explicit 'recover' instead.
        if migrating_lock:
            _runtime_restore(root, journal)
        else:
            _restore_snapshot(root, before)
        JOURNAL.unlink()
        raise
    else:
        JOURNAL.unlink()


def _systemd_available() -> bool:
    return shutil.which("systemctl") is not None and Path("/run/systemd/system").is_dir()


def _verify_active_mount(root: Path, recorded_sha: str) -> None:
    mount.plan_override(root, recorded_sha=recorded_sha)
    project = mount.verify_effective_config(mount.effective_config(root))
    mount.verify_running(root, project=project)
    # Mailcow's supported Rspamd image runs workers as _rspamd. A root-only
    # readability check would not prove the actual worker can read policy.
    target = mount.POLICY_TARGET + "/" + mount.POLICY_FILENAME
    run(["docker", "compose", "exec", "-T", "--user", "_rspamd", "rspamd-mailcow",
         "sh", "-c", 'test -r "$1" && test ! -w "$1" && test ! -w "$2"',
         "osw-policy-check", target, mount.POLICY_TARGET], root)
    if mount.KEY_MOUNT_ENABLED:
        key_target = mount.KEY_TARGET + "/" + mount.PROTECTED_KEY_NAME
        run(["docker", "compose", "exec", "-T", "--user", "_rspamd",
             "rspamd-mailcow", "sh", "-c",
             'test -r "$1" && test ! -w "$1" && test ! -w "$2"',
             "osw-key-check", key_target, mount.KEY_TARGET], root)
    if STORAGE_ROOT is not None:
        if rspamd_references(root) != sorted(FILES.values()):
            raise ValueError("Missing Rspamd module reference")
        for rel in FILES.values():
            run(["docker", "compose", "exec", "-T", "--user", "_rspamd", "rspamd-mailcow",
                 "sh", "-c", 'test -r "$1" && test ! -w "$1" && test ! -w "$2"',
                 "osw-module-check", "/etc/rspamd/" + rel, mount.RSPAMD_TARGET], root)


def _verify_no_active_mount(root: Path) -> None:
    project = mount.verify_effective_config(mount.effective_config(root), required=False)
    mount.verify_running(root, project=project, required=False)


def _require_equivalent_legacy_policy(root: Path) -> None:
    """Never re-enable a stale/untrusted legacy fail-open exemption."""
    if _legacy_policy_untrusted(root):
        raise ValueError("Legacy policy ownership is not trusted; rollback would reintroduce the defect")
    if __package__:
        from .sync_domain_policy import installed_snapshot
    else:
        from sync_domain_policy import installed_snapshot
    legacy = installed_snapshot(root / "data/conf/rspamd" / POLICY_REL)
    external = installed_snapshot(mount.POLICY_DIRECTORY / mount.POLICY_FILENAME)
    if not legacy or not external or legacy["domains"] != external["domains"]:
        raise ValueError("Legacy policy is missing, invalid or differs from the active policy; refusing unsafe rollback")


def plan_protected_key_migration(root: Path) -> dict:
    """Read-only preflight for an already activated inline-key installation.

    No key staging, Compose edits, daemon recreation or state changes occur.
    A clean plan is NOT authorization to bypass the protected Compose boundary.
    """
    _require_no_pending_transaction()
    state = load_state()
    if not state or state.get("root") != str(root):
        raise ValueError("PROTECTED_KEY_MIGRATION_MANAGED_INSTALL_REQUIRED")
    if state.get("protected_key_sha256"):
        raise ValueError("PROTECTED_KEY_ALREADY_CONFIGURED")
    if not state.get("override_hash") or state.get("activation_status") != "configured-unverified":
        raise ValueError("PROTECTED_KEY_MIGRATION_ACTIVE_EXTERNAL_MOUNT_REQUIRED")
    # Verify the currently installed scripts, config, timer, policy and actual
    # container before considering a future credential cutover.
    status(root)
    mount.KEY_MOUNT_ENABLED = False
    old_override = mount.read_override(root)
    if old_override != mount.override_bytes() or digest(old_override) != state["override_hash"]:
        raise ValueError("PROTECTED_KEY_MIGRATION_OVERRIDE_CHANGED")
    key = _key(create=False)
    current = checked_regular(root / "data/conf/rspamd/rspamd.conf.local")
    if current is None or not split_config(current.decode("utf-8"), state, key=key)[1]:
        raise ValueError("PROTECTED_KEY_MIGRATION_CONFIG_CHANGED")
    # A migration cannot silently adopt a staged key or replace a foreign
    # private directory or symlink. Existing host ancestors must be trusted.
    target = mount.KEY_DIRECTORY / mount.PROTECTED_KEY_NAME
    if os.path.lexists(target) or os.path.lexists(mount.KEY_DIRECTORY):
        raise ValueError("PROTECTED_KEY_MIGRATION_FOREIGN_KEY_PATH")
    parent = mount.KEY_DIRECTORY.parent
    if os.path.lexists(parent):
        mount._trusted_directory(parent)
        if stat.S_IMODE(parent.lstat().st_mode) & 0o077:
            raise ValueError("PROTECTED_KEY_MIGRATION_PARENT_NOT_PRIVATE")
    else:
        mount._trusted_directory(parent.parent)
    # Check that existing service/volume mount sources would not disclose the
    # new key's parent. This does not open or trust unverified Compose inputs.
    effective = mount.effective_config(root)
    mount.verify_effective_config(effective)
    mount.verify_future_key_parent_isolation(effective)
    # Calculate deterministic, non-secret cutover artifacts now. A later
    # transaction must revalidate the active state and these digests before
    # publishing either artifact; a preflight result is not a stale approval.
    mount.KEY_MOUNT_ENABLED = True
    try:
        candidate_override = mount.override_bytes()
    finally:
        mount.KEY_MOUNT_ENABLED = False
    if candidate_override == old_override:
        raise ValueError("PROTECTED_KEY_MIGRATION_OVERRIDE_NOT_CHANGED")
    candidate_block = managed_block(
        state["engine_url"], "", state.get("failure_policy", "enabled"),
        state.get("adapter_settings"), external=True, key_from_mount=True)
    if "  engine_api_key = " in candidate_block or key in candidate_block:
        raise ValueError("PROTECTED_KEY_MIGRATION_INLINE_KEY_REJECTED")
    return {
        "candidate_override_sha256": digest(candidate_override),
        "candidate_managed_block_sha256": digest(candidate_block.encode("utf-8")),
        "current_override_sha256": state["override_hash"],
        "eligible": True,
        "mode": "read_only_preflight",
        "installation_revision": state["revision"],
        "current_policy_layout": "external",
        "current_key_mode": "inline",
        "target_key_mode": "read_only_mount",
        "requires_protected_compose_cutover": True,
        "requires_explicit_approval": True,
        "changes_applied": False,
    }


def migrate_protected_engine_key(root: Path) -> None:
    """Explicit, journaled cutover of an active managed inline-key installation.

    Both Compose and the existing credential must already be in the trusted
    boundary: migration does NOT relax the Mailcow ACL preflight.
    """
    plan = plan_protected_key_migration(root)
    if not _systemd_available():
        raise ValueError("PROTECTED_KEY_MIGRATION_SYSTEMD_REQUIRED")
    state = load_state()
    original_sha = plan["current_override_sha256"]
    key = _key(create=False)
    new_digest = mount.key_digest((key + "\n").encode("ascii"))
    previous_override = mount.read_override(root)
    previous_config_path = root / "data/conf/rspamd/rspamd.conf.local"
    previous_config = checked_regular(previous_config_path).decode("utf-8")
    _, old_block = split_config(previous_config, state, key=key)
    if not old_block:
        raise ValueError("PROTECTED_KEY_MIGRATION_CONFIG_CHANGED")
    proposed_block = managed_block(
        state["engine_url"], "", state.get("failure_policy", "enabled"),
        state.get("adapter_settings"), external=True, key_from_mount=True)
    if digest(proposed_block.encode("utf-8")) != plan["candidate_managed_block_sha256"]:
        raise ValueError("PROTECTED_KEY_MIGRATION_PREVIEW_CHANGED")
    new_config = previous_config.replace(old_block, proposed_block, 1)
    old_project = mount.verify_effective_config(mount.effective_config(root))
    mount.KEY_MOUNT_ENABLED = True
    try:
        proposed_override = mount.override_bytes()
        if digest(proposed_override) != plan["candidate_override_sha256"]:
            raise ValueError("PROTECTED_KEY_MIGRATION_PREVIEW_CHANGED")
        metadata = {"old_override_sha256": original_sha,
                    "new_override_sha256": digest(proposed_override)}
        before = _snapshot(root, key_rollback_sha256=new_digest,
                           key_migration=metadata)
        runtime = _timer_runtime()
        journal = _runtime_journal(before, runtime)
        atomic(JOURNAL, journal, 0o600)
        recreate_attempted = False
        try:
            staged, staged_sha = mount.stage_protected_engine_key(key)
            if staged_sha != new_digest:
                raise ValueError("PROTECTED_KEY_MIGRATION_STAGED_KEY_CHANGED")
            _stop_policy_units()
            mount.KEY_MOUNT_ENABLED = False
            if (mount.read_override(root) != previous_override
                    or digest(previous_override) != original_sha):
                raise ValueError("PROTECTED_KEY_MIGRATION_OVERRIDE_CHANGED")
            destination = mount.OVERRIDE_SOURCE or root / mount.OVERRIDE_NAME
            mount._trusted_directory(destination.parent)
            atomic(destination, proposed_override, 0o644)
            mount.KEY_MOUNT_ENABLED = True
            if mount.verify_effective_config(mount.effective_config(root)) != old_project:
                raise ValueError("PROTECTED_KEY_MIGRATION_PROJECT_CHANGED")
            if checked_regular(previous_config_path).decode("utf-8") != previous_config:
                raise ValueError("PROTECTED_KEY_MIGRATION_CONFIG_CHANGED")
            atomic(previous_config_path, new_config.encode("utf-8"), 0o600)
            # Journal the intent before the first potentially irreversible
            # Docker recreation. An uncertain result requires explicit recover.
            runtime["recreate"] = True
            journal = _runtime_journal(before, runtime)
            atomic(JOURNAL, journal, 0o600)
            recreate_attempted = True
            run(["docker", "compose", "up", "-d", "--no-deps", "--force-recreate",
                 "rspamd-mailcow"], root)
            _verify_active_mount(root, metadata["new_override_sha256"])
            run(["docker", "compose", "exec", "-T", "rspamd-mailcow",
                 "rspamadm", "configtest"], root)
            run(["systemctl", "daemon-reload"])
            run(["systemctl", "enable", "--now", TIMER.name])
            state["protected_key_sha256"] = new_digest
            state["override_hash"] = metadata["new_override_sha256"]
            state["activation_status"] = "configured-unverified"
            atomic(STATE, (json.dumps(state, sort_keys=True) + "\n").encode(), 0o600)
        except Exception:
            if recreate_attempted:
                state["activation_status"] = "uncertain"
                atomic(STATE, (json.dumps(state, sort_keys=True) + "\n").encode(), 0o600)
            else:
                _runtime_restore(root, journal)
                JOURNAL.unlink()
            raise
        else:
            JOURNAL.unlink()
    finally:
        current = load_state()
        mount.KEY_MOUNT_ENABLED = bool(current and current.get("protected_key_sha256"))
    print("Protected Engine key migration activated; SMTP delivery remains unverified.")


def activate(root: Path) -> None:
    _require_no_pending_transaction()
    status(root, allow_legacy_migration=True)
    if not _systemd_available():
        raise ValueError("Automatic synchronization requires a systemd timer; configure an equivalent root cron job manually")
    state = load_state()
    if not state.get("mount_hash"):
        raise ValueError("Prepare a verified mount-aware adapter release before activation")
    _check_mount_plan(root, state)
    _verify_protected_key(state)
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", str(root)):
        raise ValueError("Mailcow directory contains unsupported systemd path characters")
    destination = mount.ensure_policy_directory()
    url = state["engine_url"].removesuffix(ENGINE_SUFFIX) + "/api/v1/mail/domain-policy"
    service = ("[Unit]\nDescription=OpenSigWeave authenticated domain policy synchronization\n"
               "[Service]\nType=oneshot\nUser=root\nExecStart=/usr/bin/python3 "
               + str(RUNTIME / "sync_domain_policy.py") + " --url " + url
               + " --key-file " + str(SECRET) + " --output " + str(destination) + " --report-status\n"
               "NoNewPrivileges=true\nPrivateTmp=true\n")
    timer = ("[Unit]\nDescription=OpenSigWeave domain policy synchronization timer\n"
             "[Timer]\nOnBootSec=2min\nOnUnitActiveSec=5min\nPersistent=true\n"
             "[Install]\nWantedBy=timers.target\n")
    for target, label in ((SERVICE, "service_hash"), (TIMER, "timer_hash")):
        old = checked_regular(target)
        if old is not None and not state.get(label):
            raise ValueError("Refusing to overwrite an untracked systemd unit")
    previous_mount = state.get("override_hash")
    if (previous_mount and state.get("activation_status") == "configured-unverified"
            and checked_regular(SERVICE) == service.encode()
            and checked_regular(TIMER) == timer.encode()):
        _verify_active_mount(root, previous_mount)
        # The timer and manual sync use atomic replacement; no container
        # restart is needed to refresh a directory-mounted snapshot.
        sync_policy(root, state["engine_url"], external=True)
        print("Already activated; policy refreshed without container recreation")
        return
    before = _snapshot(root)
    runtime = _timer_runtime()
    journal = _runtime_journal(before, runtime)
    atomic(JOURNAL, journal, 0o600)
    restart_attempted = False
    try:
        # Validate old config syntax before touching the running service.
        run(["docker", "compose", "exec", "-T", "rspamd-mailcow",
             "rspamadm", "configtest"], root)
        _stop_policy_units()
        # A fresh authenticated fetch is mandatory. The old policy is not
        # copied or chowned, and remains available to the old runtime.
        sync_policy(root, state["engine_url"], external=True)
        run([sys.executable, str(RUNTIME / "sync_domain_policy.py"), "--status",
             "--output", str(destination)])
        override_sha = mount.publish_override(root, recorded_sha=previous_mount)
        if STORAGE_ROOT is not None:
            set_rspamd_references(root, sorted(FILES.values()))
        path = root / "data/conf/rspamd/rspamd.conf.local"
        original = checked_regular(path).decode("utf-8")
        _, old = split_config(original, state)
        if not old:
            raise ValueError("Managed Rspamd block missing before activation")
        new = managed_block(state["engine_url"], _key(), state.get("failure_policy", "enabled"),
                            state.get("adapter_settings"), external=True,
                            key_from_mount=bool(state.get("protected_key_sha256")))
        if old != new:
            # Replace only the precise managed block, preserving all other bytes.
            atomic(path, original.replace(old, new, 1).encode(), 0o600)
        for target, content in ((SERVICE, service), (TIMER, timer)):
            atomic(target, content.encode(), 0o644)
        # Journal intent before the first potentially irreversible Docker
        # operation; recovery reconciles both file and runtime state.
        runtime["recreate"] = True
        journal = _runtime_journal(before, runtime)
        atomic(JOURNAL, journal, 0o600)
        restart_attempted = True
        run(["docker", "compose", "up", "-d", "--no-deps", "--force-recreate",
             "rspamd-mailcow"], root)
        _verify_active_mount(root, override_sha)
        run(["docker", "compose", "exec", "-T", "rspamd-mailcow",
             "rspamadm", "configtest"], root)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "--now", TIMER.name])
        state["override_hash"] = override_sha
        state["activation_status"] = "configured-unverified"
        state["service_hash"] = digest(service.encode())
        state["timer_hash"] = digest(timer.encode())
        atomic(STATE, (json.dumps(state, sort_keys=True) + "\n").encode(), 0o600)
    except Exception:
        if restart_attempted:
            # Keep the durable pre-operation checkpoint until explicit
            # recover reconciles the effective Compose project and timer.
            state["activation_status"] = "uncertain"
            atomic(STATE, (json.dumps(state, sort_keys=True) + "\n").encode(), 0o600)
        else:
            _runtime_restore(root, journal)
            JOURNAL.unlink()
        raise
    else:
        JOURNAL.unlink()
    print("Rspamd recreated with verified read-only policy directory; SMTP acceptance is NOT verified.")
    print("Send and inspect a real authenticated SMTP message in an approved test environment.")


def rollback_update(root: Path) -> None:
    """Restore the immediately previous managed revision, not uninstall."""
    _require_no_pending_transaction()
    status(root)
    state = load_state()
    expected = state.get("update_backup_sha256")
    if not expected:
        raise ValueError("No previous managed release checkpoint; use rollback for uninstall")
    archive = checked_regular(UPDATE_BACKUP)
    if archive is None or not hmac.compare_digest(digest(archive), expected):
        raise ValueError("Previous managed release checkpoint is missing or corrupted")
    prior = json.loads(archive)
    prior_state_blob = prior["files"].get("state")
    if not isinstance(prior_state_blob, str):
        raise ValueError("Previous managed checkpoint has no valid installation state")
    prior_state = json.loads(base64.b64decode(prior_state_blob, validate=True))
    if prior_state.get("root") != str(root):
        raise ValueError("Checkpoint refers to a different Mailcow installation")
    external = bool(state.get("override_hash"))
    prior_external = bool(prior_state.get("override_hash"))
    if state.get("protected_key_sha256") and not prior_state.get("protected_key_sha256"):
        raise ValueError("PROTECTED_KEY_MIGRATION_OLD_RELEASE_NOT_COMPATIBLE")
    cross_layout = external and not prior_external
    if prior_external and not external:
        raise ValueError("Prior external mount is not currently managed; explicit migration required")
    if state["engine_url"] != prior_state["engine_url"]:
        raise ValueError("Rollback would change the Engine while retaining its current policy; refusing")
    if cross_layout:
        if prior_state.get("activation_status") != "configured-unverified":
            raise ValueError("Prior legacy checkpoint was not activated; refusing unsafe rollback")
        _require_equivalent_legacy_policy(root)
    old_config = base64.b64decode(prior["files"]["config"], validate=True).decode("utf-8")
    current_config = (root / "data/conf/rspamd/rspamd.conf.local").read_text()
    old_rest, _ = split_config(old_config, prior_state, key=_key())
    current_rest, _ = split_config(current_config, state)
    if old_rest != current_rest:
        raise ValueError("Unrelated Rspamd configuration changed after update; refusing rollback")
    before = _snapshot(root)
    runtime = _timer_runtime() if external else None
    journal = _runtime_journal(before, runtime) if external else before
    atomic(JOURNAL, journal, 0o600)
    restart_attempted = False
    try:
        # Keep the latest authenticated policy and key. For a cross-layout
        # rollback, keep the mount-aware management code so that an
        # interruption is recoverable even if the previous release predates
        # the new journal schema.
        retain = ("policy", "key", "external-policy")
        if external:
            _stop_policy_units()
        # A previous release may predate the generic manager or current
        # journal schema. Retain the compatible management runtime across
        # adapter rollback, instead of making recover unavailable.
        retain_management = (cross_layout or bool(state.get("manager_hash") and not prior_state.get("manager_hash"))
                             or bool(state.get("trust_hash") and not prior_state.get("trust_hash")))
        if retain_management:
            retain += ("runtime:installer", "runtime:mount", "runtime:sync", "runtime:lock",
                       "runtime:manager", "runtime:lifecycle", "launcher",
                       "runtime:package", "runtime:distribution", "runtime:trust")
        if cross_layout:
            retain += ("override",)
        _restore_snapshot(root, archive, retain=retain)
        if cross_layout:
            mount.remove_owned_override(root, state["override_hash"])
        if retain_management:
            prior_state["management_revision"] = state.get("management_revision", state["revision"])
            for label in ("installer_hash", "mount_hash", "sync_hash", "lock_hash",
                          "manager_hash", "lifecycle_hash", "launcher_hash",
                          "package_hash", "distribution_hash", "trust_hash"):
                if label in state:
                    prior_state[label] = state[label]
            atomic(STATE, (json.dumps(prior_state, sort_keys=True) + "\n").encode(), 0o600)
        run(["docker", "compose", "exec", "-T", "rspamd-mailcow",
             "rspamadm", "configtest"], root)
        if external:
            runtime["recreate"] = True
            journal = _runtime_journal(before, runtime)
            atomic(JOURNAL, journal, 0o600)
        restart_attempted = True
        if external:
            run(["docker", "compose", "up", "-d", "--no-deps", "--force-recreate",
                 "rspamd-mailcow"], root)
            if prior_external:
                _verify_active_mount(root, prior_state["override_hash"])
            else:
                _verify_no_active_mount(root)
                # The very defect being fixed may recur on recreation.
                # If it does, keep the journal and restore the external
                # layout rather than reporting a successful downgrade.
                _require_equivalent_legacy_policy(root)
            run(["docker", "compose", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest"], root)
        else:
            run(["docker", "compose", "restart", "rspamd-mailcow"], root)
        if _systemd_available():
            run(["systemctl", "daemon-reload"])
            if TIMER.exists():
                run(["systemctl", "enable", "--now", TIMER.name])
            else:
                _disable_timer(stop=True)
        if cross_layout:
            # The legacy file has been independently validated after
            # recreation and is equivalent to the current external policy.
            (mount.POLICY_DIRECTORY / mount.POLICY_FILENAME).unlink()
            mount._fsync_directory(mount.POLICY_DIRECTORY)
    except Exception:
        if restart_attempted:
            current = load_state()
            current["activation_status"] = "uncertain"
            atomic(STATE, (json.dumps(current, sort_keys=True) + "\n").encode(), 0o600)
        else:
            if external:
                _runtime_restore(root, journal)
            else:
                _restore_snapshot(root, before)
            JOURNAL.unlink()
        raise
    else:
        JOURNAL.unlink()
    print("Previous managed adapter revision restored. SMTP acceptance remains unverified.")
    if cross_layout:
        print("Mount-aware management runtime retained for recovery; legacy policy verified after recreation.")




def rollback(root: Path) -> None:
    _require_no_pending_transaction()
    state = load_state()
    if not state or state["root"] != str(root):
        raise ValueError("No matching managed installation")
    # Rollback also works if a local policy snapshot was damaged.
    if state.get("override_hash"):
        _verify_managed_units(state)
        _verify_mount_helper(state)
        _check_mount_plan(root, state)
    for src, rel in FILES.items():
        current = checked_regular(adapter_file(root, rel))
        if current is None or digest(current) != state["files"][src]:
            raise ValueError("Locally modified adapter; refusing rollback: " + rel)
    path = root / "data/conf/rspamd/rspamd.conf.local"
    raw = path.read_text()
    rest, old = split_config(raw, state)
    if not old:
        raise ValueError("Managed block is absent")
    backup_payload = None
    if state.get("legacy_backup_sha256"):
        backup_payload = checked_regular(LEGACY_BACKUP)
        if backup_payload is None or not hmac.compare_digest(
                digest(backup_payload), state["legacy_backup_sha256"]):
            raise ValueError("Legacy backup missing or modified; refusing destructive rollback")
        old_record = json.loads(backup_payload)["files"]["rspamd.conf.local"]
        if not isinstance(old_record, str):
            raise ValueError("Legacy backup has no original Rspamd configuration")
        previous_config = base64.b64decode(old_record, validate=True).decode("utf-8")
        original_rest, _ = extract_unmanaged_config(previous_config, state["engine_url"])
        if rest != original_rest:
            raise ValueError("Unrelated Rspamd configuration changed after adoption; refusing rollback")
    if state.get("override_hash"):
        _rollback_external(root, state, raw, old, backup_payload)
        return
    if TIMER.exists():
        _disable_timer(stop=True)
    managed_snapshot = _legacy_archive(root, raw.encode()) if backup_payload is not None else None
    if backup_payload is not None:
        _restore_legacy(root, backup_payload)
    else:
        atomic(path, (rest + "\n").encode(), 0o600)
    try:
        run(["docker", "compose", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest"], root)
    except Exception:
        if managed_snapshot is not None:
            _restore_legacy(root, managed_snapshot)
        else:
            atomic(path, raw.encode(), 0o600)
        raise
    run(["docker", "compose", "restart", "rspamd-mailcow"], root)
    if backup_payload is None:
        for src, rel in FILES.items():
            adapter_file(root, rel).unlink()
    STATE.unlink()
    UPDATE_BACKUP.unlink(missing_ok=True)
    print("Managed adapter rolled back; restored legacy files where available.")


def _rollback_external(root: Path, state: dict, raw: str, old: str,
                       backup_payload: bytes | None) -> None:
    """Explicit uninstall or restoration of reviewed manual integration."""
    if not _systemd_available():
        raise ValueError("systemd is required to safely remove the external policy timer")
    restore_legacy_policy = False
    if backup_payload is not None:
        archive = json.loads(backup_payload)
        original = base64.b64decode(archive["files"]["rspamd.conf.local"],
                                    validate=True).decode("utf-8")
        restore_legacy_policy = POLICY_REL in archive["files"] or LEGACY_POLICY_TARGET in original
        if restore_legacy_policy:
            _require_equivalent_legacy_policy(root)
    before = _snapshot(root)
    runtime = _timer_runtime()
    journal = _runtime_journal(before, runtime)
    atomic(JOURNAL, journal, 0o600)
    restart_attempted = False
    try:
        _stop_policy_units()
        if TIMER.exists():
            _disable_timer()
        mount.remove_owned_override(root, state["override_hash"])
        if backup_payload is not None:
            _restore_legacy(root, backup_payload, preserve_policy=True)
        else:
            path = root / "data/conf/rspamd/rspamd.conf.local"
            atomic(path, raw.replace(old, "", 1).encode(), 0o600)
            if STORAGE_ROOT is not None:
                set_rspamd_references(root, [])
            for rel in FILES.values():
                adapter_file(root, rel).unlink()
        for path in (TIMER, SERVICE):
            remove_managed_file(path, missing_ok=True)
        run(["docker", "compose", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest"], root)
        runtime["recreate"] = True
        journal = _runtime_journal(before, runtime)
        atomic(JOURNAL, journal, 0o600)
        restart_attempted = True
        run(["docker", "compose", "up", "-d", "--no-deps", "--force-recreate",
             "rspamd-mailcow"], root)
        _verify_no_active_mount(root)
        run(["docker", "compose", "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest"], root)
        if restore_legacy_policy:
            _require_equivalent_legacy_policy(root)
        run(["systemctl", "daemon-reload"])
        # Explicit successful uninstall only. A failed operation retains the
        # durable checkpoint, including the last valid external snapshot.
        target = mount.POLICY_DIRECTORY / mount.POLICY_FILENAME
        target.unlink(missing_ok=True)
        mount._fsync_directory(mount.POLICY_DIRECTORY)
        STATE.unlink()
        UPDATE_BACKUP.unlink(missing_ok=True)
    except Exception:
        if not restart_attempted:
            _runtime_restore(root, journal)
            JOURNAL.unlink()
        raise
    else:
        JOURNAL.unlink()
    print("Managed adapter removed; original manual integration restored where applicable.")
    print("SMTP acceptance remains unverified; key and historical backup retained.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="OpenSigWeave Mailcow integration (run as root)")
    parser.add_argument("action", choices=("prepare", "activate", "status", "sync",
                                           "rollback", "rollback-update", "recover", "diff",
                                           "authorize-mailcow-admin", "revoke-mailcow-admin",
                                           "list-mailcow-admins"))
    parser.add_argument("--mailcow-root", default=".")
    parser.add_argument("--admin-user", default="",
                        help="Local Linux username or UID for authorize-mailcow-admin / revoke-mailcow-admin")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--revision", default="")
    parser.add_argument("--engine-url", default="")
    parser.add_argument("--channel", choices=("stable", "beta"), help="Persist an explicitly selected release channel")
    parser.add_argument("--adopt-unmanaged", action="store_true",
                        help="Explicitly adopt a single reviewed legacy adapter; root-only backup required")
    parser.add_argument("--failure-policy", choices=("enabled", "disabled"),
                        default=None, help="Desired Mailcow failure policy; omitted preserves existing setting")
    sender_args = parser.add_mutually_exclusive_group()
    sender_args.add_argument("--allow-system-sender", action="append", default=None,
                             help="Exact SMTP AUTH service mailbox to sign auto-generated mail; repeatable")
    sender_args.add_argument("--clear-system-senders", action="store_true",
                             help="Remove all previously allowed auto-generated service mailboxes")
    parser.add_argument("--max-message-size-mib", type=int, default=None,
                        help="Staging only: incoming MIME wire limit 1..100 MiB (pair with output limit)")
    parser.add_argument("--max-output-size-mib", type=int, default=None,
                        help="Staging only: outgoing MIME wire limit input..125 MiB")
    parser.add_argument("--confirm-isolated-capacity-test", action="store_true",
                        help="Acknowledge raised limits are for isolated staging only, NOT production")
    args = parser.parse_args(argv)
    if __package__:
        from scripts import osw_adapter as manager
        from . import mailcow_acl_trust as acl_trust
    else:
        import osw_adapter as manager
        import mailcow_acl_trust as acl_trust
    try:
        root_only()
        with adapter_lock.hold():
            root = mailcow_root(args.mailcow_root)
            installed_root = installed_storage_root(__file__)
            if installed_root is not None:
                if installed_root != root:
                    raise ValueError("Different Mailcow root")
                configure_storage(root)
            elif (root / "data/conf/osw-adapter").exists():
                configure_storage(root)
            config = manager.read_config()
            if config and (config["adapter"] != "mailcow_rspamd" or Path(config["root"]) != root):
                raise ValueError("Manager is bound to another mailserver")
            if args.channel and (args.action != "prepare" or (config and config["release_channel"] != args.channel)):
                raise ValueError("Channel changes require explicit osw-adapter update approval")
            if args.action == "authorize-mailcow-admin":
                if not args.admin_user:
                    raise ValueError("--admin-user is required for authorize-mailcow-admin")
                record = acl_trust.authorize_admin(root, args.admin_user)
                print(f"Authorized Mailcow ACL administrator (total={len(record['trusted_admins'])})")
            elif args.action == "revoke-mailcow-admin":
                if not args.admin_user:
                    raise ValueError("--admin-user is required for revoke-mailcow-admin")
                record = acl_trust.revoke_admin(root, args.admin_user)
                print(f"Revoked Mailcow ACL administrator (remaining={len(record['trusted_admins'])})")
            elif args.action == "list-mailcow-admins":
                record = acl_trust.load_trust_record(root)
                count = len(record["trusted_admins"]) if record else 0
                print(f"Configured trusted Mailcow ACL administrators: {count}")
            elif args.action == "recover":
                recover(root)
            elif args.action == "diff":
                if args.source is None:
                    raise ValueError("--source is required for diff")
                diff(root, args.source, args.revision)
            elif args.action == "prepare":
                if manager.publisher_trust_exists():
                    raise ValueError("Pinned publisher trust configured; use signed osw-adapter installation/update")
                if args.source is None:
                    raise ValueError("--source is required")
                if args.channel and not config:
                    manager.save_config(manager.Context("mailcow_rspamd", root, args.channel))
                prepare(root, args.source, args.revision, args.engine_url, args.failure_policy,
                        adopt_unmanaged=args.adopt_unmanaged,
                        system_senders=[] if args.clear_system_senders else args.allow_system_sender,
                        max_message_size_mib=args.max_message_size_mib,
                        max_output_size_mib=args.max_output_size_mib,
                        confirm_isolated_capacity_test=args.confirm_isolated_capacity_test)
            elif args.action == "activate":
                activate(root)
            elif args.action == "status":
                status(root)
            elif args.action == "sync":
                _require_no_pending_transaction()
                state = load_state()
                if not state or state["root"] != str(root):
                    raise ValueError("Mailcow integration not installed")
                _verify_mount_helper(state)
                if state.get("override_hash"):
                    _check_mount_plan(root, state)
                    mount.ensure_policy_directory()
                sync_policy(root, state["engine_url"])
            elif args.action == "rollback-update":
                rollback_update(root)
            else:
                rollback(root)
        return 0
    except manager.LifecycleError as exc:
        print("Mailcow setup blocked: " + exc.reason, file=sys.stderr)
        return 1
    except adapter_lock.LockError as exc:
        print("Mailcow setup blocked: " + exc.reason, file=sys.stderr)
        return 1
    except (ValueError, OSError, subprocess.CalledProcessError, UnicodeError) as exc:
        print("Mailcow setup failed: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
