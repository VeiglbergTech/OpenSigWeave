"""Mailcow external policy store and additive Compose mount primitives.

Lifecycle integration is intentionally separate: callers must journal changes
and coordinate existing timers/container recreation before activating a mount.
This module is not a standalone installer or a new supported CLI.
"""
from __future__ import annotations

import errno
import struct
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tempfile

POLICY_DIRECTORY = Path("/var/lib/opensigweave-adapter/policy")
POLICY_TARGET = "/etc/opensigweave-policy"
POLICY_FILENAME = "policy.json"
SERVICE = "rspamd-mailcow"
OVERRIDE_NAMES = (
    "compose.override.yaml", "compose.override.yml",
    "docker-compose.override.yaml", "docker-compose.override.yml",
)
BASE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
OVERRIDE_NAME = "docker-compose.override.yml"
STORAGE_ROOT: Path | None = None
RSPAMD_DIRECTORY: Path | None = None
RSPAMD_TARGET = "/etc/osw-adapter/rspamd"
OVERRIDE_SOURCE: Path | None = None



# Linux POSIX ACL xattr format (v2, little-endian). Never depend on
# getfacl output, ambient PATH or administrator-supplied ACL claims.
_ACL_ENTRY = struct.Struct("<HHI")
_ACL_TAG_USER_OBJ = 0x01
_ACL_TAG_USER = 0x02
_ACL_TAG_GROUP_OBJ = 0x04
_ACL_TAG_GROUP = 0x08
_ACL_TAG_MASK = 0x10
_ACL_TAG_OTHER = 0x20


def _acl_entries(path: Path, attr: str) -> list[tuple[int, int, int]]:
    try:
        raw = os.getxattr(path, attr, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in (errno.ENODATA, getattr(errno, "ENOATTR", errno.ENODATA),
                         errno.ENOTSUP, errno.EOPNOTSUPP):
            return []
        raise ValueError(f"Unable to inspect POSIX ACL: {path} ({attr})") from None
    if len(raw) < 4 or struct.unpack_from("<I", raw)[0] != 2 or (len(raw) - 4) % _ACL_ENTRY.size:
        raise ValueError(f"Invalid POSIX ACL data: {path} ({attr})")
    result = [_ACL_ENTRY.unpack_from(raw, offset)
              for offset in range(4, len(raw), _ACL_ENTRY.size)]
    if not result or len(result) > 1024:
        raise ValueError(f"Invalid POSIX ACL entries: {path} ({attr})")
    if any(tag not in {_ACL_TAG_USER_OBJ, _ACL_TAG_USER, _ACL_TAG_GROUP_OBJ,
                       _ACL_TAG_GROUP, _ACL_TAG_MASK, _ACL_TAG_OTHER}
           or perms & ~0o7 for tag, perms, _ in result):
        raise ValueError(f"Unsupported POSIX ACL: {path} ({attr})")
    if sum(tag == _ACL_TAG_MASK for tag, _, _ in result) > 1:
        raise ValueError(f"Ambiguous POSIX ACL mask: {path} ({attr})")
    return result


def _acl_writable_principal(path: Path, attr: str) -> str | None:
    entries = _acl_entries(path, attr)
    if not entries:
        return None
    mask = next((perms for tag, perms, _ in entries if tag == _ACL_TAG_MASK), 0o7)
    for tag, perms, identity in entries:
        # Owner UID 0 is the only automatically trusted writer.
        if tag == _ACL_TAG_USER_OBJ:
            continue
        effective = perms if tag == _ACL_TAG_OTHER else perms & mask
        if effective & 0o2:
            if tag == _ACL_TAG_USER:
                return f"named UID {identity}"
            if tag == _ACL_TAG_GROUP:
                return f"named GID {identity}"
            if tag == _ACL_TAG_GROUP_OBJ:
                return "owning group"
            if tag == _ACL_TAG_OTHER:
                return "other users"
    return None


def _check_acl_boundary(path: Path, *, directory: bool = True) -> None:
    for attr in (("system.posix_acl_access", "system.posix_acl_default")
                 if directory else ("system.posix_acl_access",)):
        writer = _acl_writable_principal(path, attr)
        if writer is not None:
            kind = "inherited default ACL" if attr.endswith("default") else "access ACL"
            raise ValueError(f"Unsafe {kind} at {path}: {writer} has write permission; "
                             "refusing root-managed path replacement")

def _trusted_directory(path: Path, *, create: bool = False) -> None:
    """Reject symlinked, non-root-owned or writable ancestors before use."""
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Expected an absolute normalized directory")
    if os.geteuid() != 0:
        raise ValueError("External policy store operations require root")
    current = Path(path.anchor)
    for name in path.parts[1:]:
        current = current / name
        try:
            meta = current.lstat()
        except FileNotFoundError:
            if not create:
                raise
            current.mkdir(mode=0o755)
            meta = current.lstat()
        if not stat.S_ISDIR(meta.st_mode):
            raise ValueError(f"Unsafe external policy or Compose directory: {current}: not a directory")
        if meta.st_uid != 0:
            raise ValueError(f"Unsafe external policy or Compose directory: {current}: not root-owned")
        if meta.st_mode & 0o022:
            raise ValueError(f"Unsafe external policy or Compose directory: {current}: "
                             "group/other writable mode permits path replacement")
        _check_acl_boundary(current)


def _protected_regular(path: Path, *, limit: int = 1024 * 1024) -> bytes | None:
    """Read only a protected, single-link regular file, with bounded size."""
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1
            or meta.st_uid != 0 or meta.st_mode & 0o022
            or meta.st_size > limit):
        raise ValueError("Unsafe or unexpected managed policy/override file")
    _check_acl_boundary(path, directory=False)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if ((meta.st_dev, meta.st_ino) != (opened.st_dev, opened.st_ino)
                or opened.st_nlink != 1 or opened.st_uid != 0
                or not stat.S_ISREG(opened.st_mode) or opened.st_mode & 0o022):
            raise ValueError("Managed file changed during validation")
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise ValueError("Managed file exceeds size limit")
    return content


def read_reference(link: Path, target: Path) -> bytes | None:
    """Only an exact, protected absolute reference is eligible for recovery."""
    _trusted_directory(link.parent)
    if not os.path.lexists(link):
        if os.path.lexists(target):
            raise ValueError("Untracked adapter reference target")
        return None
    if not link.is_symlink() or os.readlink(link) != str(target) or link.lstat().st_uid != 0:
        raise ValueError("Foreign or changed adapter reference")
    _trusted_directory(target.parent)
    return _protected_regular(target)


def create_reference(link: Path, target: Path) -> None:
    _trusted_directory(link.parent)
    _trusted_directory(target.parent, create=True)
    if os.path.lexists(link) or os.path.lexists(target):
        raise ValueError("Adapter reference already exists")
    # Link first: a process kill leaves a recognizable dangling reference,
    # never an unowned populated target. Caller holds the recovery journal.
    os.symlink(str(target), link)
    _fsync_directory(link.parent)


def remove_reference(link: Path, target: Path, *, missing_ok: bool = False) -> None:
    read_reference(link, target)
    if not os.path.lexists(link):
        if not missing_ok:
            raise FileNotFoundError(link)
        return
    target.unlink(missing_ok=True)
    _fsync_directory(target.parent)
    link.unlink()
    _fsync_directory(link.parent)


def read_override(root: Path) -> bytes | None:
    path = root / OVERRIDE_NAME
    return (read_reference(path, OVERRIDE_SOURCE) if OVERRIDE_SOURCE is not None
            else _protected_regular(path))


def ensure_policy_directory() -> Path:
    """Create only the dedicated root-owned directory, never chown Mailcow."""
    _trusted_directory(POLICY_DIRECTORY, create=True)
    target = POLICY_DIRECTORY / POLICY_FILENAME
    _protected_regular(target)
    return target


def override_bytes() -> bytes:
    # JSON is a valid YAML subset; avoid interpolation, user input and new
    # dependencies. The source and target are fixed OSW integration points.
    volumes = [{
        "type": "bind", "source": str(POLICY_DIRECTORY),
        "target": POLICY_TARGET, "read_only": True,
        "bind": {"create_host_path": False},
    }]
    if RSPAMD_DIRECTORY is not None:
        volumes.append({"type": "bind", "source": str(RSPAMD_DIRECTORY),
                        "target": RSPAMD_TARGET, "read_only": True,
                        "bind": {"create_host_path": False}})
    config = {"services": {SERVICE: {"volumes": volumes}}}
    return ("# OpenSigWeave managed external policy bind mount\n"
            + json.dumps(config, indent=2, sort_keys=True) + "\n").encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def plan_override(root: Path, *, recorded_sha: str | None = None,
                  allow_pending_reference: bool = False) -> Path:
    """Accept only the canonical Mailcow layout or a state-proven OSW file.

    A foreign override (even identical bytes) cannot be silently adopted.
    A noncanonical layout requires a separately tested composition mechanism.
    """
    _trusted_directory(root)
    bases = [name for name in BASE_NAMES if os.path.lexists(root / name)]
    if bases != ["docker-compose.yml"]:
        raise ValueError("Unsupported or ambiguous Mailcow Compose base layout")
    if _protected_regular(root / "docker-compose.yml") is None:
        raise ValueError("Missing canonical Mailcow Compose file")
    path = root / OVERRIDE_NAME
    for name in OVERRIDE_NAMES:
        candidate = root / name
        if not os.path.lexists(candidate):
            continue
        if candidate != path:
            raise ValueError("Foreign Compose override exists; no files changed")
        if recorded_sha is None:
            if allow_pending_reference and OVERRIDE_SOURCE is not None and read_override(root) is None:
                continue
            raise ValueError("Foreign Compose override exists; no files changed")
        content = read_override(root)
        if content != override_bytes() or _sha(content) != recorded_sha:
            raise ValueError("Managed Compose override differs from trusted state")
    if OVERRIDE_SOURCE is not None and not os.path.lexists(path) and os.path.lexists(OVERRIDE_SOURCE):
        raise ValueError("Untracked central Compose override")
    if recorded_sha is not None and not os.path.lexists(path):
        raise ValueError("Managed Compose override missing; explicit recovery required")
    return path


def effective_config(root: Path) -> dict:
    """Read actual default Compose selection; never print interpolated secrets."""
    try:
        result = subprocess.run(
            ["docker", "compose", "config", "--format", "json"],
            cwd=root, capture_output=True, text=True, timeout=45, check=True,
        )
        value = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise ValueError("Unable to validate effective Mailcow Compose configuration") from None
    if not isinstance(value, dict):
        raise ValueError("Invalid effective Compose configuration")
    return value


def _overlap(first: str, second: str) -> bool:
    a, b = PurePosixPath(first), PurePosixPath(second)
    return a == b or a in b.parents or b in a.parents


def verify_mounts(mounts: list, *, live: bool = False, required: bool = True) -> None:
    """Reject shadowing and writable aliases, not just wrong exact targets."""
    if not isinstance(mounts, list):
        raise ValueError("Invalid Rspamd mount inventory")
    expected = {POLICY_TARGET: POLICY_DIRECTORY}
    if RSPAMD_DIRECTORY is not None:
        expected[RSPAMD_TARGET] = RSPAMD_DIRECTORY
    matches = {target: 0 for target in expected}
    for entry in mounts:
        if not isinstance(entry, dict):
            raise ValueError("Invalid Rspamd mount")
        kind = entry.get("Type" if live else "type")
        source = entry.get("Source" if live else "source")
        target = entry.get("Destination" if live else "target")
        if not isinstance(target, str) or not target.startswith("/") or ".." in PurePosixPath(target).parts:
            raise ValueError("Invalid Rspamd mount target")
        if target in expected:
            readonly = entry.get("RW") is False if live else entry.get("read_only") is True
            if (not required or kind != "bind" or source != str(expected[target]) or not readonly):
                raise ValueError("Unexpected adapter bind source or access mode")
            matches[target] += 1
        elif any(_overlap(target, item) for item in expected):
            raise ValueError("Overlapping adapter mount target")
        elif kind == "bind" and isinstance(source, str):
            if not source.startswith("/") or ".." in PurePosixPath(source).parts:
                raise ValueError("Unresolved bind source in effective configuration")
            protected = (STORAGE_ROOT,) if STORAGE_ROOT is not None else tuple(expected.values())
            if any(_overlap(os.path.realpath(source), str(item)) for item in protected):
                raise ValueError("Overlapping adapter bind source")
    if any(count != (1 if required else 0) for count in matches.values()):
        raise ValueError("Required unique adapter bind mounts are not present")


def verify_effective_config(config: dict, *, required: bool = True) -> str:
    project = config.get("name")
    services = config.get("services")
    if (not isinstance(project, str) or not project
            or not isinstance(services, dict) or not isinstance(services.get(SERVICE), dict)):
        raise ValueError("Missing effective Mailcow project or Rspamd service")
    service = services[SERVICE]
    if service.get("privileged"):
        raise ValueError("Privileged Rspamd container is outside supported policy boundary")
    verify_mounts(service.get("volumes", []), required=required)
    if STORAGE_ROOT is not None:
        for volume in (config.get("volumes") or {}).values():
            if isinstance(volume, dict):
                device = (volume.get("driver_opts") or {}).get("device")
                if isinstance(device, str) and device.startswith("/") and _overlap(os.path.realpath(device), str(STORAGE_ROOT)):
                    raise ValueError("Named volume aliases private adapter storage")
        for name, other in services.items():
            if name == SERVICE:
                continue
            if not isinstance(other, dict) or not isinstance(other.get("volumes", []), list):
                raise ValueError("Invalid Compose service mount inventory")
            for volume in other.get("volumes", []):
                if not isinstance(volume, dict):
                    raise ValueError("Unresolved Compose service mount")
                if volume.get("type") == "bind":
                    source = volume.get("source")
                    if not isinstance(source, str) or not source.startswith("/") or ".." in PurePosixPath(source).parts:
                        raise ValueError("Unresolved Compose bind source")
                    if _overlap(os.path.realpath(source), str(STORAGE_ROOT)):
                        raise ValueError("Another service exposes private adapter storage")
    return project


def verify_live_container(container: dict, *, project: str, required: bool = True) -> None:
    """Check docker inspect JSON for the actual running container."""
    config = container.get("Config") or {}
    labels = config.get("Labels") or {}
    state = container.get("State") or {}
    if (state.get("Running") is not True
            or labels.get("com.docker.compose.project") != project
            or labels.get("com.docker.compose.service") != SERVICE
            or (container.get("HostConfig") or {}).get("Privileged")):
        raise ValueError("Unexpected running Rspamd container identity")
    verify_mounts(container.get("Mounts"), live=True, required=required)


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _create_exclusive(path: Path, content: bytes, *, mode: int = 0o644) -> None:
    """Atomically publish a new file without ever replacing a foreign file."""
    fd, temporary = tempfile.mkstemp(prefix=".osw-compose-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path, follow_symlinks=False)
        os.unlink(temporary)
        _fsync_directory(path.parent)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def remove_owned_override(root: Path, recorded_sha: str) -> None:
    path = plan_override(root, recorded_sha=recorded_sha)
    if OVERRIDE_SOURCE is not None:
        remove_reference(path, OVERRIDE_SOURCE)
    else:
        path.unlink()
        _fsync_directory(root)


def publish_override(root: Path, *, recorded_sha: str | None = None) -> str:
    """Publish a validated override; caller must journal before calling.

    Verify the default Compose project before and after the operation.
    This does NOT recreate the container or assert a successful migration.
    """
    path = plan_override(root, recorded_sha=recorded_sha)
    config_before = effective_config(root)
    project = verify_effective_config(config_before, required=recorded_sha is not None)
    if recorded_sha is not None:
        return recorded_sha
    content = override_bytes()
    expected = _sha(content)
    if OVERRIDE_SOURCE is not None:
        create_reference(path, OVERRIDE_SOURCE)
        _create_exclusive(OVERRIDE_SOURCE, content)
    else:
        _create_exclusive(path, content)
    try:
        if verify_effective_config(effective_config(root)) != project:
            raise ValueError("Mailcow Compose project changed")
    except Exception:
        # Never unlink a path that no longer matches our exact newly created
        # bytes; leave evidence for the calling journal/recovery flow.
        remove_owned_override(root, expected)
        raise
    return expected


def restore_pending_override(root: Path, content: bytes | None) -> None:
    """Recover only the exact central reference owned by this transaction."""
    if OVERRIDE_SOURCE is None:
        raise ValueError("Central override recovery requires central storage")
    current = read_override(root)
    expected = override_bytes()
    if any(item is not None and item != expected for item in (current, content)):
        raise ValueError("Foreign central override")
    plan_override(root, recorded_sha=_sha(expected) if current is not None else None,
                  allow_pending_reference=True)
    path = root / OVERRIDE_NAME
    if content is None:
        remove_reference(path, OVERRIDE_SOURCE, missing_ok=True)
    elif current is None:
        if not os.path.lexists(path):
            create_reference(path, OVERRIDE_SOURCE)
        _create_exclusive(OVERRIDE_SOURCE, content)


def verify_running(root: Path, *, project: str, required: bool = True) -> None:
    """Verify the actual Compose service, without logging inspect secrets."""
    try:
        ids = subprocess.run(
            ["docker", "compose", "ps", "-q", SERVICE], cwd=root,
            capture_output=True, text=True, timeout=30, check=True,
        ).stdout.splitlines()
        if len(ids) != 1 or not ids[0] or not all(c in "0123456789abcdef" for c in ids[0]):
            raise ValueError("Expected one running Rspamd container")
        result = subprocess.run(
            ["docker", "inspect", ids[0]], cwd=root, capture_output=True,
            text=True, timeout=30, check=True,
        )
        records = json.loads(result.stdout)
        if not isinstance(records, list) or len(records) != 1:
            raise ValueError("Unexpected running container inventory")
        verify_live_container(records[0], project=project, required=required)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        raise ValueError("Running Rspamd policy mount could not be verified") from None
