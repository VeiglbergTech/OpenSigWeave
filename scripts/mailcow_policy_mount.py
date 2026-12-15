"""Mailcow external policy store and additive Compose mount primitives.

Lifecycle integration is intentionally separate: callers must journal changes
and coordinate existing timers/container recreation before activating a mount.
This module is not a standalone installer or a new supported CLI.
"""
from __future__ import annotations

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
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0
                or meta.st_mode & 0o022):
            raise ValueError("Unsafe external policy or Compose directory")


def _protected_regular(path: Path) -> bytes | None:
    """Read only a protected, single-link regular file, with bounded size."""
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1
            or meta.st_uid != 0 or meta.st_mode & 0o022
            or meta.st_size > 1024 * 1024):
        raise ValueError("Unsafe or unexpected managed policy/override file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if ((meta.st_dev, meta.st_ino) != (opened.st_dev, opened.st_ino)
                or opened.st_nlink != 1 or opened.st_uid != 0
                or not stat.S_ISREG(opened.st_mode) or opened.st_mode & 0o022):
            raise ValueError("Managed file changed during validation")
        content = stream.read(1024 * 1024 + 1)
    if len(content) > 1024 * 1024:
        raise ValueError("Managed file exceeds size limit")
    return content


def ensure_policy_directory() -> Path:
    """Create only the dedicated root-owned directory, never chown Mailcow."""
    _trusted_directory(POLICY_DIRECTORY, create=True)
    target = POLICY_DIRECTORY / POLICY_FILENAME
    _protected_regular(target)
    return target


def override_bytes() -> bytes:
    # JSON is a valid YAML subset; avoid interpolation, user input and new
    # dependencies. The source and target are fixed OSW integration points.
    config = {"services": {SERVICE: {"volumes": [{
        "type": "bind", "source": str(POLICY_DIRECTORY),
        "target": POLICY_TARGET, "read_only": True,
        "bind": {"create_host_path": False},
    }]}}}
    return ("# OpenSigWeave managed external policy bind mount\n"
            + json.dumps(config, indent=2, sort_keys=True) + "\n").encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def plan_override(root: Path, *, recorded_sha: str | None = None) -> Path:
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
        if candidate != path or recorded_sha is None:
            raise ValueError("Foreign Compose override exists; no files changed")
        content = _protected_regular(candidate)
        if content != override_bytes() or _sha(content) != recorded_sha:
            raise ValueError("Managed Compose override differs from trusted state")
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
    matches = 0
    for mount in mounts:
        if not isinstance(mount, dict):
            raise ValueError("Invalid Rspamd mount")
        kind = mount.get("Type" if live else "type")
        source = mount.get("Source" if live else "source")
        target = mount.get("Destination" if live else "target")
        if not isinstance(target, str) or not target.startswith("/") or ".." in PurePosixPath(target).parts:
            raise ValueError("Invalid Rspamd mount target")
        exact = target == POLICY_TARGET
        if exact:
            readonly = mount.get("RW") is False if live else mount.get("read_only") is True
            if (not required or kind != "bind" or source != str(POLICY_DIRECTORY)
                    or not readonly):
                raise ValueError("Unexpected policy bind source or access mode")
            matches += 1
        elif _overlap(target, POLICY_TARGET):
            raise ValueError("Overlapping policy mount target")
        elif kind == "bind" and isinstance(source, str):
            if not source.startswith("/") or ".." in PurePosixPath(source).parts:
                raise ValueError("Unresolved bind source in effective configuration")
            # A second bind of the store or one of its ancestors could expose
            # the policy through another path, even if the primary bind is RO.
            if _overlap(os.path.realpath(source), str(POLICY_DIRECTORY)):
                raise ValueError("Overlapping policy bind source")
    if matches != (1 if required else 0):
        raise ValueError("Required unique policy bind mount is not present")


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
