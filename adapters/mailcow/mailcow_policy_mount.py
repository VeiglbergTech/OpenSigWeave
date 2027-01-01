"""Mailcow external policy store and additive Compose mount primitives.

Lifecycle integration is intentionally separate: callers must journal changes
and coordinate existing timers/container recreation before activating a mount.
This module is not a standalone installer or a new supported CLI.
"""
from __future__ import annotations

import errno
import grp
import hashlib
import hmac
import json
import os
import pwd
import re
from pathlib import Path, PurePosixPath
import stat
import socket
import subprocess
import struct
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



# Linux POSIX ACL xattr v2 (header u32, entries: tag u16, perm u16, id u32).
# Only the kernel's effective permissions matter; a named-user entry with an
# ACL mask that removes write access is not a writable principal.
_ACL_TAG_USER = 0x02
_ACL_TAG_GROUP = 0x08
_ACL_TAG_MASK = 0x10
_ACL_WRITE = 0x02


def _acl_entries(path: Path, name: str) -> list[tuple[int, int, int]]:
    try:
        raw = (os.getxattr(path, name) if isinstance(path, int)
               else os.getxattr(path, name, follow_symlinks=False))
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
            return []
        raise ValueError(f"OSW-BST-002 path={path} reason=ACL_READ_FAILED") from None
    if len(raw) < 4 or (len(raw) - 4) % 8 or struct.unpack_from("<I", raw)[0] != 2:
        raise ValueError(f"OSW-BST-002 path={path} reason=MALFORMED_POSIX_ACL")
    return [struct.unpack_from("<HHI", raw, pos) for pos in range(4, len(raw), 8)]


def _root_group_private() -> bool:
    # Even group 0 is not intrinsically root-only: primary GIDs and supplemental
    # memberships must be inspected. Refuse on incomplete NSS information.
    try:
        group = grp.getgrgid(0)
        return (not any(p.pw_uid != 0 and p.pw_gid == 0 for p in pwd.getpwall())
                and not any(pwd.getpwnam(name).pw_uid != 0 for name in group.gr_mem))
    except (KeyError, OSError):
        return False



def _root_docker_socket_group() -> int | None:
    """Verify an independently root-controlled, root-served Docker socket.

    A rootless daemon, untrusted socket parent, or merely a group called
    'docker' does not prove root-equivalent authority.
    """
    path = "/run/docker.sock"
    try:
        directory = os.lstat("/run")
        info = os.lstat(path)
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0
                or directory.st_mode & 0o022 or not stat.S_ISSOCK(info.st_mode)
                or info.st_uid != 0 or info.st_gid == 0
                or not info.st_mode & stat.S_IWGRP
                or info.st_mode & stat.S_IWOTH
                or grp.getgrgid(info.st_gid).gr_name != "docker"):
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2.0)
            client.connect(path)
            peer = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        _, peer_uid, _ = struct.unpack("3i", peer)
        if peer_uid != 0:
            return None
        # Verify the daemon is an unrestricted rootful Docker API, not a
        # root-owned proxy for a restricted/rootless endpoint.
        result = subprocess.run(
            ["/usr/bin/docker", "--host", "unix:///run/docker.sock",
             "info", "--format", "{{json .}}"],
            capture_output=True, text=True, timeout=5, check=True,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
                 "DOCKER_CONFIG": "/root/.docker"},
        )
        daemon = json.loads(result.stdout)
        if not isinstance(daemon, dict) or not daemon.get("ServerVersion"):
            return None
        if daemon.get("Rootless") is True:
            return None
        security = daemon.get("SecurityOptions")
        plugins = daemon.get("Plugins")
        if (not isinstance(security, list) or not isinstance(plugins, dict)
                or plugins.get("Authorization") not in (None, [])
                or any("rootless" in str(item).lower() or "userns" in str(item).lower()
                       for item in security)):
            return None
        # Reject a replaced socket between stat and the actual connection.
        current = os.lstat(path)
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            return None
        return info.st_gid
    except (OSError, KeyError, ValueError, struct.error, subprocess.SubprocessError,
            json.JSONDecodeError):
        return None


def _root_equivalent_acl_uid(uid: int) -> bool:
    """Only an already Docker-root-equivalent local UID is delegated.

    This does not invent a separate OSW-admin ACL bypass. Membership alone,
    without a verified root-owned daemon socket, is insufficient.
    """
    if uid == 0:
        return True
    gid = _root_docker_socket_group()
    if gid is None:
        return False
    try:
        account = pwd.getpwuid(uid)
        return gid in os.getgrouplist(account.pw_name, account.pw_gid)
    except (OSError, KeyError):
        return False


def _format_acl_perm(bits: int) -> str:
    return (
        ("r" if bits & 0x04 else "-")
        + ("w" if bits & 0x02 else "-")
        + ("x" if bits & 0x01 else "-")
    )


def _group_all_trusted(gid: int, allowed_uids: frozenset[int]) -> bool:
    if (gid == 0 and _root_group_private()) or gid == _root_docker_socket_group():
        return True
    if not allowed_uids:
        return False
    if __package__:
        from . import mailcow_acl_trust as acl_trust
    else:
        import mailcow_acl_trust as acl_trust
    members = acl_trust.group_member_uids(gid)
    if members is None:
        return False
    return all(u == 0 or u in allowed_uids or _root_equivalent_acl_uid(u) for u in members)


def _resolve_principal_label(tag: int, principal: int) -> str:
    try:
        if tag == _ACL_TAG_USER:
            return f"{pwd.getpwuid(principal).pw_name}(uid={principal})"
        return f"{grp.getgrgid(principal).gr_name}(gid={principal})"
    except (KeyError, OSError):
        kind = "uid" if tag == _ACL_TAG_USER else "gid"
        return f"unknown({kind}={principal})"


def _acl_writer_detail(path: Path, *, allowed_uids: frozenset[int] = frozenset()) -> tuple[str, str] | None:
    """Return (reason_token, extra_diagnostic) for the first unauthorized ACL writer, or None."""
    for kind in ("system.posix_acl_access", "system.posix_acl_default"):
        entries = _acl_entries(path, kind)
        mask_values = [perm for tag, perm, _ in entries if tag == _ACL_TAG_MASK]
        if len(mask_values) > 1:
            return ("INVALID_ACL_MASK", "")
        mask = mask_values[0] if mask_values else 0x07
        for tag, permissions, principal in entries:
            eff = permissions & mask
            if tag not in (_ACL_TAG_USER, _ACL_TAG_GROUP) or not eff & _ACL_WRITE:
                continue
            if tag == _ACL_TAG_USER and (principal in allowed_uids or _root_equivalent_acl_uid(principal)):
                continue
            if tag == _ACL_TAG_GROUP and _group_all_trusted(principal, allowed_uids):
                continue
            label = "DEFAULT_ACL" if kind.endswith("_default") else "ACCESS_ACL"
            identity = "UID" if tag == _ACL_TAG_USER else "GID"
            reason = f"{label}_{identity}_{principal}_WRITABLE"
            who = _resolve_principal_label(tag, principal)
            perm = _format_acl_perm(eff)
            action = "fix-permissions" if who.startswith("unknown(") else "authorize-mailcow-admin"
            return (reason, f" principal={who} perm={perm} action={action}")
    return None


def _acl_writer(path: Path, *, allowed_uids: frozenset[int] = frozenset()) -> str | None:
    detail = _acl_writer_detail(path, allowed_uids=allowed_uids)
    return detail[0] if detail is not None else None


def _trusted_directory(path: Path, *, create: bool = False, mailcow_root: Path | None = None) -> None:
    """Reject symlinked, non-root-owned or writable ancestors before use."""
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Expected an absolute normalized directory")
    if os.geteuid() != 0:
        raise ValueError("External policy store operations require root")
    mailcow_allowed: frozenset[int] | None = None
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
        if stat.S_ISLNK(meta.st_mode):
            raise ValueError(f"OSW-BST-002 path={current} reason=SYMLINKED_DIRECTORY")
        if not stat.S_ISDIR(meta.st_mode):
            raise ValueError(f"OSW-BST-002 path={current} reason=NOT_A_DIRECTORY")
        if meta.st_uid != 0:
            raise ValueError(f"OSW-BST-002 path={current} reason=NOT_ROOT_OWNED_DIRECTORY")
        if meta.st_mode & 0o002:
            raise ValueError(f"OSW-BST-002 path={current} reason=WORLD_WRITABLE")
        in_mailcow = mailcow_root is not None and (current == mailcow_root or mailcow_root in current.parents)
        if in_mailcow:
            if mailcow_allowed is None:
                if __package__:
                    from . import mailcow_acl_trust as acl_trust
                else:
                    import mailcow_acl_trust as acl_trust
                mailcow_allowed = acl_trust.load_trusted_uids(mailcow_root)
            allowed_uids = mailcow_allowed
        else:
            allowed_uids = frozenset()
        if meta.st_mode & 0o020 and not _group_all_trusted(meta.st_gid, allowed_uids):
            raise ValueError(f"OSW-BST-002 path={current} reason=UNTRUSTED_GROUP_WRITABLE_GID_{meta.st_gid}")
        detail = _acl_writer_detail(current, allowed_uids=allowed_uids)
        if detail:
            reason, extra = detail
            raise ValueError(f"OSW-BST-002 path={current} reason={reason}{extra}")


def _open_regular_no_symlink_ancestors(path: Path) -> int:
    """Open through pinned directory descriptors, never resolving a symlink.

    O_NOFOLLOW on the last component still follows replacement symlinks in
    parents. Pinned directory descriptors protect the walk from rename races.
    """
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise ValueError(f"OSW-BST-002 path={path} reason=INVALID_MANAGED_FILE_PATH")
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.parts[1:-1]:
            next_directory = os.open(
                component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=directory)
            os.close(directory)
            directory = next_directory
        return os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                       dir_fd=directory)
    except OSError:
        raise ValueError(f"OSW-BST-002 path={path} reason=UNTRUSTED_MANAGED_FILE") from None
    finally:
        os.close(directory)


def _protected_regular(path: Path, *, limit: int = 1024 * 1024) -> bytes | None:
    """Read only a protected, single-link regular file, with bounded size."""
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1
            or meta.st_uid != 0 or meta.st_mode & 0o022
            or meta.st_size > limit):
        raise ValueError(f"OSW-BST-002 path={path} reason=UNTRUSTED_MANAGED_FILE")
    # A mode 0644 file can still have an effective named-user POSIX ACL.
    # Inspect the opened inode, not only the replaceable path.
    fd = _open_regular_no_symlink_ancestors(path)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if ((meta.st_dev, meta.st_ino) != (opened.st_dev, opened.st_ino)
                or opened.st_nlink != 1 or opened.st_uid != 0
                or not stat.S_ISREG(opened.st_mode) or opened.st_mode & 0o022
                or opened.st_size > limit):
            raise ValueError(f"OSW-BST-002 path={path} reason=MANAGED_FILE_CHANGED")
        acl_writer = _acl_writer(stream.fileno())
        if acl_writer:
            raise ValueError(f"OSW-BST-002 path={path} reason=MANAGED_FILE_{acl_writer}")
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


PROTECTED_KEY_NAME = "engine.key"
KEY_DIRECTORY = Path("/var/lib/opensigweave-adapter/private/engine-key")
KEY_TARGET = "/etc/opensigweave-key"
KEY_MOUNT_ENABLED = False


def stage_protected_engine_key(secret: str) -> tuple[Path, str]:
    """Stage a first-use key below a private root-controlled host parent.

    This primitive is intentionally *not* an independent activation command.
    Callers must journal and verify the external bind mount before selecting
    the key-from-file Rspamd configuration; existing files are never replaced.
    """
    if (not isinstance(secret, str) or not 32 <= len(secret) <= 4096
            or any(ord(char) < 33 or ord(char) > 126 for char in secret)):
        raise ValueError("Invalid Engine key material")
    parent = KEY_DIRECTORY.parent
    _trusted_directory(parent.parent, create=True)
    if not os.path.lexists(parent):
        # Create only the dedicated private OSW parent; never chmod Mailcow.
        parent.mkdir(mode=0o700)
    _trusted_directory(parent)
    meta = parent.lstat()
    if stat.S_IMODE(meta.st_mode) & 0o077:
        raise ValueError(f"OSW-BST-002 path={parent} reason=PROTECTED_KEY_PARENT_NOT_PRIVATE")
    _trusted_directory(KEY_DIRECTORY, create=True)
    target = KEY_DIRECTORY / PROTECTED_KEY_NAME
    if os.path.lexists(target):
        raise ValueError(f"OSW-BST-002 path={target} reason=PROTECTED_KEY_ALREADY_EXISTS")
    data = (secret + "\n").encode("ascii")
    # Container workers can read 0644 from the bind mount, but unprivileged
    # host users cannot traverse its independently private parent (0700).
    _create_exclusive(target, data, mode=0o644)
    return target, key_digest(data)


def verify_staged_engine_key(expected_sha: str) -> Path:
    """Fail closed unless the tracked key still has exactly the staged bytes.

    This is an integrity/recovery primitive, not an activation flag. Never
    return key contents or silently adopt unrelated files.
    """
    if not isinstance(expected_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_sha):
        raise ValueError("Invalid staged Engine key digest")
    parent = KEY_DIRECTORY.parent
    _trusted_directory(parent)
    if stat.S_IMODE(parent.lstat().st_mode) & 0o077:
        raise ValueError(f"OSW-BST-002 path={parent} reason=PROTECTED_KEY_PARENT_NOT_PRIVATE")
    _trusted_directory(KEY_DIRECTORY)
    path = KEY_DIRECTORY / PROTECTED_KEY_NAME
    content = _protected_regular(path, limit=4097)
    if content is None or not hmac.compare_digest(key_digest(content), expected_sha):
        raise ValueError(f"OSW-BST-002 path={path} reason=PROTECTED_KEY_INTEGRITY_FAILED")
    if (len(content) < 33 or len(content) > 4097 or not content.endswith(b"\n")
            or any(byte < 33 or byte > 126 for byte in content[:-1])):
        raise ValueError(f"OSW-BST-002 path={path} reason=PROTECTED_KEY_FORMAT_INVALID")
    metadata = path.stat(follow_symlinks=False)
    if stat.S_IMODE(metadata.st_mode) != 0o644:
        raise ValueError(f"OSW-BST-002 path={path} reason=PROTECTED_KEY_MODE_INVALID")
    return path


def discard_staged_engine_key(expected_sha: str) -> None:
    """Rollback only the exact, still-tracked key, never a foreign key."""
    target = verify_staged_engine_key(expected_sha)
    # A parent directory writable by an independent untrusted principal is
    # already rejected above. An unexpected replacement must not be deleted.
    checked = target.lstat()
    verified = _open_regular_no_symlink_ancestors(target)
    try:
        actual = os.fstat(verified)
        if (checked.st_dev, checked.st_ino) != (actual.st_dev, actual.st_ino):
            raise ValueError(f"OSW-BST-002 path={target} reason=PROTECTED_KEY_CHANGED")
        if not hmac.compare_digest(key_digest(os.read(verified, 4098)), expected_sha):
            raise ValueError(f"OSW-BST-002 path={target} reason=PROTECTED_KEY_CHANGED")
    finally:
        os.close(verified)
    # The private, independently trusted parent prevents unprivileged writers
    # from swapping the final pathname between the check and unlink.
    target.unlink()
    _fsync_directory(target.parent)


def override_bytes() -> bytes:
    # JSON is a valid YAML subset; avoid interpolation, user input and new
    # dependencies. The source and target are fixed OSW integration points.
    volumes = [{
        "type": "bind", "source": str(POLICY_DIRECTORY),
        "target": POLICY_TARGET, "read_only": True,
        "bind": {"create_host_path": False},
    }]
    if KEY_MOUNT_ENABLED:
        volumes.append({"type": "bind", "source": str(KEY_DIRECTORY),
                        "target": KEY_TARGET, "read_only": True,
                        "bind": {"create_host_path": False}})
    if RSPAMD_DIRECTORY is not None:
        volumes.append({"type": "bind", "source": str(RSPAMD_DIRECTORY),
                        "target": RSPAMD_TARGET, "read_only": True,
                        "bind": {"create_host_path": False}})
    config = {"services": {SERVICE: {"volumes": volumes}}}
    return ("# OpenSigWeave managed external policy bind mount\n"
            + json.dumps(config, indent=2, sort_keys=True) + "\n").encode()


_KEY_INTEGRITY_SALT = b"opensigweave-engine-key-integrity-v1"


def key_digest(data: bytes) -> str:
    """Domain-separated PBKDF2-HMAC-SHA256 digest for staged Engine API key integrity."""
    return hashlib.pbkdf2_hmac("sha256", data, _KEY_INTEGRITY_SALT, 200_000).hex()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def plan_override(root: Path, *, recorded_sha: str | None = None,
                  allow_pending_reference: bool = False) -> Path:
    """Accept only the canonical Mailcow layout or a state-proven OSW file.

    A foreign override (even identical bytes) cannot be silently adopted.
    A noncanonical layout requires a separately tested composition mechanism.
    """
    _trusted_directory(root, mailcow_root=root)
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
    """Use only the separately approved protected snapshot when configured."""
    if __package__:
        from . import mailcow_compose_snapshot as snapshot
    else:
        import mailcow_compose_snapshot as snapshot
    if snapshot.approved(root):
        return snapshot.read(root)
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
    if KEY_MOUNT_ENABLED:
        expected[KEY_TARGET] = KEY_DIRECTORY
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
    # Never allow another service or named volume to import the OSW policy
    # source. When a staged key exists, its private parent is also sensitive:
    # aliasing that parent to an unrelated service defeats 0700 host isolation.
    protected = [STORAGE_ROOT] if STORAGE_ROOT is not None else [POLICY_DIRECTORY]
    if KEY_MOUNT_ENABLED or os.path.lexists(KEY_DIRECTORY / PROTECTED_KEY_NAME):
        protected.append(KEY_DIRECTORY.parent)
    for volume in (config.get("volumes") or {}).values():
        if isinstance(volume, dict):
            device = (volume.get("driver_opts") or {}).get("device")
            if (isinstance(device, str) and device.startswith("/")
                    and any(_overlap(os.path.realpath(device), str(p)) for p in protected)):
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
                if any(_overlap(os.path.realpath(source), str(p)) for p in protected):
                    raise ValueError("Another service exposes private adapter storage")
    return project


def verify_future_key_parent_isolation(config: dict) -> None:
    """Reject project references to the future private key parent.

    This runs before the key mount exists. It intentionally does not expect
    a key bind mount in the *currently* running container.
    """
    protected = str(KEY_DIRECTORY.parent)
    for volume in (config.get("volumes") or {}).values():
        if isinstance(volume, dict):
            device = (volume.get("driver_opts") or {}).get("device")
            if (isinstance(device, str) and device.startswith("/")
                    and _overlap(os.path.realpath(device), protected)):
                raise ValueError("Named volume aliases future private Engine key storage")
    services = config.get("services") or {}
    for service in services.values():
        if not isinstance(service, dict):
            raise ValueError("Invalid Compose service inventory")
        volumes = service.get("volumes", [])
        if not isinstance(volumes, list):
            raise ValueError("Invalid Compose mount inventory")
        for volume in volumes:
            if not isinstance(volume, dict):
                raise ValueError("Invalid Compose volume")
            if volume.get("type") == "bind":
                source = volume.get("source")
                if (not isinstance(source, str) or not source.startswith("/")
                        or ".." in PurePosixPath(source).parts):
                    raise ValueError("Invalid Compose bind source")
                if _overlap(os.path.realpath(source), protected):
                    raise ValueError("Compose bind exposes future private Engine key storage")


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
        if __package__:
            from . import mailcow_compose_snapshot as snapshot
        else:
            import mailcow_compose_snapshot as snapshot
        arguments = (snapshot.command(root, ["ps", "-q", SERVICE])
                     if snapshot.approved(root) else
                     ["docker", "compose", "ps", "-q", SERVICE])
        options = {"env": snapshot.environment()} if snapshot.approved(root) else {}
        ids = subprocess.run(
            arguments, cwd=root,
            capture_output=True, text=True, timeout=30, check=True, **options,
        ).stdout.splitlines()
        if len(ids) != 1 or not ids[0] or not all(c in "0123456789abcdef" for c in ids[0]):
            raise ValueError("Expected one running Rspamd container")
        result = subprocess.run(
            ["docker", "inspect", ids[0]], cwd=root, capture_output=True,
            text=True, timeout=30, check=True, **options,
        )
        records = json.loads(result.stdout)
        if not isinstance(records, list) or len(records) != 1:
            raise ValueError("Unexpected running container inventory")
        verify_live_container(records[0], project=project, required=required)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        raise ValueError("Running Rspamd policy mount could not be verified") from None
