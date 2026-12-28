"""Explicit, root-controlled authorization for trusted Mailcow ACL administrators.

This module implements an opt-in trust store under `/var/lib/opensigweave-adapter/private`
allowing an operator to explicitly authorize specific local Linux user identities that
already hold POSIX ACL write permissions on the Mailcow directory (e.g., `/opt/mailcow-dockerized`).

Security boundaries:
- Never modifies Mailcow permissions, ownership, or POSIX ACLs.
- Never auto-authorizes existing ACL writers or unknown/unresolvable UIDs.
- Never applies to OSW's own root-only directories (`/var/lib/opensigweave-adapter/...`).
- Authorizing a Mailcow admin is a conscious trust decision, NOT technical isolation
  within the same Rspamd process.
"""
from __future__ import annotations

from datetime import datetime, timezone
import grp
import json
import os
from pathlib import Path
import pwd
import stat
import tempfile

if __package__:
    from . import mailcow_policy_mount as mount
else:
    import mailcow_policy_mount as mount

PRIVATE_DIR = Path("/var/lib/opensigweave-adapter/private")
TRUST_FILENAME = "trusted-mailcow-admins.json"
MAX_TRUST_FILE = 65536


def _trust_path() -> Path:
    return PRIVATE_DIR / TRUST_FILENAME


def _ensure_no_symlink(path: Path) -> None:
    if os.path.islink(path):
        raise ValueError(f"OSW-BST-002 path={path} reason=TRUST_STORE_SYMLINK_REJECTED")


def _check_private_dir(*, create: bool = False) -> None:
    if create:
        mount._trusted_directory(PRIVATE_DIR.parent, create=True)
        if not os.path.lexists(PRIVATE_DIR):
            PRIVATE_DIR.mkdir(mode=0o700)
    _ensure_no_symlink(PRIVATE_DIR)
    mount._trusted_directory(PRIVATE_DIR)
    st = PRIVATE_DIR.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077:
        raise ValueError(f"OSW-BST-002 path={PRIVATE_DIR} reason=TRUST_STORE_NOT_PRIVATE")


def _atomic_write(target: Path, data: bytes) -> None:
    _ensure_no_symlink(target)
    fd, tmp = tempfile.mkstemp(prefix=".osw-acl-trust-", dir=PRIVATE_DIR)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, target)
        mount._fsync_directory(PRIVATE_DIR)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def resolve_local_user(identifier: str | int) -> tuple[int, str]:
    """Resolve a local user by username or numeric UID; reject unknown or root."""
    try:
        if isinstance(identifier, int):
            account = pwd.getpwuid(identifier)
        elif isinstance(identifier, str) and identifier.isdigit():
            account = pwd.getpwuid(int(identifier))
        elif isinstance(identifier, str) and identifier.strip():
            account = pwd.getpwnam(identifier.strip())
        else:
            raise KeyError("invalid")
    except (KeyError, ValueError, OSError):
        raise ValueError(
            f"OSW-BST-002 reason=UNKNOWN_MAILCOW_ADMIN_IDENTITY identity={identifier}"
        ) from None
    if account.pw_uid == 0:
        raise ValueError("OSW-BST-002 reason=ROOT_DOES_NOT_REQUIRE_ACL_AUTHORIZATION")
    return account.pw_uid, account.pw_name


def group_member_uids(gid: int) -> set[int] | None:
    """Return all local UIDs belonging to `gid` (primary + supplemental), or None if unresolvable."""
    try:
        group = grp.getgrgid(gid)
        members: set[int] = set()
        for entry in pwd.getpwall():
            if entry.pw_gid == gid:
                members.add(entry.pw_uid)
        for name in group.gr_mem:
            members.add(pwd.getpwnam(name).pw_uid)
        return members
    except (KeyError, OSError):
        return None


def load_trust_record(root: Path) -> dict | None:
    """Load and validate the root-only trust store for `root`, or return None if absent."""
    path = _trust_path()
    if not os.path.lexists(path):
        return None
    _check_private_dir()
    _ensure_no_symlink(path)
    raw = mount._protected_regular(path, limit=MAX_TRUST_FILE)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        raise ValueError(f"OSW-BST-002 path={path} reason=TRUST_STORE_CORRUPT") from None
    if (not isinstance(data, dict)
            or set(data) != {"version", "root", "trusted_admins"}
            or data["version"] != 1
            or not isinstance(data["root"], str)
            or not isinstance(data["trusted_admins"], list)):
        raise ValueError(f"OSW-BST-002 path={path} reason=TRUST_STORE_INVALID")
    if data["root"] != str(root):
        return None
    for item in data["trusted_admins"]:
        if (not isinstance(item, dict)
                or not {"uid", "username", "authorized_at"} <= set(item)
                or not isinstance(item["uid"], int)
                or item["uid"] <= 0
                or not isinstance(item["username"], str)):
            raise ValueError(f"OSW-BST-002 path={path} reason=TRUST_STORE_ENTRY_INVALID")
        # Verify the authorized UID still resolves to the exact same local username
        try:
            current = pwd.getpwuid(item["uid"])
        except KeyError:
            raise ValueError(
                f"OSW-BST-002 path={path} reason=TRUSTED_ADMIN_UID_UNKNOWN uid={item['uid']}"
            ) from None
        if current.pw_name != item["username"]:
            raise ValueError(
                f"OSW-BST-002 path={path} reason=TRUSTED_ADMIN_IDENTITY_CHANGED uid={item['uid']}"
            )
    return data


def load_trusted_uids(root: Path) -> frozenset[int]:
    """Return the set of explicitly authorized, verified local UIDs for `root`."""
    record = load_trust_record(root)
    if not record:
        return frozenset()
    return frozenset(item["uid"] for item in record["trusted_admins"])


def authorize_admin(root: Path, identifier: str | int) -> dict:
    """Explicitly authorize a local user as a trusted Mailcow ACL administrator."""
    uid, username = resolve_local_user(identifier)
    _check_private_dir(create=True)
    record = load_trust_record(root)
    if record is None:
        record = {"version": 1, "root": str(root), "trusted_admins": []}
    existing = {item["uid"]: item for item in record["trusted_admins"]}
    existing[uid] = {
        "uid": uid,
        "username": username,
        "authorized_at": datetime.now(timezone.utc).isoformat(),
    }
    record["trusted_admins"] = sorted(existing.values(), key=lambda x: x["uid"])
    payload = (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write(_trust_path(), payload)
    return record


def revoke_admin(root: Path, identifier: str | int) -> dict:
    """Revoke an existing Mailcow ACL administrator authorization."""
    _check_private_dir()
    record = load_trust_record(root)
    if record is None:
        raise ValueError("OSW-BST-002 reason=NO_TRUSTED_MAILCOW_ADMINS")
    target_uid = None
    target_name = None
    if isinstance(identifier, int) or (isinstance(identifier, str) and identifier.isdigit()):
        target_uid = int(identifier)
    elif isinstance(identifier, str):
        target_name = identifier.strip()
    remaining = [
        item for item in record["trusted_admins"]
        if item["uid"] != target_uid and item["username"] != target_name
    ]
    if len(remaining) == len(record["trusted_admins"]):
        raise ValueError(f"OSW-BST-002 reason=TRUSTED_ADMIN_NOT_FOUND identity={identifier}")
    record["trusted_admins"] = remaining
    payload = (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write(_trust_path(), payload)
    return record


def remove_trust_store() -> None:
    """Remove the trust store during `uninstall --all` without touching Mailcow."""
    path = _trust_path()
    if os.path.lexists(path):
        _ensure_no_symlink(path)
        path.unlink()
