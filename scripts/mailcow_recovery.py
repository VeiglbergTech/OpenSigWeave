#!/usr/bin/env python3
"""Crash-recoverable, ownership-preserving file transaction for Mailcow rollback.

Only the trusted full-stack installer may construct the fixed path inventory.
No arbitrary paths supplied by JSON are ever interpreted as destinations.
Restore is fail-stop on unrelated drift. A persistent journal supports retry
after interruption; restoration never claims SMTP delivery was tested.
"""
from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import tempfile

FORMAT = "opensigweave-mailcow-file-recovery-v1"
LIMIT = 2 * 1024 * 1024


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encode(record: dict) -> bytes:
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()


def unique_json(raw: bytes) -> dict:
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("Duplicate protected recovery field")
            obj[key] = value
        return obj
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("Recovery record is not an object")
    return value


def regular(path: Path) -> tuple[bytes, os.stat_result] | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("Refusing symbolic link in recovery inventory") from exc
        raise
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > LIMIT:
            raise ValueError("Recovery path has unsafe type or size")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("Recovery file exceeds size limit")
        return raw, meta
    finally:
        os.close(fd)


def file_record(path: Path) -> dict | None:
    current = regular(path)
    if current is None:
        return None
    raw, meta = current
    return {"data": base64.b64encode(raw).decode("ascii"),
            "mode": stat.S_IMODE(meta.st_mode), "uid": meta.st_uid, "gid": meta.st_gid,
            "sha256": sha(raw)}


def metadata(path: Path) -> dict | None:
    current = regular(path)
    if current is None:
        return None
    raw, meta = current
    return {"mode": stat.S_IMODE(meta.st_mode), "uid": meta.st_uid,
            "gid": meta.st_gid, "sha256": sha(raw)}


def capture(paths: dict[str, Path], *, install_id: str, root: Path) -> bytes:
    if not install_id or len(install_id) != 32:
        raise ValueError("Missing recovery installation identity")
    if len(set(map(str, paths.values()))) != len(paths):
        raise ValueError("Duplicate recovery destinations")
    return encode({"format": FORMAT, "install_id": install_id, "root": str(root),
                   "files": {key: file_record(path) for key, path in paths.items()}})


def inventory(paths: dict[str, Path], snapshot_raw: bytes) -> bytes:
    original = unique_json(snapshot_raw)
    if original.get("format") != FORMAT or set(original.get("files", {})) != set(paths):
        raise ValueError("Recovery inventory is incomplete")
    return encode({"format": FORMAT, "install_id": original["install_id"],
                   "root": original["root"],
                   "files": {key: metadata(path) for key, path in paths.items()}})


def _matches(found: dict | None, expected: dict | None) -> bool:
    return found == expected or (
        found is not None and expected is not None
        and all(found.get(k) == expected.get(k) for k in ("sha256", "mode", "uid", "gid"))
    )


def _validate(snapshot: dict, installed: dict, paths: dict[str, Path]) -> None:
    for collection in (snapshot, installed):
        if (set(collection) != {"format", "install_id", "root", "files"}
                or collection["format"] != FORMAT
                or set(collection["files"]) != set(paths)):
            raise ValueError("Untrusted or incomplete recovery path inventory")
    if (snapshot["install_id"] != installed["install_id"]
            or snapshot["root"] != installed["root"]):
        raise ValueError("Recovery identity mismatch")
    for key in paths:
        before, after = snapshot["files"][key], installed["files"][key]
        for record in (before, after):
            if record is None:
                continue
            fields = {"mode", "uid", "gid", "sha256"}
            if not isinstance(record, dict) or not fields <= set(record):
                raise ValueError("Invalid recovery file entry")
            if (not isinstance(record["mode"], int) or record["mode"] < 0
                    or record["mode"] > 0o7777
                    or not isinstance(record["uid"], int) or record["uid"] < 0
                    or not isinstance(record["gid"], int) or record["gid"] < 0
                    or not isinstance(record["sha256"], str)
                    or len(record["sha256"]) != 64):
                raise ValueError("Invalid recovery file metadata")
            if record is before:
                if set(record) != fields | {"data"} or not isinstance(record["data"], str):
                    raise ValueError("Missing exact original bytes")
                try:
                    raw = base64.b64decode(record["data"], validate=True)
                except (ValueError, UnicodeError) as exc:
                    raise ValueError("Corrupt recovery file content") from exc
                if len(raw) > LIMIT or not hmac.compare_digest(sha(raw), record["sha256"]):
                    raise ValueError("Original recovery hash mismatch")
            elif set(record) != fields:
                raise ValueError("Installed file metadata must not contain secrets")


def _atomic_restore(path: Path, before: dict | None) -> None:
    if before is None:
        # Removing a managed file must be as power-loss durable as replacing
        # one: journal fsync on another directory cannot persist this unlink.
        path.unlink(missing_ok=True)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".osw-recover-", dir=path.parent)
    try:
        raw = base64.b64decode(before["data"], validate=True)
        os.fchmod(fd, before["mode"])
        if (os.fstat(fd).st_uid != before["uid"]
                or os.fstat(fd).st_gid != before["gid"]):
            os.fchown(fd, before["uid"], before["gid"])
        with os.fdopen(fd, "wb", closefd=False) as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.close(fd)
        fd = -1
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.exists(temporary):
            os.unlink(temporary)


def _write_journal(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".osw-recover-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encode(value))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def verify_restore(snapshot_raw: bytes, installed_raw: bytes,
                   paths: dict[str, Path]) -> None:
    """Preflight every restore destination without changing files or services."""
    original, installed = unique_json(snapshot_raw), unique_json(installed_raw)
    _validate(original, installed, paths)
    for key, path in paths.items():
        now = metadata(path)
        if not (_matches(now, original["files"][key]) or
                _matches(now, installed["files"][key])):
            raise ValueError("Unrelated edits detected; safe rollback blocked at " + key)


def restore(snapshot_raw: bytes, installed_raw: bytes, paths: dict[str, Path],
            journal: Path, *, ordered: list[str] | None = None) -> None:
    """Refuse unexpected edits before changing any file; journal each restored file.

    A retry may see a mixture of original and installed files. Only those two
    exact states are allowed. The caller must stop/restart services and verify
    SMTP config separately; this operation reports only restored bytes.
    """
    snapshot, installed = unique_json(snapshot_raw), unique_json(installed_raw)
    _validate(snapshot, installed, paths)
    order = ordered if ordered is not None else list(paths)
    if len(order) != len(paths) or set(order) != set(paths):
        raise ValueError("Incomplete or duplicate recovery restore order")
    verify_restore(snapshot_raw, installed_raw, paths)
    if journal.exists():
        prior = regular(journal)
        if prior is None:
            raise ValueError("Missing restoration journal")
        record = unique_json(prior[0])
        if (set(record) != {"format", "install_id", "restored"}
                or record["format"] != FORMAT
                or record["install_id"] != snapshot["install_id"]
                or not isinstance(record["restored"], list)
                or len(set(record["restored"])) != len(record["restored"])
                or not set(record["restored"]) <= set(paths)):
            raise ValueError("Untrusted restoration journal")
    else:
        record = {"format": FORMAT, "install_id": snapshot["install_id"], "restored": []}
        _write_journal(journal, record)
    for key in order:
        if key in record["restored"]:
            if not _matches(metadata(paths[key]), snapshot["files"][key]):
                raise ValueError("Previously restored file changed: " + key)
            continue
        if not _matches(metadata(paths[key]), snapshot["files"][key]):
            _atomic_restore(paths[key], snapshot["files"][key])
        if not _matches(metadata(paths[key]), snapshot["files"][key]):
            raise ValueError("Recovery write validation failed: " + key)
        record["restored"].append(key)
        _write_journal(journal, record)
