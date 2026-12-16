"""Protected host-only lifecycle metadata primitives.

Never use stored channel data as proof of deployment or image integrity: the
caller must verify OCI/Git provenance, Compose identity and health first.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import tempfile

SCHEMA = 1
CHANNELS = frozenset({"stable", "beta"})
SHA = re.compile(r"[a-f0-9]{40}")
IMAGE = re.compile(r"sha256:[a-f0-9]{64}")


class MetadataError(ValueError):
    pass


def _check_path(path: Path) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise MetadataError("Unsafe metadata path")
    if path.exists():
        mode = path.stat().st_mode
        if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o600 or path.stat().st_size > 65536:
            raise MetadataError("Untrusted metadata file")


def validate(record: dict) -> dict:
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        raise MetadataError("Invalid metadata schema")
    if record.get("channel") not in CHANNELS:
        raise MetadataError("Unrecognized release channel")
    for field in ("version", "database_schema_version", "filesystem_layout_version",
                  "effective_compose_sha256", "last_successful_operation"):
        value = record.get(field)
        if not isinstance(value, str) or not value or len(value) > 256:
            raise MetadataError("Missing or invalid metadata field: " + field)
    if not SHA.fullmatch(str(record.get("git_commit", ""))):
        raise MetadataError("Invalid source revision")
    if not IMAGE.fullmatch(str(record.get("image_id", ""))):
        raise MetadataError("Invalid image ID")
    digest = record.get("registry_digest")
    if digest is not None and not IMAGE.fullmatch(str(digest)):
        raise MetadataError("Invalid registry digest")
    if not re.fullmatch(r"[a-f0-9]{64}", record["effective_compose_sha256"]):
        raise MetadataError("Invalid Compose fingerprint")
    return record


def read(path: Path) -> dict | None:
    _check_path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_size > 65536:
            raise MetadataError("Unsafe metadata mode/type/size")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            return validate(json.load(handle))
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError) as exc:
        raise MetadataError("Corrupt lifecycle metadata") from exc
    finally:
        if fd != -1:
            os.close(fd)


def atomic_write(path: Path, record: dict) -> None:
    validate(record)
    _check_path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or stat.S_IMODE(path.parent.stat().st_mode) & 0o077:
        raise MetadataError("Metadata directory must be private")
    fd, filename = tempfile.mkstemp(prefix=".lifecycle-", dir=path.parent)
    temporary = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(record, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        _check_path(path)
        os.replace(temporary, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        temporary.unlink(missing_ok=True)
