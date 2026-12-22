"""Crash-safe lifecycle transaction journal.

A journal is a recovery blocker, not permission to replay a migration.
No operation may clear the journal until installed metadata has been durably
committed after a separately verified health/image/schema check.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import tempfile

try:
    from scripts.lifecycle_metadata import MetadataError, atomic_write, read, validate
except ImportError:
    from lifecycle_metadata import MetadataError, atomic_write, read, validate

MAX_BYTES = 16384
UPDATE_MAX_BYTES = 65536
STAGES = frozenset({"preflight", "backup-verified", "artifact-verified",
                    "migration", "restart-verify", "commit-metadata"})
OPERATIONS = frozenset({"install", "update", "switch", "repair", "legacy-adoption"})
UPDATE_STAGES = frozenset({"source-switch", "migration", "migration-snapshot",
                           "migration-complete", "restart-verify"})


def read_updater_transaction(path: Path) -> dict | None:
    """Strictly inspect the legacy Engine updater journal without changing it."""
    if path.is_symlink() or path.parent.is_symlink():
        raise MetadataError("Unsafe update journal")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise MetadataError("Unsafe update journal") from exc
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode)
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > UPDATE_MAX_BYTES):
            raise MetadataError("Untrusted update journal file type, mode or size")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            record = json.load(handle)
    except MetadataError:
        # Preserve the specific validation failure (for example an unsafe
        # permission mode) for callers and diagnostics. MetadataError derives
        # from ValueError, so it must be handled before the parse-error clause.
        raise
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        raise MetadataError("Unreadable update journal") from exc
    finally:
        if fd != -1:
            os.close(fd)
    if not isinstance(record, dict):
        raise MetadataError("Invalid update journal format")
    if (record.get("channel") not in ("dev", "beta", "main")
            or record.get("stage") not in UPDATE_STAGES
            or any(not isinstance(record.get(key), str) or not re.fullmatch(
                r"[a-f0-9]{40,64}", record[key]) for key in ("installed", "target"))):
        raise MetadataError("Invalid update journal revision or stage")
    backup = record.get("backup", {})
    if isinstance(backup, str):  # Historical journal written before structured status.
        backup = {"status": "verified", "file_key": backup} if backup else {"status": "unknown"}
        record["backup"] = backup
    if not isinstance(backup, dict):
        raise MetadataError("Invalid update recovery metadata")
    return record


def read_transaction(path: Path) -> dict | None:
    if path.is_symlink() or path.parent.is_symlink():
        raise MetadataError("Unsafe lifecycle journal")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > MAX_BYTES:
            raise MetadataError("Untrusted lifecycle journal")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            record = json.load(handle)
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        raise MetadataError("Invalid lifecycle transaction") from exc
    finally:
        if fd != -1:
            os.close(fd)
    if (not isinstance(record, dict) or record.get("format") != "osw-lifecycle-journal-v1"
            or record.get("operation") not in OPERATIONS or record.get("stage") not in STAGES
            or record.get("target_channel") not in ("stable", "beta")
            or not re.fullmatch(r"[a-f0-9]{40}", str(record.get("target_commit", "")))):
        raise MetadataError("Invalid lifecycle transaction identity")
    return record


def begin(path: Path, *, operation: str, target_channel: str, target_commit: str) -> None:
    record = {
        "format": "osw-lifecycle-journal-v1", "operation": operation,
        "stage": "preflight", "target_channel": target_channel,
        "target_commit": target_commit,
    }
    # Fail before touching disk if any value is invalid.
    if record["operation"] not in OPERATIONS or target_channel not in ("stable", "beta"):
        raise MetadataError("Invalid lifecycle transaction request")
    if not re.fullmatch(r"[a-f0-9]{40}", target_commit):
        raise MetadataError("Invalid lifecycle transaction revision")
    if path.exists() or path.is_symlink() or path.parent.is_symlink():
        raise MetadataError("Lifecycle journal already exists or is unsafe")
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if stat.S_IMODE(path.parent.stat().st_mode) & 0o077:
        raise MetadataError("Lifecycle state directory must be private")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        _sync_parent(path)


def _sync_parent(path: Path) -> None:
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def advance(path: Path, *, expected_stage: str, next_stage: str) -> None:
    """Durably advance one verified stage at a time; refuse competing writers."""
    order = ("preflight", "backup-verified", "artifact-verified",
             "migration", "restart-verify", "commit-metadata")
    if expected_stage not in order[:-1] or order[order.index(expected_stage) + 1] != next_stage:
        raise MetadataError("Invalid lifecycle stage transition")
    record = read_transaction(path)
    if record is None or record["stage"] != expected_stage:
        raise MetadataError("Lifecycle stage changed unexpectedly")
    record["stage"] = next_stage
    fd, filename = tempfile.mkstemp(prefix=".journal-", dir=path.parent)
    temporary = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        # Caller holds the host lifecycle lock. Re-check the on-disk stage
        # immediately before replacement to avoid an accidental stale write.
        if (path.is_symlink() or
                (read_transaction(path) or {}).get("stage") != expected_stage):
            raise MetadataError("Lifecycle journal changed before stage commit")
        os.replace(temporary, path)
        _sync_parent(path)
    finally:
        temporary.unlink(missing_ok=True)


def finalize(path: Path, metadata_path: Path, verified_record: dict) -> None:
    """Commit only an externally verified target; never clear unknown state."""
    transaction = read_transaction(path)
    if transaction is None or transaction["stage"] != "commit-metadata":
        raise MetadataError("Lifecycle transaction cannot be finalized before verification")
    record = validate(verified_record)
    if (record["channel"] != transaction["target_channel"]
            or record["git_commit"] != transaction["target_commit"]):
        raise MetadataError("Verified target does not match pending transaction")
    atomic_write(metadata_path, record)
    if path.is_symlink():
        raise MetadataError("Unsafe lifecycle journal during finalize")
    path.unlink()
    _sync_parent(path)
