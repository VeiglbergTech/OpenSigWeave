"""Lazily provision an age recovery identity once an actual backup is requested.

A private identity resides in the protected persistent backup volume and is
NEVER included in the application-profile backup archive. Administrators must
export a separate offline copy before relying on the recovery procedure.
"""
from __future__ import annotations

import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess

IDENTITY_RELATIVE_PATH = ".recovery/age-identity.txt"

# age 1.4 defaults to hybrid ML-KEM-768 + X25519 identities.
# Retain the existing classic recipient limit; bound the larger PQ format.
_PQ_RECIPIENT = re.compile(r"age1pq1[0-9a-z]{1,4089}")
_NATIVE_IDENTITY = re.compile(r"(?m)^AGE-SECRET-KEY-(?:PQ-)?[A-Z0-9]+$")


def _valid_recipient(value: str) -> bool:
    if value.startswith("age1pq1"):
        return _PQ_RECIPIENT.fullmatch(value) is not None
    return value.startswith("age1") and len(value) <= 200


class RecoveryKeyError(Exception):
    pass


def _age(*args: str) -> str:
    try:
        result = subprocess.run(
            ["age-keygen", *args], capture_output=True, text=True,
            check=False, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RecoveryKeyError("age-keygen is not available in the application container") from None
    if result.returncode:
        raise RecoveryKeyError("age-keygen failed; check backup volume permissions")
    return result.stdout


def automatic_identity(work_root: Path) -> Path:
    """Generate only when missing, under an exclusive filesystem lock."""
    root = work_root / ".recovery"
    if root.is_symlink():
        raise RecoveryKeyError("Unsafe recovery key directory")
    root.mkdir(mode=0o700, exist_ok=True)
    meta = root.stat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) & 0o077:
        raise RecoveryKeyError("Recovery key directory must be private (0700)")
    fd = os.open(root / ".keygen.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        path = root / "age-identity.txt"
        if path.is_symlink():
            raise RecoveryKeyError("Unsafe recovery identity symlink")
        if not path.exists():
            private = _age()
            if not _NATIVE_IDENTITY.search(private):
                raise RecoveryKeyError("age-keygen returned an invalid recovery identity")
            key_fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(key_fd, "w", encoding="ascii") as stream:
                    stream.write(private)
                    stream.flush()
                    os.fsync(stream.fileno())
            except BaseException:
                path.unlink(missing_ok=True)
                raise
        metadata = path.stat()
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) & 0o077):
            raise RecoveryKeyError("Recovery identity must be owner-only (0600)")
        return path
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def recipient_for_backup(work_root: Path) -> str:
    recipient = os.environ.get("BACKUP_AGE_RECIPIENT", "").strip()
    inline = os.environ.get("BACKUP_AGE_IDENTITY", "").strip()
    file = os.environ.get("BACKUP_AGE_IDENTITY_FILE", "").strip()
    if recipient or inline or file:
        if (not _valid_recipient(recipient)
                or bool(inline) == bool(file)):
            raise RecoveryKeyError("Incomplete age configuration; supply recipient and exactly one identity source")
        return recipient
    path = automatic_identity(work_root)
    public = _age("-y", str(path)).strip()
    if not _valid_recipient(public):
        raise RecoveryKeyError("Unable to derive age public recipient from recovery identity")
    return public


def automatic_identity_if_configured(work_root: Path) -> Path | None:
    """Return the automatic key only when no legacy age settings are in use."""
    if any(os.environ.get(key, "").strip() for key in (
        "BACKUP_AGE_RECIPIENT", "BACKUP_AGE_IDENTITY", "BACKUP_AGE_IDENTITY_FILE"
    )):
        return None
    return automatic_identity(work_root)


def inspect_age_archive_stanzas(archive_path: str | Path) -> tuple[str, ...]:
    """Read recipient stanza types from an age ciphertext header without decrypting."""
    path = Path(archive_path)
    if path.is_symlink():
        raise RecoveryKeyError("Unsafe age archive path")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise RecoveryKeyError("Age archive is missing or unsafe") from exc
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_size == 0:
            raise RecoveryKeyError("Age archive must be a non-empty regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            header = stream.read(16384)
    finally:
        if fd != -1:
            os.close(fd)
    lines = header.splitlines()
    if not lines or lines[0] != b"age-encryption.org/v1":
        raise RecoveryKeyError("Invalid or unsupported age archive header")
    stanzas: list[str] = []
    terminated = False
    for line in lines[1:]:
        if line == b"---" or line.startswith(b"--- "):
            terminated = True
            break
        if line.startswith(b"-> "):
            try:
                parts = line[3:].decode("ascii").split()
            except UnicodeDecodeError as exc:
                raise RecoveryKeyError("Malformed age archive stanza header") from exc
            if not parts:
                raise RecoveryKeyError("Empty age archive stanza header")
            stanzas.append(parts[0])
    if not terminated or not stanzas:
        raise RecoveryKeyError("Incomplete age archive header")
    return tuple(stanzas)


def detect_identity_format(identity_path: str | Path) -> str:
    """Identify whether a private age identity file is classic or hybrid-pq."""
    path = Path(identity_path)
    if path.is_symlink():
        raise RecoveryKeyError("Unsafe recovery identity path")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise RecoveryKeyError("Recovery identity file is missing or unsafe") from exc
    try:
        meta = os.fstat(fd)
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_size == 0
            or meta.st_size > 65536
            or (os.name == "posix" and stat.S_IMODE(meta.st_mode) & 0o077)
        ):
            raise RecoveryKeyError("Recovery identity must be a private regular file (0600)")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            raw = stream.read(65537)
    finally:
        if fd != -1:
            os.close(fd)
    if len(raw) > 65536:
        raise RecoveryKeyError("Recovery identity file is unexpectedly large")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RecoveryKeyError("Recovery identity contains non-ASCII data") from exc
    if re.search(r"(?m)^AGE-SECRET-KEY-PQ-[A-Z0-9]+$", text):
        return "hybrid-pq"
    if re.search(r"(?m)^AGE-SECRET-KEY-[A-Z0-9]+$", text):
        return "classic"
    raise RecoveryKeyError("Unrecognized age recovery identity format")


def verify_rollback_age_compatibility(
    *,
    archive_path: str | Path | None = None,
    identity_path: str | Path | None = None,
    target_supports_pq: bool,
) -> dict[str, object]:
    """Fail closed when rollback targets an older tool lacking PQ age support."""
    if archive_path is None and identity_path is None:
        raise RecoveryKeyError("Supply at least archive_path or identity_path")
    stanzas: tuple[str, ...] = ()
    identity_format: str | None = None
    if archive_path is not None:
        stanzas = inspect_age_archive_stanzas(archive_path)
    if identity_path is not None:
        identity_format = detect_identity_format(identity_path)
    if not target_supports_pq:
        if stanzas and any(stanza != "X25519" for stanza in stanzas):
            raise RecoveryKeyError(
                f"Rollback target lacks post-quantum age support for stanzas: {list(stanzas)}"
            )
        if identity_format == "hybrid-pq":
            raise RecoveryKeyError(
                "Rollback target lacks post-quantum age support for hybrid-pq recovery identity"
            )
    return {
        "compatible": True,
        "target_supports_pq": bool(target_supports_pq),
        "archive_stanzas": list(stanzas),
        "identity_format": identity_format,
    }
