"""Private evidence of an actual, healthy fresh-target Compose restore.

A receipt is not a signature and does not replace off-host drill evidence.
It binds the encrypted backup SHA256 to the isolated recovery deployment.
Never issue one after archive-only verification or failed restore.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat

PROOF_NAME = ".opensigweave-restore-proof.json"
PROOF_FORMAT = "opensigweave-fresh-restore-v1"
MAX_PROOF_BYTES = 4096
_SHA = re.compile(r"[a-f0-9]{64}\Z")
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}\Z")
_REVISION = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


class RestoreProofError(Exception):
    """Unsafe or unrelated restore-proof receipt."""


def archive_sha256(path: str | Path) -> str:
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise RestoreProofError("Encrypted source archive is unavailable or unsafe")
    digest = hashlib.sha256()
    with source.open("rb") as reader:
        for part in iter(lambda: reader.read(1024 * 1024), b""):
            digest.update(part)
    return digest.hexdigest()


def write_restore_proof(
    backup: str | Path, target: str | Path, *, project: str, revision: str,
) -> Path:
    """Issue only after successful DB, files and service verification."""
    destination = Path(target)
    if (destination.is_symlink() or not destination.is_dir()
            or stat.S_IMODE(destination.stat().st_mode) & 0o077):
        raise RestoreProofError("Fresh restore directory must be private")
    if not _SLUG.fullmatch(project) or not _REVISION.fullmatch(revision):
        raise RestoreProofError("Invalid fresh restore identity")
    proof = destination / PROOF_NAME
    if proof.exists() or proof.is_symlink():
        raise RestoreProofError("Restore proof exists; refusing to overwrite")
    data = {
        "format": PROOF_FORMAT,
        "encrypted_archive_sha256": archive_sha256(backup),
        "project": project,
        "alembic_revision": revision,
        "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "verification": "postgres-schema-volumes-and-application-health",
    }
    encoded = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
    fd = os.open(proof, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(destination, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except Exception:
        proof.unlink(missing_ok=True)
        raise
    return proof


def read_restore_proof(path: str | Path) -> dict:
    """Parse bounded, private receipt; no symlinks, no shell evaluation."""
    proof = Path(path)
    if proof.is_symlink() or not proof.is_file():
        raise RestoreProofError("Recovery proof must be a regular file")
    info = proof.stat()
    if (stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size < 1 or info.st_size > MAX_PROOF_BYTES):
        raise RestoreProofError("Restore proof has unsafe mode or size")
    try:
        with proof.open("rb") as file:
            data = json.loads(file.read(MAX_PROOF_BYTES + 1))
    except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
        raise RestoreProofError("Restore proof cannot be parsed") from exc
    if (not isinstance(data, dict)
            or set(data) != {
                "format", "encrypted_archive_sha256", "project",
                "alembic_revision", "completed_at_utc", "verification",
            }
            or data["format"] != PROOF_FORMAT
            or data["verification"] != "postgres-schema-volumes-and-application-health"
            or not isinstance(data["encrypted_archive_sha256"], str)
            or not _SHA.fullmatch(data["encrypted_archive_sha256"])
            or not isinstance(data["project"], str)
            or not _SLUG.fullmatch(data["project"])
            or not isinstance(data["alembic_revision"], str)
            or not _REVISION.fullmatch(data["alembic_revision"])
            or not isinstance(data["completed_at_utc"], str)
            or len(data["completed_at_utc"]) > 48):
        raise RestoreProofError("Restore proof format or identity is invalid")
    return data
