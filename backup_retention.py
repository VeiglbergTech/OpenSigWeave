"""Safe retention for verified encrypted OpenSigWeave backups."""
from __future__ import annotations

import os
from pathlib import Path
import stat

from backup_encryption import BackupEncryptionError, decrypt_and_verify_archive
from backup_restore_proof import (
    RestoreProofError, archive_sha256, read_restore_proof,
)


class BackupRetentionError(Exception):
    """Raised when backup retention cannot be completed safely."""


def prune_backups(
    directory: str | Path,
    identity_file: str | Path,
    *,
    keep: int = 7,
    apply: bool = False,
    age_binary: str = "age",
    restore_proof: str | Path | None = None,
) -> dict[str, list[Path]]:
    """Plan or apply retention after verifying every candidate archive.

    Only direct, regular .age files are considered. The newest keep verified
    archives AND the latest supplied proven fresh-restored archive are retained.
    Invalid archives abort before any deletion. Applying deletions requires
    evidence from a successful isolated full Compose restore. Without
    apply=True this function is strictly read-only.
    """
    root = Path(directory).expanduser().absolute()
    identity = Path(identity_file).expanduser().absolute()
    if isinstance(keep, bool) or keep < 1:
        raise BackupRetentionError("keep must be at least 1")
    if root.is_symlink() or not root.is_dir():
        raise BackupRetentionError("Backup directory must be an existing real directory")
    if identity.is_symlink() or not identity.is_file():
        raise BackupRetentionError("The age identity file is missing or unsafe")
    if os.name == "posix" and stat.S_IMODE(identity.stat().st_mode) & 0o077:
        raise BackupRetentionError("The age identity file must be private (0600)")

    candidates: list[tuple[Path, os.stat_result]] = []
    try:
        for path in root.iterdir():
            if path.suffix != ".age" or path.name.startswith("."):
                continue
            info = path.lstat()
            if path.is_symlink() or not path.is_file():
                raise BackupRetentionError(f"Refusing non-regular backup entry: {path.name}")
            candidates.append((path, info))
    except OSError as exc:
        raise BackupRetentionError("Unable to inspect backup directory") from exc

    candidates.sort(key=lambda item: (item[1].st_mtime_ns, item[0].name), reverse=True)
    verified: list[tuple[Path, os.stat_result]] = []
    for path, original_info in candidates:
        try:
            current_info = path.lstat()
            if (
                path.is_symlink()
                or not path.is_file()
                or (current_info.st_dev, current_info.st_ino, current_info.st_size, current_info.st_mtime_ns)
                != (original_info.st_dev, original_info.st_ino, original_info.st_size, original_info.st_mtime_ns)
            ):
                raise BackupRetentionError(f"Backup changed during inspection: {path.name}")
            decrypt_and_verify_archive(path, identity, executable=age_binary)
            verified.append((path, original_info))
        except BackupEncryptionError as exc:
            raise BackupRetentionError(f"Backup verification failed; nothing was deleted: {path.name}") from exc

    protected: Path | None = None
    if restore_proof is not None:
        try:
            proof = read_restore_proof(restore_proof)
            for path, _ in verified:
                if archive_sha256(path) == proof["encrypted_archive_sha256"]:
                    protected = path
                    break
        except RestoreProofError as exc:
            raise BackupRetentionError("Recovery proof is unsafe or invalid; nothing was deleted") from exc
        if protected is None:
            raise BackupRetentionError(
                "Recovery proof does not match a retained encrypted archive; nothing was deleted"
            )
    retained = [item[0] for item in verified[:keep]]
    if protected is not None and protected not in retained:
        retained.append(protected)
    proposed = [(p, info) for p, info in verified[keep:] if p != protected]
    deleted: list[Path] = []
    if apply and proposed and protected is None:
        raise BackupRetentionError(
            "Retention refused: no successful fresh-restore proof; no backups were deleted"
        )
    if apply:
        for path, original_info in proposed:
            try:
                current_info = path.lstat()
                if (
                    path.is_symlink()
                    or not path.is_file()
                    or (current_info.st_dev, current_info.st_ino, current_info.st_size, current_info.st_mtime_ns)
                    != (original_info.st_dev, original_info.st_ino, original_info.st_size, original_info.st_mtime_ns)
                ):
                    raise BackupRetentionError(f"Backup changed before deletion: {path.name}")
                path.unlink()
                deleted.append(path)
            except OSError as exc:
                raise BackupRetentionError(
                    f"Could not delete backup {path.name}; review the directory before retrying"
                ) from exc

    return {
        "retained": retained,
        "would_delete": [item[0] for item in proposed],
        "deleted": deleted,
    }
