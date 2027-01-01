#!/usr/bin/env bash
set -Eeuo pipefail

# Exact-SHA disposable Docker integration for the CURRENT application-profile
# backup system. No Docker socket or host-side backup engine is invoked.
docker compose exec -T opensigweave python - <<'PY'
from pathlib import Path
import subprocess
import tempfile
import uuid

from backup_archive import BackupArchiveError
from backup_encryption import BackupEncryptionError
from backup_engine import (
    BackupEngineError,
    create_preupdate_backup,
    restore_application_to_new_directory,
    verify_preupdate_backup,
)

root = Path("/app/backups")
filename = f"opensigweave-before-update-20261214T000000Z-{uuid.uuid4().hex[:12]}.age"
backup = create_preupdate_backup(filename)
try:
    manifest = verify_preupdate_backup(filename)
    assert manifest["metadata"]["backup_kind"] == "application"
    assert any(item["path"] == "database/opensigweave.dump" for item in manifest["files"])
    identity = root / ".recovery" / "age-identity.txt"
    assert identity.is_file() and identity.stat().st_mode & 0o077 == 0

    with tempfile.TemporaryDirectory(prefix="ci-app-restore-", dir=root) as temporary:
        stage = Path(temporary) / "new-staging"
        restored = restore_application_to_new_directory(backup, identity, stage)
        assert restored["metadata"]["backup_kind"] == "application"
        dump = stage / "database" / "opensigweave.dump"
        assert dump.read_bytes().startswith(b"PGDMP")
        subprocess.run(["pg_restore", "--list", str(dump)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)
        assert (stage / "manifest.json").is_file()
        # Any pre-existing restore target is rejected, preserving running data.
        try:
            restore_application_to_new_directory(backup, identity, stage)
        except BackupEngineError:
            pass
        else:
            raise AssertionError("Existing restore directory was accepted")

        altered = Path(temporary) / "modified.age"
        ciphertext = bytearray(backup.read_bytes())
        assert len(ciphertext) > 16
        ciphertext[-1] ^= 0x7F
        altered.write_bytes(ciphertext)
        try:
            restore_application_to_new_directory(
                altered, identity, Path(temporary) / "tampered-stage"
            )
        except (BackupArchiveError, BackupEngineError, BackupEncryptionError):
            # The age/manifest verification must reject altered ciphertext.
            pass
        else:
            raise AssertionError("Tampered encrypted backup was accepted")
finally:
    backup.unlink(missing_ok=True)
PY
