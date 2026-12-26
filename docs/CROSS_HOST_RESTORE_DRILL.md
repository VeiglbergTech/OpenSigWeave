# Cross-host recovery drill — container-native application backups

**UNTESTED on two physical/virtual hosts.** This is a mandatory acceptance
runbook, not evidence that recovery has succeeded.

## Required protected assets

1. An encrypted OpenSigWeave **application-profile** archive from Backup
   History (contains PostgreSQL dump, signature versions and IdP files).
2. The corresponding protected age private recovery identity **stored
   independently**, permissions 0600, not inside the backup.
3. The exact matching approved application source/image, Compose
   configuration, separately escrowed `.env` and administrator recovery
   details.
4. Any native HTTPS certificate/private key or other external persistent
   volumes excluded from the application-profile archive.
5. The expected database schema/Alembic revision, recipient/signature
   inventory, hashes, host/service versions and health/authorization checks.

## Test procedure

1. On **host A**, run a manual Backup Rule, download the encrypted archive,
   capture ciphertext SHA-256 and ensure the key has been exported separately.
2. Transfer the encrypted archive and the separately protected key to a
   disposable **host B**. Never reuse source project names, volumes or ports.
3. On host B, verify the archive and extract it to a **new empty directory**:

   ```bash
   export PYTHONPATH="$PWD:$PWD/src"
   python -m backup_cli verify /safe/backup.age \
     --identity /safe/identity.txt
   python -m backup_cli restore-staging /safe/backup.age \
     --identity /safe/identity.txt \
     --target-dir /safe/new-recovery-staging
   pg_restore --list /safe/new-recovery-staging/database/opensigweave.dump
   ```

4. Provision a separate isolated Compose project using the exact matching
   source/image and protected deployment settings. Restore the PostgreSQL dump
   into a **fresh** database with `pg_restore`. Restore `data/signatures`
   and `data/idp-config` to separately provisioned persistent volumes.
   Verify ownership and never mount any production directories.
5. Start host B only after restoring all required volumes and independently
   protected TLS assets. Verify Alembic revision, signatures/versions, IDP
   authentication, administrative emergency access, API and HTTP(S) health,
   backup rules and storage integrity.
6. Verify wrong-key and tampered-ciphertext rejection in an isolated attempt;
   attempt extraction to an existing directory and confirm it is refused.
   Check the source deployment still runs unchanged.
7. Record exact source/image SHA, archive/hash, database revision, restore
   evidence and deviations **without secrets**. Only explicit administrator
   acceptance can close the real cross-host restore gate.

## Removed legacy restore stack

The prior `backup_cli restore` Docker-image/Compose restore implementation
and the root-owned host operator have been retired. An older host-created
*full* backup is a different archive profile: it **must not** be passed to
the new application-profile `restore-staging` path. Preserve those archives
and use a separately retained prior tool version only in a controlled,
isolated, offline migration drill.

The current application-profile CLI only verifies and extracts; the complete
new deployment procedure above is still manual and unverified end-to-end.
Do not report CI staging extraction as cross-host certification.
