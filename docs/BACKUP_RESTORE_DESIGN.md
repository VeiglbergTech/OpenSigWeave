# Backups and recovery — current container-native architecture

**Status:** Implemented on `dev` and tested in disposable Docker, but **not**
certified by a real cross-host recovery or real SMB/NFS failure drill.
No production acceptance follows from a successful GitHub Actions run.

**Tumbleweed cross-image portability (Issue #79; release validation is pending):**
Application backups are portable at the OS-container level, but their crypto
tool and database schema compatibility must be established separately.
Tumbleweed's `age` 1.4 supports native hybrid post-quantum identities in
addition to classic `AGE-SECRET-KEY-` identities. A newer hybrid-age backup is
**not automatically readable by older versions of age**. For rollback, retain a
known-good image and an independently restorable classic-age backup (or
previously verified age-compatible archive) and preserve out-of-band TLS keys,
`.env` and recovery identities. Evidence must cover Debian → Tumbleweed and
Tumbleweed → Tumbleweed restore, interrupted migration, and eligible schema
downgrades without feeding unknown backup formats to old binaries.
See [runtime migration evidence](TUMBLEWEED_RUNTIME_MIGRATION.md).

## Supported workflow

OpenSigWeave uses the in-application **Backup Locations**, **Backup Rules**
and **Backup History** interfaces. It creates an authenticated, age-encrypted
application-profile snapshot without privileged host operators or a mounted
Docker socket. A snapshot contains a PostgreSQL custom-format dump, signature
files/version history, identity-provider configuration and a checksummed manifest.

The backup volume is `opensigweave-backups` mounted at `/app/backups`.
An age recovery identity is generated lazily under
`/app/backups/.recovery/age-identity.txt` unless one is explicitly configured.
**Export and store the private recovery identity separately** from every backup.
The identity is deliberately not included in the encrypted archive.

Native HTTPS TLS private keys and certificates, `.env` deployment secrets,
Compose and image artifacts **are not included** in the application backup.
Preserve them independently and test recovery of those exact assets.
Export/Import from the portal is a *selective data transfer*, not a backup.

## Application backup and verification

For a running, disposable instance, manually create an application-profile
pre-update snapshot using a unique filename in the required format:

```bash
docker compose exec -T opensigweave python -m backup_cli \
  create-application --filename opensigweave-before-update-20261214T000000Z-aaaaaaaaaaaa.age

docker compose exec -T opensigweave python -m backup_cli \
  verify-application --filename opensigweave-before-update-20261214T000000Z-aaaaaaaaaaaa.age
```

For normal operations, prefer an enabled **Backup Rule**, including a
protected destination and retention policy. `update.sh` recognizes these rules:
if none is configured, it does not demand a backup; if a configured backup
fails, it stops until explicitly overridden. Never treat a completed encrypted
file transfer as a successful recovered installation.

## Isolated staging extraction (not a running restore)

Run from a trusted source checkout with its Python dependencies and `age`
installed, using an encrypted archive downloaded from Backup History:

```bash
export PYTHONPATH="$PWD:$PWD/src"
python -m backup_cli verify /safe/backup.age \
  --identity /safe/recovery-identity.txt
python -m backup_cli restore-staging /safe/backup.age \
  --identity /safe/recovery-identity.txt \
  --target-dir /safe/new-empty-recovery-directory
```

The destination must not exist; the CLI verifies decryption, archive integrity,
application backup profile and PostgreSQL dump presence before extracting.
It does **not** operate on an existing Compose project or replace its database.
A new deployment must be provisioned separately from retained source, its
private environment and its image, with `pg_restore` into a fresh PostgreSQL
database and restored signature/identity volumes. Review
[CROSS_HOST_RESTORE_DRILL.md](CROSS_HOST_RESTORE_DRILL.md) for the procedure.

## Removed host-based backup system

The historical privileged backup operator, independent systemd timer and
Docker-image/Compose snapshot engine are **retired and removed from source**.
The commands `backup_cli create`, `backup_cli restore`,
`backup_cli package` and `backup_cli prune` are no longer provided.
Retention of new backups is managed by Backup Rules.

**Old full host-created `.age` archives are not application-profile backups.**
The new `restore-staging` command rejects their profile. Do not destroy
historical archives, age identities or independent deployment configuration.
If such recovery is necessary, use a separately retained, reviewed prior
release containing the old CLI in an isolated offline environment. The
read-only `backup_cli verify` and `backup_cli decrypt` facilities remain,
but successful verification/decryption is not equivalent to a full restore.

Deleting source-controlled host-operator definitions does not stop or uninstall
an operator/timer already installed as a system service. Before deploying a
version without that component, inspect and explicitly disable obsolete host
units and remove the optional Compose overlay only after an approved migration
and a verified application-profile recovery. Do not remove any live service
blindly or automatically.

## Gates and open limitations

- Preserve **encryption, integrity, manifest, corrupt archive, wrong key and
  non-overwrite** tests for the active backup implementation.
- CI tests an encrypted application backup and a verified isolated staging
  extraction. It does **not** assert a full running-instance restore.
- A full cross-host cold restore, native-HTTPS key continuity, real SMB/NFS
  failure/retry behavior, external writers and long snapshot stalls still
  require separate documented acceptance.
- Never mark Mailcow/SOGo/DKIM delivery accepted from a backup test.

See [BACKUP_RULE_MANAGEMENT.md](BACKUP_RULE_MANAGEMENT.md) and
[UPGRADE.md](UPGRADE.md).
