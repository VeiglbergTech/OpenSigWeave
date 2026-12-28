# Safe upgrades and recovery – Release 2 candidate

> **Managed source checkouts with osw.sh** use [the unified lifecycle](UNIFIED_LIFECYCLE.md).
> Use `./osw.sh install --beta` on approved Beta, `./osw.sh update` for the
> recorded channel and `./osw.sh repair` for the installed revision.
> Stable deployment and channel changes remain blocked. Separate install.sh
> and update.sh examples below apply only to older releases or bundles that ship them.


> **Release-2 source/CI versus real evidence (Prompt 21, 2026-12-05):** [consolidated verified status and unresolved P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered acceptance matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). Historical alpha observations, unit tests and disposable Docker do **not** certify complete Release-2 Mailcow operation or production use.


> **Deployment automation:** `./install.sh`, `./generate_config.sh` and
> `./update.sh` are described in [INSTALL_UPDATE.md](INSTALL_UPDATE.md).
> This document is the Release-2 upgrade/recovery acceptance checklist; it
> does not authorize changes on OSW-TEST-01, production, or any mail server.

**Status:** Candidate procedure, not a production acceptance certificate. Published release deployment path: standalone Docker Compose stack on manually approved `main`, with prebuilt GHCR application image. Unreleased `beta` remains the staging checkout. Do not promote into main during the candidate audit. Keep Mailcow/Rspamd integration disabled in production until the [adapter acceptance matrix](MAILCOW_RSPAMD_INTEGRATION.md) has passed.

**Native HTTPS migration guard:** preserve `opensigweave-tls` (both `server.crt` and `server.key`) in a separately encrypted recovery copy; application profile backups do not automatically include this named volume. Before a staged upgrade verify the chosen host HTTP/HTTPS ports, expected fingerprint and absence of external reverse-proxy interference. Do not silently convert `APP_PORT` or `APP_BIND_ADDRESS`. A successful `./update.sh --check` is not a restore drill. See [NATIVE_HTTPS.md](NATIVE_HTTPS.md).

**Cross-distribution image rollback (Issue #79) & security release train (Issue #82):** The OSW application's container OS may change without changing the host or Docker volume owners. Before first Tumbleweed rollout, test a real published Debian OSW image with persistent PostgreSQL data, `.idp` secrets, signature assets, backup volume, and native HTTPS certificate/key; replace **only** the application image, verify persistent contents, and test `repair` and reverse image rollback. Old releases must never be forced to parse new hybrid-age or database schemas they do not recognize (`scripts/security_release_train.py rollback-check --target-lacks-pq` verifies archive/identity compatibility before rollback). Capture a separately verified classic-age or format-compatible backup and all external keys before migration. See [SECURITY_RELEASE_TRAIN.md](SECURITY_RELEASE_TRAIN.md). This drill is **pending** and not implied by source CI.

## 1. Preflight and backup

1. Record the current Git commit (`git rev-parse HEAD`), Docker image ID (`docker image inspect`), deployment host, external URL and expected DNS/reverse-proxy routing. Record the running Mailcow/Rspamd version separately if that adapter is enabled.
2. Verify free space on the checkout, **effective DockerRootDir** and any accessible
   external volume filesystem (minimum 6 GiB). The updater also verifies the
   actual Compose project and running container/volume ownership; do not
   borrow an unrelated project's PostgreSQL/signature/IDP volumes.
   Backups are optional for the updater, but an irreversible migration with
   no verified restore archive cannot be safely undone. A configured failed
   backup requires a separate explicit override.
3. Use `docker compose ps`, `docker compose logs --tail=100 opensigweave`, and the administrator **System** tab to check health and DB/storage status. Confirm an emergency local administrator can log in.
4. Check `.env` permissions (`chmod 600 .env`), `APP_ALLOWED_HOSTS`, independent `POSTGRES_PASSWORD`, `SECRET_KEY`, `ENGINE_API_KEY`, and the optional distinct `MANAGEMENT_API_KEY`. Provider credentials should be stored in the managed identity-provider volume, not committed to Git.
5. Prefer a tested **encrypted full backup** before production changes. `./update.sh` nevertheless permits installations with no configured Backup Rule. When a configured backup fails, it pauses for an explicit decision; `--yes` does not bypass failure.

```bash
cd /opt/opensigweave
git rev-parse HEAD
docker compose ps
# Existing configured Backup Rules and the running container are authoritative:
docker compose exec -T opensigweave python -m backup_cli preupdate --check
# A manual encrypted Backup Rule plus separately exported recovery identity
# must be tested before relying on recovery.
```

The previous host-side `backup_cli.py create/restore` Docker-image snapshot
engine has been retired. Use Backup Rules to create an application-profile
archive; verify and extract it only into new offline staging. Do not lose old
encrypted full backups or their corresponding identities. The replacement
archive does **not** contain the image, Compose, `.env` or native TLS
certificate/private key: protect them separately. See
[backup and restore design](BACKUP_RESTORE_DESIGN.md) and
[the cross-host drill](CROSS_HOST_RESTORE_DRILL.md).

**Preferred automatic path:** `./update.sh --check`, `--prefetch`,
`--dry-run`, then `./update.sh` (with `--approve-breaking` only after
review). Its backup decision and journal behavior are described in
[INSTALL_UPDATE.md](INSTALL_UPDATE.md). A source update does not remove
already-installed historical systemd units: inspect and explicitly disable
them and remove the obsolete host-backup Compose overlay before migrating.

## 2. Breaking changes and data migration

- Legacy `AUTO`, `INTERNAL` and `PROFESSIONAL` signature modes are retired from normal application selection, current API and UI. Migration `0014_retire_signature_modes` converts legacy pool rules to ordinary signature groups; legacy DB columns/tables remain for compatibility. **Review all converted groups, rules and domain scoping after upgrading.** Never re-enable mode selection to work around a bad migration.
- Signatures are versioned. Restoring a historical version creates a *new* active version; it does not erase history. Existing `signatur/{Signaturname}/signature.html` paths and `.versions/` snapshots live on the persistent signatures volume.
- Managed Authentik/generic OIDC or LDAPS providers are configured in **Administration → Identity Providers**, with login and profile provider selected **per domain**. Legacy root-level OAuth/OIDC environment configuration is not the supported model. Callback URI is `https://<host>/auth/<provider-id>`.
- Strong non-placeholder secrets, an independently configured local administrator and an explicit host allowlist are required. HTTPS certificate validation must remain enabled.
- The versioned engine endpoint is `GET /api/v1/engine/signatures/{email}`. The old `GET /api/signature/{email}` endpoint remains an Rspamd compatibility alias; do not make new adapters depend on it.
- Signature image URLs require externally reachable anonymous `GET /signature-assets/` even when the portal itself uses SSO. Images are stored in the signature volume; branding overrides are stored in PostgreSQL.
- Concrete schedule windows are stored UTC with a half-open end boundary. Recheck local timezone assumptions, daylight-saving transitions and overlapping priorities.

**Migration warning:** Docker starts the application by running `alembic upgrade head`. Do not assume a database can be downgraded just by checking out an older commit or rebuilding an older image. Preserve your verified pre-upgrade backup; test a fresh-target restore first.

## 3. Candidate upgrade

Use an **isolated disposable copy** of a supported existing
installation for the acceptance drill. Do not copy production credentials or
traffic into the test project. The installed channel determines its update
source; a local `main` checkout must not be manufactured by switching an
existing `beta` checkout. Stable releases use an approved published tag,
its asset digest, its Git revision and the matching GHCR image identity.
Unreleased `dev`/`beta` use pinned authorized Git commits and locally
built images.

```bash
cd /opt/opensigweave
./update.sh --check
./update.sh --prefetch
./update.sh --dry-run
./update.sh
docker compose ps
docker compose exec -T opensigweave alembic current
```

Record before/after evidence without exposing secrets: source/target Git
revision or published release SHA, effective Compose project, active image
digest, PostgreSQL and Alembic revision, enabled Backup Rule and verified
archive identifier (if available), and persistence checks for domains,
signatures and version files, identity providers, administrator access and
backups. During a real rehearsal, record free-space and encrypted restore
evidence. **Do not edit `.env` manually as part of automatic updates; its
secrets and provider configuration must remain unchanged.**

Abort if the checkout is dirty or diverged, a release archive/image hash
cannot be verified, the Docker project or a mount belongs to another
installation, storage checks fail, an enabled backup fails without an
explicit override, or migrations/health fail. **Never** use `docker compose
down --volumes` for an in-place upgrade. Existing `--check`, `--prefetch`,
`--dry-run`, `--beta` and `--skip-start` remain supported.

**Stages and interruption:** The updater persists a private, fsynced journal
as source-switch → migration → migration-snapshot → migration-complete →
restart-verify. A failed/interrupted operation is *not* success. `--skip-start`
leaves the app deliberately stopped and the evidence journal retained.
Only a stage `migration-complete` or `restart-verify` with a pinned
revision, unchanged protected .env fingerprint, stored read-only
pre-migration data integrity evidence, verified target Alembic head and image
can use `./update.sh --resume`. Resume **never reruns Alembic upgrade**.
This command recreates the target application container, repeats health
checks and clears the journal only after success. No resume is offered after
an incomplete/unknown migration, damaged journal, mismatched source/image,
schema or credentials: inspect and follow fresh-target restore instead.

## 4. Post-upgrade checks

Check the **System** tab, local emergency login, managed OIDC/LDAP sign-in and authorization, domain provider mapping, signatures/versions/restore-as-new, group rotation and no-repeat behavior, rules and priority, timezone-specific schedules, branding/logo/favicon persistence and historical editor images. Check a normal user cannot administer the application and the management API key is not confused with the engine key.

Only enable the staged Mailcow/Rspamd, Postfix or Stalwart adapter after its documented end-to-end sender, MIME, failure-policy and DKIM tests pass on the **specific deployment**. Confirm public image GET is accessible from outside the internal network without exposing administrator APIs.

## 5. Failure and recovery

1. Capture the failed Git SHA, `docker compose ps`, migration revision and redacted logs. Disable the signature adapter at the MTA if necessary rather than risking message corruption.
2. A **code-only** rollback may be considered only when it is independently
   proven that neither schema nor persisted data changed. It is not provided
   as a generic automated command; the operator must confirm old source,
   image and target schema compatibility. Otherwise stop and restore.
3. For failed or partially applied migrations, broken data, lost versions
   or persistent incompatibility, restore the **verified full encrypted backup
   into a fresh Compose target** (different project name, directory and
   volumes). The restore CLI intentionally refuses existing target resources.
   Verify database/schema, signature versions/assets, provider settings,
   secrets and roles side by side **before** moving DNS/proxy traffic.
   No verified backup means no guaranteed recovery path: do not claim a
   successful rollback.
4. Keep the original deployment untouched for investigation. Restore instructions and a two-host drill are in [CROSS_HOST_RESTORE_DRILL.md](CROSS_HOST_RESTORE_DRILL.md). A same-host CI restore is not cross-host evidence.
5. Roll back a disposable Mailcow adapter independently using the removal/configuration procedure in [MAILCOW_RSPAMD_INTEGRATION.md](MAILCOW_RSPAMD_INTEGRATION.md), then recheck normal mail delivery and DKIM.

Do not promote to `main` or create a version tag until a maintainer has reviewed the [manual acceptance record](RELEASE_ACCEPTANCE_v2026.11.md) and explicitly authorized it. The [GHCR workflow](RELEASE_PROCESS.md) builds a precompiled image on an existing self-hosted runner after approval; published hosts pull the package and do not build it.
