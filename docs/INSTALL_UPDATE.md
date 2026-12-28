> **Release-2 development only:** A new interactive installer can use native HTTPS with a

> **Release-2 source/CI versus real evidence (Prompt 21, 2026-12-05):** [consolidated verified status and unresolved P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered acceptance matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). Historical alpha observations, unit tests and disposable Docker do **not** certify complete Release-2 Mailcow operation or production use.

> persistent certificate and validated HTTP/HTTPS port choices. The released
> alpha remains on its documented external-proxy path. Existing installations
> are never silently migrated. See [native HTTPS](NATIVE_HTTPS.md) for all port,
> trust, backup, rollback and migration requirements.\n\n# Installation, configuration and safe channel-bound updates

> **Managed source checkouts with osw.sh** use [the unified lifecycle](UNIFIED_LIFECYCLE.md).
> Use `./osw.sh install --beta` on approved Beta, `./osw.sh update` for the
> recorded channel and `./osw.sh repair` for the installed revision.
> Stable deployment and channel changes remain blocked. Separate install.sh
> and update.sh examples below apply only to older releases or bundles that ship them.


> Published alpha installations use a manually approved `main` version tag and pull a prebuilt GitHub Container Registry image. `dev`/`beta` remain source-testing channels; this does not certify production use.

### Release-2 native HTTPS / existing proxy modes

A **fresh, interactive, isolated** Release-2 source installation always selects **native HTTPS**; `./osw.sh install --beta` and the legacy `./install.sh` both require interactive port confirmation. The installer checks read-only host listeners and Docker published TCP ports, proposes 80/8080… and 443/8443…, validates both chosen ports and requires explicit confirmation before creating the protected configuration. Inside the same non-root app container, HTTP redirect uses port 8085 and TLS uses 8443; certificate/key live in the new persistent `opensigweave-tls` volume. No extra container or host daemon is required.

The installer asks for **trusted proxy IPs/CIDRs** (blank for none) and stores the validated list in `TRUSTED_PROXY_CIDRS`. External proxies must connect using HTTPS. There is no fresh-install `--proxy-mode`; existing `.env` reverse-proxy installations are never automatically converted by running the installer. Preserve legacy `APP_PORT` and `APP_BIND_ADDRESS` until a separately reviewed migration. `docker compose config --quiet` is read-only. **Do not** manually populate new native variables from comments in `deploy/.env.example` on an existing live instance. Public alpha images do not contain this Release-2 feature. See [NATIVE_HTTPS.md](NATIVE_HTTPS.md). HTTPS portal certificates are unrelated to future adapter mTLS identities. Self-signed trust and certificate renewal are explicit operator tasks.

**Proposed app-container runtime change (Issue #79; not released):** A new OSW application image may use openSUSE Tumbleweed while the **Docker host remains Debian or Ubuntu**. Do not install `zypper` on hosts or convert Mailcow host scripts. Image updates must use the existing managed updater, preserve `.env` and named volumes, and pass an isolated old-image-to-new-image upgrade/recovery drill first. Until that acceptance is recorded, install/update commands here continue to refer to the current approved release. See [migration checklist](TUMBLEWEED_RUNTIME_MIGRATION.md).

## Host requirements

Linux x86_64/aarch64, Docker Engine >= 24, Docker Compose v2 >= 2.20,
Python 3, Docker daemon access, at least 2 GiB RAM and 6 GiB free space.
Git is required **only for source-checkout installations** (development, beta,
or older main installations). A verified, published **minimal main release
bundle** can run and update without Git. The scripts do not install Docker,
modify the firewall or create remote accounts. Source installations must
remain clean, non-shallow checkouts of the approved Git origin.

For the minimal package format, authenticated download and release-asset
verification, see [Minimal main release installation](MINIMAL_RELEASE_INSTALL.md).

## First installation: no manual key creation

When the matching installation asset has been attached to an approved GitHub
Release, prefer the verified minimal package instructions in
[MINIMAL_RELEASE_INSTALL.md](MINIMAL_RELEASE_INSTALL.md). **Older releases do
not necessarily have such an asset**; the Git-based instructions below remain
supported for those releases and for source-based development.


**Terminal block 1:**

```bash
git clone --branch main https://github.com/VeiglbergTech/OpenSigWeave.git && cd OpenSigWeave && ./install.sh
```

The installer asks for hostname, allowed hosts, trusted reverse proxies and
bind address. It creates independent database, engine and application secrets.
The main checkout is aligned to the **latest published main release Git tag**
before the first database deployment. The exact GHCR version is pinned in the
protected local `.env` and its embedded revision is compared to Git.

Fresh installations default to **browser administrator setup**. On the host,
read the one-time token in `.admin-setup-token` (file permissions `0600`).
Use `https://<hostname>/setup` via a restricted HTTPS reverse proxy;
enter the code, administrator email and a strong password. Both the setup
page and setup submission are refused over HTTP, including if the token is
valid. The code only works while no web administrator exists. Remove the
token file after setup. Never
publish the token, store it in version control or expose the management port
without protection.

After login open **Admin → System → Mail Server**, save the HTTPS engine URL,
and copy the two release-pinned Mailcow-host terminal blocks. Run them from
the Mailcow Compose checkout directory. The first validates the Git release
and all six downloaded file hashes, then securely prompts for ENGINE_API_KEY and performs a read-only authenticated
policy validation. It reviews a hash-only diff and requires explicit
interactive PREPARE confirmation. The second synchronizes the trusted policy,
runs rspamadm configtest, activates Rspamd and enables a five-minute root
systemd sync timer.
No additional permanent container or public Rspamd controller is required.
The normal first-installation flow now uses two additional Mailcow-host blocks,
within the four-block installation target. Releases lacking OSW_RELEASE_TAG and
OSW_RELEASE_SHA metadata do **not** produce unverifiable installation commands.
See [Mailcow integration](MAILCOW_RSPAMD_INTEGRATION.md).
Only a real authenticated SMTP test and examination of the received message
can verify signature insertion, MIME integrity and DKIM.

Existing installations retain their local .env administrator login and
secrets. The legacy `--admin-email` or `--generate-admin-password`
installer options remain available if a console-provisioned account is
specifically required. Default CLI password provisioning is deprecated.

Installation does not install Docker, create DNS records, change the firewall,
configure HTTPS, or automatically edit a remote mail server. For other mail
servers see [adapter documentation](ADAPTERS.md).

**Security:** by default `APP_BIND_ADDRESS=127.0.0.1` binds to the
**local loopback interface only**. **Do not publicly expose the management
port.** For a same-host HTTPS reverse proxy, retain this default. If your proxy
runs on a separate host, binding to a specific private-interface IP is
safer than binding to every interface; also limit the port to the proxy IP. `TRUSTED_PROXY_CIDRS` controls which immediate peers Uvicorn
trusts for forwarded headers; it does **not** change the listening address,
open a firewall, or authorize arbitrary `Host` headers. The allowed hostname
list is enforced by the application. TLS must terminate at a trusted reverse
proxy; do not expose plaintext management endpoints to the internet.
Both `./install.sh` and `./generate_config.sh` ask for the bind address
**interactively during first-time configuration**, with `127.0.0.1` as the
default. Neither script accepts a `--bind-address` option. Noninteractive
installation retains the loopback default. An existing `.env` is never silently
overwritten: change `APP_BIND_ADDRESS` in the protected file
deliberately, then recreate the affected application container for the new
port binding to take effect. Existing proxy/host allowlists are preserved
during reinstall and update.

## Existing deployments and configuration

```bash
./generate_config.sh          # first creation, or safe idempotent migration
./generate_config.sh --check  # read-only validation
./generate_config.sh --preview
./generate_config.sh --migrate
./install.sh                  # resume partial deployment or report healthy
```

Repeated execution preserves working passwords, scrypt hashes, URLs,
identity-provider credentials, and existing configuration values. Missing
safe defaults and `BACKUP_LOCATIONS_KEY` are appended atomically with mode
0600; **no key is rotated**. Missing existing PostgreSQL or essential
application secrets are not invented, because a replacement might make
existing databases or encrypted credentials unusable. Restore missing original
credentials from secure records. Never commit `.env` to Git.

## Backup behavior: entirely optional

The update manager queries **enabled Backup Rules** through the running
application container. The following behavior applies:

| Situation | Update behavior |
| --- | --- |
| No enabled Backup Rules | Continue normally; no backup warning or failure |
| Enabled usable rule | Create encrypted, complete application backup using that rule's Local/SMB location; re-read, decrypt, verify manifest and run `pg_restore --list` against the extracted DB dump |
| Enabled rule, but disabled/missing destination or invalid configuration | Treat as a failed configured backup, not an absent backup |
| Backup, transfer or verification failure | Stop before source changes; ask `Backup failed. Continue updating without a backup? [y/N]` |
| Answer `y` | Proceed, journal `failed_and_overridden` and display that no verified recovery point exists |
| Answer `N`, empty, Ctrl+C, EOF or unattended run without override | Abort with exit code 7; do not change the checkout, services or data |
| Unattended explicit override | Only `./update.sh --yes --continue-without-backup` permits continuing after failure |

Configured preference: `PREUPDATE_BACKUP_RULE_ID` in the application's
protected `.env` selects one **enabled** rule by ID. Without it, select the
first usable enabled rule sorted by case-insensitive rule name and then
stable ID. Unusable enabled rules are skipped only when another usable rule
exists; if none is usable, the configured backup fails and requires explicit
administrator approval before updating. A preferred rule that is missing,
disabled or invalid fails closed rather than falling back silently. Existing schedules, retention and locations are not
changed; the pre-update run is recorded in regular Backup History.

**Lazy age generation:** When a real backup is requested and no legacy age
environment values are provided, the container generates a new age identity
using `age-keygen` once, writes it as mode 0600 beneath the persistent
`/app/backups/.recovery/` directory (0700), and derives its public
recipient. No secret is displayed or committed. Export the recovery private
key to a separate protected destination after your first backup:

```bash
mkdir -m 700 -p /media/offline/opensigweave-recovery
./scripts/export_backup_key.sh /media/offline/opensigweave-recovery/age-identity.txt
```

The target file must not exist. Keep the key on different storage, outside
the OpenSigWeave deployment; losing the volume and the only recovery identity
makes saved ciphertext unusable. The protected `.env`, exact source/Compose
configuration and encrypted backup archive also need separate disaster-
recovery escrow. Existing explicit `BACKUP_AGE_RECIPIENT` with exactly one
`BACKUP_AGE_IDENTITY` or `BACKUP_AGE_IDENTITY_FILE` remains supported;
incomplete legacy configuration fails instead of generating a mismatched key.

## Updates — one terminal block

### Verified updater bootstrap

On a current `osw.sh` installation, the lifecycle command identifies the
source channel and stages its updater toolchain before it evaluates deployment
or migration gates; persisted deployment provenance is checked immediately
after bootstrap. Beta source is taken from the exact
approved `origin/beta` commit and each file is checked against its Git blob.
Stable uses the latest published Stable bundle only after its GitHub asset
digest and release revision have been verified. The updater, its lifecycle
helpers and its direct dependencies are staged together under the private
`.opensigweave/updater-toolchains/` directory. They run from that verified
staging directory; the installed Git HEAD, Stable bundle manifest, Compose
files, `.env`, credentials and persistent application data are left in place
until the ordinary update transaction begins. The process-level deployment
lock covers both bootstrap and the delegated updater. An environment marker
prevents a bootstrap restart loop, and an interrupted or tampered stage blocks
the operation rather than running partial code.

An older Beta `osw.sh` cannot reach code that it does not contain. For that
case, bootstrap once from the already approved Beta history. This does not
switch branches or change Git HEAD. Run it from the installation directory;
it refuses a dirty checkout, an unapproved origin or a Beta history that does
not contain the installed commit. It stages the verified updater and continues
directly into the requested update:

```bash
set -eu
set -o pipefail
cd /opt/OpenSigWeave
origin=$(git remote get-url origin)
case "$origin" in \
  https://github.com/VeiglbergTech/OpenSigWeave.git|https://github.com/VeiglbergTech/OpenSigWeave|git@github.com:VeiglbergTech/OpenSigWeave.git|ssh://git@github.com/VeiglbergTech/OpenSigWeave.git) ;; \
  *) echo "Unapproved Git origin" >&2; exit 1 ;; \
esac
test "$(git symbolic-ref --quiet --short HEAD)" = beta || { echo "Bootstrap requires the installed Beta branch" >&2; exit 1; }
test -z "$(git status --porcelain --untracked-files=no)" || { echo "Tracked changes must be reviewed first" >&2; exit 1; }
test "$(git rev-parse --is-shallow-repository)" != true || { echo "Shallow checkouts cannot prove release ancestry" >&2; exit 1; }
git fetch --no-tags origin refs/heads/beta:refs/remotes/origin/beta
target=$(git rev-parse refs/remotes/origin/beta)
git merge-base --is-ancestor HEAD "$target" || { echo "Installed commit is not in approved Beta history" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git archive "$target" scripts | tar -x -C "$tmp"
PYTHONPATH="$tmp${PYTHONPATH:+:$PYTHONPATH}" \
  python3 "$tmp/scripts/updater_bootstrap.py" --root "$PWD" --channel beta \
  --run-update update --beta
```

The bootstrap repeats the origin, ancestry, exact-commit and per-file checks
under the installation lock before activating staged code. If ancestry cannot
be proved, stop for review; do not switch branches or use a manual checkout to
force the bootstrap. Older Stable bundles already use the published GitHub
asset digest path in their existing `update.sh`; run that verified updater
once to install the bundle's allowlisted updater files before deployment
migrations:

```bash
./update.sh
```

From then on, use `./osw.sh update`. No Git branch bootstrap applies to
Git-free Stable installations.

**Stable/main release channel:**

```bash
./update.sh
```

**Verified minimal package installations** select only published stable
releases, never alpha/beta tags, and require a matching installer archive and
version-specific GHCR image. See [the prepared Git-free procedure](MINIMAL_RELEASE_INSTALL.md);
no such installer asset is published yet. **Legacy Git-based main checkouts**
retain their existing published-release selection behavior, which may include
an alpha/beta prerelease when there is no newer stable release. Both paths
verify the exact source/image revision before changes, preserve local
credentials and never automatically remove persistent volumes.

**Latest beta development channel:**

```bash
./update.sh --beta
```

This fetches the latest beta **commit**, checks out the existing or new
`beta` branch without rewriting divergent history and builds the source
locally using the Compose build overlay. The `main` release is never built
locally.

When the beta commit is unchanged, the updater verifies both the Git-revision
label on the local image and whether the running container uses that exact
image. If all checks pass, `--beta` exits without creating another backup,
building or restarting. Older unlabeled images are rebuilt once.

The Compose overlay uses `pull_policy: never` to prevent Alembic's one-off
containers from rebuilding the image after the explicit update build. Alembic
current/head output is parsed by revision, not by the first token of potentially
mixed BuildKit output. Parsing failures stop the upgrade rather than reporting
a false successful migration.

### One-time transition from a legacy alpha updater

An older `update.sh` may not recognize `--beta`. Bootstrap once using
the authorized remote Git branch, then run the new updater for the full
rebuild and migration. Only fast-forward existing local history; never discard
local changes or use `docker compose down -v`.

~~~bash
cd /opt/OpenSigWeave
git fetch origin beta
git switch beta
git merge --ff-only origin/beta
./update.sh --beta
~~~

`git switch beta` normally creates a local tracking branch automatically
when only `origin/beta` exists. If it does not, use
`git switch --track -c beta origin/beta` instead.

The updater **must rebuild beta even when Git already matches origin/beta**,
because the running app container may still use the old alpha image. The
preflight, backup decision, migrations and health checks must still run.

Optional diagnostic flags remain `--check`, `--dry-run`, `--prefetch`
and `--version`; `--yes` supports noninteractive execution. A
`--dry-run` with unavailable/unverified Git target now fails closed and
asks for `--prefetch`, rather than treating an unknown diff as successful.
A Git-based `main --prefetch` fetches the exact published release tag
and checks its ancestry on the approved `main`, rather than accidentally
using an independently advancing branch HEAD. The ordinary
update no longer requires separately copying an `--approve-breaking`
command. Critical files are still highlighted; migrations, data-volume,
backup-selection and post-start checks remain mandatory.

**Limits of "always works":** Updates must be idempotent on a healthy,
compatible, clean checkout. They must **not** falsely succeed after network
outages, failed image validation, diverged Git histories, interrupted
migrations or missing privileges. For safety they stop without automatic
history rewrites or schema rollback, and explain required recovery. Do not
silently downgrade a newer beta schema to an older main release.

Before a source switch, the updater checks the actual Docker daemon's
storage location (minimum 6 GiB free), the effective Compose project,
container project labels and the matching named PostgreSQL, IDP, signature
and backup volumes. A foreign project or inaccessible Docker storage
fails **before** the update modifies data. Run the updater on the Docker
host; remote Docker contexts without accessible volume storage are not
a supported in-place upgrade path.

After the backup decision, the updater writes a protected 0600 journal under
`.git/opensigweave-update-state.json` (or
`.opensigweave/opensigweave-update-state.json` for Git-free packages) with
structured `backup.status`:
`not_configured`, `verified`, or `failed_and_overridden`. Successful
records include Backup Rule, Location, run ID and stored archive filename.
No imaginary backup path is printed. Only then does it fast-forward the
source, migrate safe `.env` settings, validate Compose, **use the pre-pulled GHCR image on `main` (no Docker build)**,
stop the application for a one-off Alembic migration, restart it and perform
health checks. Named volumes are never removed.

On an interrupted image update, migration or restart, the journal remains and
blocks further update checks until the operator reconciles actual state.
The journal is atomically updated, flushed and synced with its parent
directory; a SIGTERM or power interruption cannot be treated as a successful
migration. A malformed, symlinked, unexpectedly permissive or oversized
journal is refused. Migration completion records only SHA-256 of the
protected .env and pre-migration *aggregate* row integrity evidence, not
administrator credentials, provider secrets or signature HTML.

A narrowly scoped continuation is available after **verified** migration
completion (or an interrupted target restart):

```bash
./update.sh --resume
```

This does not repeat Alembic migrations or do code rollback. It validates
the pinned target commit/image, unchanged protected .env, source/channel,
database Alembic head and persisted data evidence, then starts the verified
target container and checks readiness. Only a successful result clears the
journal. `--skip-start` intentionally leaves the app stopped **with**
its recovery journal, for an explicit later `--resume`. Unknown
`source-switch`, `migration` or `migration-snapshot` states cannot
automatically resume or roll back. `--resume` is never valid as a
replacement for an interrupted/failed database migration.

**A failed migration never initiates a code-only or database rollback.**
Without a verified backup, no automatic restoration point exists. Even with
a verified application-profile backup, recovery needs a **fresh isolated
target**, the original encrypted archive, identity, source, protected
configuration and manual database/file restore as described in
[BACKUP_RULE_MANAGEMENT.md](BACKUP_RULE_MANAGEMENT.md).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success or no update |
| 2 | Parser/configuration error |
| 3 | Subprocess failure |
| 4 | Unsupported host/Git/configuration or cancelled operation |
| 5 | Concurrent installation/update |
| 6 | Unhealthy runtime, volume or database schema |
| 7 | Configured backup failed and wasn't explicitly overridden |
| 8 | Interrupted/failed migration or startup; manual recovery required |

## Acceptance and limitations

```bash
bash -n osw.sh generate_config.sh scripts/export_backup_key.sh
python3 -m unittest discover -s tests -p test_deployment_manager.py -v
python3 -m unittest discover -s tests -p test_backup_preupdate.py -v
python3 -m unittest discover -s tests -p test_backup_engine.py -v
docker compose config --quiet
```

The in-container backup **does not capture Docker images or the host `.env`**;
it stores PostgreSQL, signatures and identity-provider configuration only.
Manifest checks, ciphertext readback and `pg_restore --list` validate
artifact structure, but are **not proof** of a full cross-host production
restore. Real SMB/NAS failure testing, cold restore and live mail-server
integration remain separate release acceptance steps. `dev` is development,
`beta` is tested code and `main` is manually approved. The [self-hosted GHCR publishing workflow](RELEASE_PROCESS.md) runs only after a valid explicitly approved version tag is pushed on main; no additional Git branches are introduced.
