# Unified host lifecycle candidate (Issue #49, PR #97)

> **Unreleased candidate; not an installation or production acceptance certificate.**
> The published `2026.11-alpha` is a prerelease, **not Stable**. The official
> `beta` source checkout is a deliberately isolated test deployment. No
> automatic `beta` → `main` promotion is performed by these host commands.

## Commands and supported behavior

| Command | Behavior in this candidate |
| --- | --- |
| `./osw.sh install --beta` | Fresh, verified `beta` source checkout only; **mandatory native HTTPS with interactive trusted-proxy and port confirmation**; generates an isolated disposable Compose project; pins `opensigweave-beta:local` and `pull_policy=never` in protected `.env`; verifies live image, schema and health before committing metadata. |
| `./osw.sh install` | If an existing eligible installation is already healthy and has independently verifiable release provenance, records its metadata without modifying the deployment. **Fresh Stable installation is unavailable** until a published approved Stable artifact and immutable image are verified. |
| `./osw.sh update --check` | Read-only check after exact installed release verification. |
| `./osw.sh update --dry-run` | Verified read-only preflight and source comparison. |
| `./osw.sh update --prefetch` | Fetches approved source/release assets without service recreation or schema changes. |
| `./osw.sh update` | Same-channel **managed Beta only**: uses the audited source updater, migration/backup rules and running health gate. After independent verification, atomically updates lifecycle metadata. Eligible post-update image cleanup may be requested separately. |
| `./osw.sh repair` | **Managed Beta only**: verifies the existing image and exact installed source commit, rebuilds that commit **without Docker build cache**, independently checks the new image's revision and release identity, then recreates only the application container. Base image layers may be refreshed; application registry pulls and database migrations are prohibited. The new image ID is committed only after the healthy container is verified. |
| `./osw.sh repair --resume` | Completes only an interrupted repair whose original image and deployment are **already healthy**. No container recreation. |
| `./osw.sh update --resume` | Completes only the outer journal of a Beta update whose legacy updater **already finished** and whose new target is healthy. An incomplete legacy migration journal blocks this operation. |

Source checkouts use `./osw.sh install`, `./osw.sh update` and `./osw.sh repair`.
Replace legacy automation before switching revisions. Keep the original checkout,
image and backup until recovery is verified. Complete any pending legacy update
with its original tools first. The release builder still ships `install.sh` and
`update.sh` at archive root for installed clients. The files in `deploy/legacy/`
are packaging inputs only. `./generate_config.sh` remains at checkout root. A Beta source checkout must remain on the authorized
`beta` branch, and new managed Beta deployments must not share a production
Compose project or persistent volumes. Host administrator privileges are still
necessary to operate Docker; an image runtime OS choice does not modify the
Docker host OS.

## Durable state and recovery

The candidate writes `.opensigweave/lifecycle.json` (0600) with installed
channel, source commit, release version, running image ID, Alembic revision,
Compose project/fingerprint and last successful operation. The surrounding
directory must be private (0700). It intentionally stores no credentials.
An operation that can modify the deployment first creates
`.opensigweave/lifecycle-transaction.json` (0600). If anything fails after
journal creation, **do not remove this journal manually to retry**.

The newer lifecycle journal and the older updater's
`.git/opensigweave-update-state.json` are separate. If the older journal is
present, the unified resume path accepts only a matching Beta update journal
whose stage is `migration-complete` or `restart-verify`. It delegates to the
legacy updater's existing integrity-checked resume, then independently
verifies the live target before closing the outer Engine journal. It does not
resume a Mailcow adapter migration or alter adapter journals.

An Engine update transaction still at `preflight` can be retried only when the
legacy updater journal is absent, source and live deployment still match the
previously recorded Engine metadata, the transaction is for the same Beta
target currently published, and all image, schema, Compose and health checks
pass. The retry retains the original journal and target commit. A stage beyond
`preflight`, a changed target, changed deployment identity or any Engine
updater journal outside the two verified completion stages blocks recovery.
The Engine journal is never removed to make a retry possible.

The Mailcow adapter transaction is a third, independent state: its journal is
under the Mailcow root at `data/conf/.osw-adapter-migration/journal.json`.
Engine lifecycle recovery neither reads nor clears that file. Adapter
recovery must use the adapter's verified code and preserve its quarantine and
credentials.

Neither unified resume path repeats Alembic, performs a source checkout on a
preflight retry, or clears an adapter journal. It does not repair damaged
data. If migration completion is not proven, preserve both Engine journals,
the verified backup, images and any Mailcow quarantine for isolated review.

### Read-only transaction diagnostics

Run these commands in the Engine checkout root. They show only transaction
identity and permission metadata; they do not print `.env`, backup contents,
credential material or journal integrity snapshots.

```bash
sudo stat -c '%n type=%F uid=%u gid=%g mode=%a size=%s' \
  .opensigweave/lifecycle-transaction.json \
  .opensigweave/lifecycle.json \
  .git/opensigweave-update-state.json \
  .git/opensigweave-deployment.lock 2>/dev/null || true
sudo python3 - <<'PY'
import json, os, stat
from pathlib import Path

for name in (".opensigweave/lifecycle-transaction.json",
             ".opensigweave/lifecycle.json",
             ".git/opensigweave-update-state.json"):
    path = Path(name)
    directory_fd = file_fd = None
    try:
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        file_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 65536:
            print(f"{name}: unsafe type/mode/size; leave untouched")
            continue
        with os.fdopen(file_fd, "r", encoding="utf-8") as handle:
            file_fd = None
            data = json.load(handle)
    except FileNotFoundError:
        print(f"{name}: absent")
        continue
    except (OSError, ValueError, UnicodeError):
        print(f"{name}: unreadable or invalid; leave untouched")
        continue
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if directory_fd is not None:
            os.close(directory_fd)
    if name.endswith("lifecycle-transaction.json"):
        fields = ("format", "operation", "stage", "target_channel", "target_commit")
    elif name.endswith("lifecycle.json"):
        fields = ("schema", "channel", "version", "git_commit", "image_id",
                  "database_schema_version", "effective_compose_sha256")
    else:
        fields = ("channel", "stage", "installed", "target")
        backup = data.get("backup") if isinstance(data, dict) else None
        print(f"{name}: backup_status={backup.get('status', 'unknown') if isinstance(backup, dict) else 'unknown'}")
    if isinstance(data, dict):
        print(name + ": " + " ".join(f"{key}={data.get(key, '<absent>')}" for key in fields))
        if name.endswith("lifecycle.json"):
            print(name + f": compose_project_present={bool(data.get('compose_project'))}")
    else:
        print(f"{name}: invalid record shape; leave untouched")
PY
```

To inspect Mailcow adapter state, run `stat` on
`<MAILCOW_ROOT>/data/conf/.osw-adapter-migration/journal.json` and the
quarantine directory on the Mailcow host. Do not `cat`, edit, delete, move or
change permissions on either journal or the quarantine. Their absence does
not prove that an Engine transaction completed, and their presence does not
authorize clearing an Engine journal.

### Supported resume procedure

After the exact Engine updater code has passed CI and is available on the
approved Beta channel, use `./osw.sh update --resume` with no channel or
deployment flags. It resumes only a healthy, verified target, a legacy Engine
updater state with proven migration completion, or an untouched outer
preflight as described above. For any other stage, do not run
`./osw.sh update --beta`, `./osw.sh repair`, or lower-level migration
commands. Preserve the journal and quarantine and follow the installed
backup/runbook escalation process.

### Manual escalation cases

Do **not** retry by deleting a journal when the installed image changed, the
schema doesn't match the verified target, the legacy updater journal remains,
the selected Compose project has changed or the deployment is unhealthy.
Preserve logs without secrets, the protected metadata, a verified backup and
the previously approved source/image identities for isolated recovery.

**Not implemented/approved yet:** fresh Stable install/update, reversible
Stable ↔ Beta schema/filesystem transitions, live installation acceptance,
automatic recovery from failed migrations, and unattended recovery on a
different Docker host. An unchanged Git commit alone is not image or
database integrity proof. The CI and issue status must be reviewed before
deploying this candidate.

**Repair and interrupted rebuilds:** A normal Beta repair rebuilds the exact installed source commit with `docker compose build --no-cache --pull`. The build can refresh the Dockerfile's base image layers, but cannot select another OSW source revision. If interrupted after the mutable local tag has been replaced, the stored old image identity may no longer match; in that case `repair --resume` intentionally refuses recovery. Do not delete the journal or retry blindly: preserve both image IDs and perform a reviewed, isolated recovery. An unverified rebuilding operation must never be treated as a successful version update.


## Optional cleanup of the previous image

For a successful **same-channel** Beta update or Beta repair, the CLI may
offer the English question `Want to delete old images? [y/N]` after
committing the new running image identity. A non-interactive invocation and
an empty/negative answer retain old images. Explicitly authorize unattended
cleanup with `./osw.sh update --cleanup-old-image` or
`./osw.sh repair --cleanup-old-image`. This cleanup option is rejected for
read-only update checks, prefetch and interrupted-operation resume.

Only the immediately previous **immutable image ID** is considered.
Cleanup skips different release channels, identical images, different
Compose projects, changed filesystem layouts or Alembic revisions, and any
unavailable old Git commit. The previous image must still carry the recorded
OSW Beta revision/release identity, have **no retained repository tags or
registry digests**, and be unused by **all** Docker containers, including
stopped containers from unrelated Compose projects. A second reference
check precedes a single, non-forced `docker image rm <exact-old-id>`.
No `prune`, force removal, volumes, base images, or foreign images are
touched. Any uncertainty or Docker error retains the image without
invalidating the successful operation.

Cleanup removes the local quick-recovery image. It is intentionally blocked
when database schema or persistent filesystem layout changed because
recovery compatibility has not been independently established. Stable
image cleanup stays disabled until digest-verified published release
recovery has been implemented and exercised. The mere presence of a Git
object is not proof of safe schema downgrades.

**Native HTTPS default for the unified Beta installer:** A fresh `./osw.sh install --beta` passes `--native-https` to the existing installer, generates the persistent TLS volume, and requires an interactive console before writing a recovery journal. The existing installer then requests explicit HTTP/HTTPS port confirmation under that protected transaction, before creating configuration or starting containers; cancelling leaves a recovery blocker for review. There is no `--proxy-mode` on new installations. An unattended invocation without a TTY refuses to choose exposed HTTPS ports silently; this is not a fallback to insecure HTTP. The installer asks which immediate proxy IPs/CIDRs should be trusted (blank means none), validates them, and persists `TRUSTED_PROXY_CIDRS`. Existing installations are adopted without changing their TLS mode; any migration from an old proxy deployment requires separately reviewed backups and TLS cutover. Fresh Stable installation still requires an eligible published Stable release and compatible verified installer assets.

**Trusted proxies:** The existing `config_manager.create_values` wizard asks `Trusted proxy IPs/CIDRs (comma-separated)` before bind and port selection. The entered addresses are validated, normalized, and stored as `TRUSTED_PROXY_CIDRS` in protected `.env`. Do not enter `0.0.0.0/0`, `::/0`, DNS names or the proxy's URL. Even when requests pass through a trusted proxy, the OpenSigWeave portal remains HTTPS-only.

## Issue #49 acceptance status

On 18 December 2026 the GitHub Releases API returned only the prerelease
`2026.11-alpha`, with no installer assets. No approved Stable image and
matching bundle could be selected. Stable install, update, repair and image
cleanup remain gated. Cross-channel updates are explicitly refused. A PR
checkout also cannot satisfy the protected Beta branch and exact revision
checks required for a live managed Beta installation.

**Acceptance blocker:** no approved Stable release exists yet. The Releases API
contains only `2026.11-alpha`, with no installer asset, and there is no approved
Stable application image with independently verified immutable registry
manifest digest. Do not simulate a successful Stable test or treat the Alpha
image as Stable. Stable install, update, repair, and cross-channel migration
must remain fail-closed until these real artifacts are published and verified.

After publication, use those approved artifacts in an isolated deployment and
run Stable → Beta → Stable → Beta with persistent records and files. At each
transition compare the release digest, source, running image ID, database
revision and data checksums. Interrupt migration and cutover, inspect the
journal, resume only verified states and restore the encrypted backup on a
clean host. Check that repair keeps the installed version and that optional
cleanup retains shared, active and other-channel images. A fresh install or
a fixture test cannot establish this result.
