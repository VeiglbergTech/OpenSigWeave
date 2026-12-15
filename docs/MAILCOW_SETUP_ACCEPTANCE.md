# Mailcow setup and WAL-TEST-01 acceptance

> The independent release/publication steps below are historical during PR #57's
> [Engine-owned distribution transition](ADAPTER_DISTRIBUTION_TRANSITION.md).
> Do not run those steps. The new lifecycle needs a revised live runbook;
> the existing mailflow and security acceptance requirements remain mandatory.

**Live results pending.** Use disposable accounts, an isolated mail route and
a controlled external recipient. Record UTC times, Git SHAs, run IDs and
sanitized results. Keep credentials, raw messages, addresses and local logs
out of GitHub. Stop on any unexpected state. Never change branch protections.

## Reproduction on dev e06945a

| Check | Observation and impact | Repair |
|---|---|---|
| Save Mailcow with an HTTPS origin and `/opt/mailcow-dockerized/` | HTTP 422 on `bootstrap.root`. The same path without the last slash worked. | Normalize the trailing slash. Retain the absolute-path and traversal checks. |
| Also submit `http://rspamd:11334` with monitoring off | The hidden controller still failed private literal IP validation. The portal discarded both error locations and FastAPI echoed raw input. | Keep SSRF checks, show rejected controls and safe messages, preserve edits. |
| Compare the UI string with WAL | This revision used "Invalid settings". The exact message "Invalid configuration" and the original WAL payload could not be established. | Record the status, error codes, field names and reference only on the next live attempt. |
| Save during cold discovery | The previous PUT waited for GitHub after commit. JSON handlers reclassified transport failures as invalid metadata. | Use cached evidence on PUT and a separate GET. Preserve network errors and refresh expired evidence. |
| Inspect the beta source build overlay and PR #55 resolver | The image lacked both required build arguments. An unversioned build cannot select a channel. An incomplete legacy pin set could discard the host root. | Pass the beta identity on install and update. Read host preferences independently of obsolete pins. |
| Check published assets and trust | At inspection only 2026.11-alpha was listed, no adapter tag or assets. Only ghcr-release appeared in the environment list. Variable inventory was unavailable. | Require reviewed public material and matching signing pin. No test key ships. |
| Run signed 0.9.0 → 0.10.0 in the disposable host | Installation completed without an immediate report. Activation on update rejected its own journal above 1 MiB. Checkpoints recursively embedded older backups. | Report after the verified receipt. Keep one previous release, preserve the complete transaction journal and bound aggregate sizes separately. |

Existing 0027/0028 JSON columns need no schema change. Settings reads ignore
obsolete channel, version, confirmation and pins. A successful save persists
cleaned host preferences. Invalid stored URLs are hidden for review. A change
to the endpoint, root or server invalidates the old host binding. A stale
report proves neither absence nor a working installation. A conflict requires
manual review before using the reset checkbox. A signed local receipt, a
host self-report, a successful policy fetch and SMTP evidence are distinct.

## Acceptance order

1. Preserve a verified restorable Engine and Mailcow backup and capture the
   current configuration, host status and file ownership privately. Verify the
   intended Compose project. Never test a destructive lifecycle on a production
   host. Use the existing beta checkout on WAL-TEST-01 only after protected
   promotion. Before that, use the isolated CI rehearsal for this draft.
2. Run `./update.sh --version`, `./update.sh --beta --dry-run` and
   `./update.sh --beta`. Review critical paths and backup gates. Do not bypass
   them. An older updater can perform the first build without the new tag.
   Run the updated `./update.sh --beta` again if the identity check below fails.
   For a fresh, separate beta rehearsal use `./install.sh --channel beta --disposable-rehearsal`.
3. From the Engine checkout, verify the running image using the same Compose
   files/project as the installation. Include the native HTTPS overlay if used.

```bash
set -euo pipefail
test "$(git branch --show-current)" = beta
docker compose -f compose.yaml -f compose.build.yaml exec -T opensigweave \
  python - "$(git rev-parse HEAD)" <<'PY'
import sys
from core.adapter_release_selection import engine_identity, resolve_release
from scripts.adapter_publisher import bundled_publisher
from scripts.deploy_common import BETA_ENGINE_TAG
if engine_identity() != (BETA_ENGINE_TAG, sys.argv[1], "beta"):
    sys.exit("Wrong running beta identity")
bundled_publisher()
s = resolve_release()
print(s.status, s.engine_version, s.channel, s.version, s.compatibility_scope)
if not s.verified:
    sys.exit("Distribution pending or blocked. Repeat after protected publication.")
PY
```

4. Independently of publication, log in at `/admin/system`. Compare the migrated
   HTTPS endpoint, root, Failure Policy and monitoring preferences. Save a path
   with a trailing slash. Reload and verify persisted settings. Test a bad path
   and HTTP Engine address together. Expect two highlighted errors and no
   loss of edits. Correct and save. Test a second time during a controlled
   discovery outage. A verified cached selection may last up to five minutes.
5. The first signed release needs prior real acceptance of the exact source
   under the existing protected release procedure. On an isolated pre-release
   clone use the independently verified pinned-source manager procedure in
   [the manager checkpoint](ADAPTER_MANAGER_CHECKPOINT.md). Never replace an
   existing signed host with an unsigned source or claim this establishes
   production distribution. Complete the matrix below on that source before
   signing. Repeat with the official artifacts after publication. If the
   protected branch, signer or evidence is unavailable, record the remaining
   gates as blocked.
6. On the signed path verify the latest compatible version, beta channel and
   Engine-only scope before any report. Copy to a trusted Mailcow terminal.
   Inspect the exact multiline command, root and HTTPS origin. Confirm the
   trust and install prompts, entering the Engine key only at masked input.
   The exact local profile must match. A mismatch must stop before activation.
   Keep the signed downloader intact. Never pipe unchecked network bytes to a shell.

## Host verification

On the isolated Mailcow host set `MAILCOW` to its absolute Compose directory
and `OSW` to a trusted checkout of the tested revision. Use the actual Failure
Policy. Run the following after install, repeat invocation and update.

```bash
set -euo pipefail
cd "$MAILCOW"
sudo osw-adapter status --json
sudo osw-adapter verify --json
sudo systemctl is-enabled opensigweave-mailcow-policy.timer
sudo systemctl is-active opensigweave-mailcow-policy.timer
sudo systemctl start opensigweave-mailcow-policy.service
sudo docker compose exec -T rspamd-mailcow rspamadm configtest
sudo python3 "$OSW/scripts/check_mailcow_modules.py" --mailcow-dir "$MAILCOW" --policy enabled --json
sudo osw-adapter check --report-status --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
if not (r.get("integrity")=="verified" and r.get("host_report_sent") and
        r.get("publisher_signature_verified") and r.get("installed_release_identity_verified")):
    sys.exit("Host verification incomplete")
print(r["installed_adapter_version"],r["candidate_version"],r["update_available"])'
```

Verify central storage under `data/conf/osw-adapter`, read-only mounts, no
private material in Git and no unrelated Compose or Rspamd changes. Existing
global layouts remain managed in place. For unmanaged adoption verify the
original endpoint, key and failure policy before authorizing adoption. Clear
the migration option after use. Mixed layouts, unexpected links and modified
files require reconciliation. Do not move or merge trust stores by hand.

Check immediate and subsequent five-minute reports in Advanced Diagnostics.
Compare Engine receipt and host observation times and the local policy digest.
Repeat after separate Engine and adapter service restarts. Confirm stale status
after more than 15 minutes without reports, then fresh status after recovery.
Publish a newer approved compatible version through the protected process,
refresh and repeat the same command flow. Confirm repeated application causes
no unnecessary recreation. Exercise interrupted recovery and rollback on a
snapshot clone. Never lower the accepted version floor. After a successful
rollback the installed receipt may be unknown. On the disposable clone only,
test `sudo osw-adapter uninstall --all`, inspect removal and preservation of
unrelated configuration, reset the reviewed old binding and reinstall.

## Mail flow matrix

Use unique test markers and compare received raw source with sent fixtures.
Keep each case pending until independently observed.

| Case | Expected evidence |
|---|---|
| New SOGo plain text and HTML, multipart alternative | One intended signature in each eligible body, valid charset and transfer encoding |
| Reply and forward, including nested quotes | Correct placement before quoted material, no new duplicate on repeated processing |
| Related CID images, mixed attachments and non-ASCII names | References resolve and decoded original attachment SHA-256 values match |
| Rotation across multiple messages | Selected signatures follow the configured policy, one insertion per eligible body |
| Signed or encrypted content | Protected MIME content remains intact |
| Required and optional domains, normal service | Correct policy for each domain and final recipient DKIM pass after injection |
| Engine unavailable with Failure Policy enabled | Required and uncertain policies return temporary 4xx at DATA end. Confirmed optional domain can deliver unsigned. No false success or duplicate delivery |
| Engine restored | Successful policy sync, new host report, successful retry, signature once and recipient DKIM pass |

In a maintenance window on the isolated stack, stop only the Engine service,
then restart it even if a probe fails. Separately from SOGo, run this SMTP
probe with controlled addresses. Set `EXPECT` to `temporary-reject` for the
required-domain outage and `accepted` for normal delivery and the confirmed
optional domain. Inspect the recipient and Postfix queue independently.

```bash
python3 scripts/probe_mailcow_submission.py --confirm-isolated-test \
  --host "$SMTP_HOST" --port 587 --tls starttls --username "$TEST_LOGIN" \
  --sender "$TEST_SENDER" --recipient "$TEST_RECIPIENT" --expect "$EXPECT"
```

Archive sanitized evidence separately for each exact host profile and revision.
Use [the release procedure](ADAPTER_RELEASE_PROCESS.md) for the operator receipt,
review, immutable tag and protected dispatch. No synthetic result may populate
a live check.
