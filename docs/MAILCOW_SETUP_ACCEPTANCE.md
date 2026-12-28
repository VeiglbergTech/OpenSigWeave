# PR #57 — OSW-TEST-01 Mailcow acceptance runbook

**NO-GO for production. No live result recorded.** This runbook is for the
maintainer of the isolated OSW-TEST-01 lab, with an independently restorable
Mailcow/Engine snapshot, disposable accounts/domains and controlled recipients.
The earlier signed-package procedure is [archived](https://github.com/VeiglbergTech/OpenSigWeave/blob/d3815496b4c669097fbf81bb1d25930d5c769bd3/docs/MAILCOW_SETUP_ACCEPTANCE.md).
No merge, beta promotion, tag, independent release, publisher key or new
resident service is needed. Stop on any unexpected state. Never run these
destructive tests against live production mail.

## A. Test the reviewed beta source before beta → main

Live Mailcow acceptance is required before Stable promotion (beta → main) and before closing Issue #66. It is not required before merging into `dev` or normal exact-CI-gated promotion from `dev` to `beta`. Prefer the normal verified beta installation/update workflow. Record and verify the exact deployed beta SHA, image identity, manifest and CI evidence. Alternatively, build the exact reviewed PR source using the following optional isolated procedure; do not substitute a moving ref for the reviewed SHA.

```bash
set -euo pipefail
umask 077
read -r -p "Reviewed PR #57 SHA (40 lowercase hex): " SHA
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]]
LAB="$(mktemp -d "$HOME/osw-pr57-acceptance.XXXXXXXX")"
git clone --no-checkout https://github.com/VeiglbergTech/OpenSigWeave.git "$LAB/src"
cd "$LAB/src"
git fetch origin refs/pull/57/head
test "$(git rev-parse FETCH_HEAD)" = "$SHA"
git checkout --detach "$SHA"
test "$(git rev-parse HEAD)" = "$SHA"
test -z "$(git status --porcelain --untracked-files=all)"
IMAGE="opensigweave-pr57-acceptance:$SHA"
docker build --build-arg OSW_RELEASE_TAG=2026.12-beta \
  --build-arg OSW_RELEASE_SHA="$SHA" \
  --label "org.opencontainers.image.revision=$SHA" \
  -t "$IMAGE" .
docker image inspect "$IMAGE" --format '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}'
```

A valid versioned beta identity makes the frozen root-owned manifest eligible by default. No extra acceptance switch is needed. Stable remains blocked, and runtime environment overrides cannot turn it into an eligible image. Beta eligibility is not production approval.

Generate fresh configuration using the existing config manager; never copy
production keys or databases into the lab. Choose the separate test hostname
and local reverse-proxy bind/port in the interactive setup. The proxy must
provide a trusted certificate and the exact trusted proxy CIDR; do not disable
certificate validation. See [installation and HTTPS](INSTALL_UPDATE.md).

```bash
read -r -p "Isolated Engine HTTPS hostname: " HOST
read -r -p "Trusted immediate reverse-proxy CIDR: " PROXY_CIDR
read -r -p "Disposable admin email: " ADMIN_EMAIL
./generate_config.sh --hostname "$HOST" --allowed-hosts "$HOST" \
  --trusted-proxy-cidrs "$PROXY_CIDR" --admin-email "$ADMIN_EMAIL"
./generate_config.sh --check
printf 'services:\n  opensigweave:\n    image: %s\n    pull_policy: never\n' "$IMAGE" > "$LAB/acceptance.yaml"
docker compose -p osw-pr57-acceptance -f compose.yaml -f "$LAB/acceptance.yaml" config --quiet
docker compose -p osw-pr57-acceptance -f compose.yaml -f "$LAB/acceptance.yaml" up -d --wait
docker compose -p osw-pr57-acceptance -f compose.yaml -f "$LAB/acceptance.yaml" \
  exec -T opensigweave python - "$SHA" <<'PY'
import sys
from core.adapter_build_manifest import load_build_manifest
from core.adapter_manifest import engine_identity
m = load_build_manifest()
assert engine_identity() == ("2026.12-beta", sys.argv[1], "beta")
assert m["source_commit"] == sys.argv[1] and m["installable"] is True
assert len(m["files"]) == 6
print(m["source_commit"], m["content_sha256"], m["channel"], len(m["files"]))
PY
```

Complete browser setup at the test HTTPS origin using the private one-time
setup token. Record SHA, image ID, manifest content digest, CI run IDs, UTC
clock and test project. The immutable image binds source bytes and revision;
do not change source or mount replacement manifest files. To verify the Stable gate, build a separate local image with the same SHA and a stable tag (for example 2026.12), and verify its manifest has installable=false.

## B. Baseline and install on OSW-TEST-01

Use a disposable actual Mailcow host or isolated VM snapshot; the shell
requires root-owned canonical Docker Compose paths and a Rspamd runtime that
passes the adapter's capability checks. Version strings are parsed but are not
an allowlist: 4.2.3 is the source-reviewed baseline, while 4.3.2-dev and future
versions may proceed only after effective `rspamadm configtest`, successful
OpenSigWeave module loading, and the managed controller/task API checks. Any
unknown version must be included in this live acceptance before release; a
preflight warning is not release approval. Verify the exact running image
digest, time synchronization, trusted CA and HTTPS reachability. Export privately a
restorable snapshot of the Engine and the full Mailcow configuration/data.
Do not start a second production mail route or change inbound port 25.

```bash
read -r -p "Canonical isolated Mailcow root: " MAILCOW
cd "$MAILCOW"
test "$(pwd -P)" = "$MAILCOW"
sudo docker compose config --quiet
sudo docker compose exec -T rspamd-mailcow rspamd --version
sudo docker compose exec -T rspamd-mailcow rspamadm configtest
sudo sha256sum docker-compose.yml mailcow.conf
sudo stat -c '%a %u %g %n' data/conf/rspamd/rspamd.conf.local
```

Record private hashes of any pre-existing override/reference and foreign
mounts. For a managed legacy installation, record its old local verification
and timer state before migration. Unknown/mixed/adopted layouts or cross-
filesystem quarantine are hard stops, not permission to remove anything.

In **Admin → System → Mailserver → Configuration** choose Mailcow / Rspamd,
save the canonical root and exact trusted Engine HTTPS endpoint, select the
test failure policy and default 30-second sync interval. Save a valid config
before copying **Install**, even if the host has not reported. The command
must contain the exact SHA and script hash and only the clipboard receives
the full API key. Run it in a protected interactive shell on OSW-TEST-01:
disable shell history for the session, protect the clipboard and any sudo I/O
recording; never post the command, key or raw logs to GitHub. Do not manually
rewrite the command or use a mutable GitHub URL. Clear the clipboard afterward.

```bash
sudo "$MAILCOW/osw-adapter.sh" status
sudo "$MAILCOW/osw-adapter.sh" verify
sudo find "$MAILCOW/data/conf/osw-adapter" -maxdepth 4 -printf '%m %u %g %p\n'
sudo docker compose exec -T rspamd-mailcow rspamadm configtest
CID="$(sudo docker compose ps -q rspamd-mailcow)"
sudo docker inspect "$CID" --format '{{range .Mounts}}{{println .Destination .RW}}{{end}}'
sudo sha256sum docker-compose.yml mailcow.conf
```

Inspect exactly five read-only Lua mounts, the read-only managed UCL and
administrative policy directory, and the sole writable runtime cache. Never
dump the UCL or credential file. Confirm credentials/state/journals are
root-only and the cache belongs to the actual non-root Rspamd worker. Compare
foreign configuration/mounts to the baseline. Verify no legacy global
launcher, service, timer or cron was installed; after proven migration check
only the owned old entries were removed. The installed source/content digest
must match the Engine target. System Status must distinguish host-reported
integrity, compatibility and config from independently verified mail flow.

## C. Live acceptance matrix (record PASS / FAIL / NOT RUN, not assumptions)

| ID | Action | Required evidence |
| --- | --- | --- |
| W01 | Initial copied Install; repeat same command | Exact manifest hashes, one integration reference, one installed ID, no unnecessary recreate |
| W02 | Files, mounts, permissions and status as above | Effective and live mount checks, no credential output, no additional resident service |
| W03 | Create/change a disposable domain policy; wait at least three 30-second intervals without running sync | Controller requests observed in sanitized access logs, one primary writer, no overlap, actual runtime policy_version and Engine acknowledgment |
| W04 | Change saved interval or CID mode without sync | UI Out of sync; active settings unchanged; dynamic policy still updates |
| W05 | Run sudo "$MAILCOW/osw-adapter.sh" sync | Applied revision matches desired; Synchronized; no GitHub software downloads |
| W06 | SOGo new plain, HTML, multipart/alternative and nested mixed/related | Intended signature once, valid parsed MIME and charset/transfer encoding |
| W07 | SOGo replies and forwards, existing signatures, repeated message processing and rotation | Signature only in new eligible content, quoted history unchanged, no unintended duplication; multiple sends rotate correctly |
| W08 | CID image and binary attachment, signed/encrypted MIME | Content-ID references resolve, original attachment SHA-256 matches; unsupported signed/encrypted mail unchanged |
| W09 | Independent recipient verifies final raw messages | Recipient Authentication-Results / trusted independent DKIM verification passes; no post-DKIM rewrite |
| W10 | Set global Disabled with one required On and one optional Off domain; verify both policies acknowledged | Normal signed delivery; authorized aliases only, spoof and inbound tests separate |
| W11 | Stop only the disposable Engine; send both domains, check actual SMTP DATA/EOM and queue | Required On gets temporary 4xx, no acceptance/queue; known Off allowed unchanged; unknown/corrupt/missing policy fails closed |
| W12 | Restart Rspamd during outage; legacy v1 expiry and durable v2 cases on disposable snapshot | Existing v2 Off stays valid with global Disabled; expired v1 Off cannot authorize; global Enabled always tempfails technical errors |
| W13 | Restore Engine; test invalid credentials/TLS or unreachable Engine in isolated route then recover | No unverified data replaced policy; status goes stale/Unknown then fresh, signatures/DKIM valid again |
| W14 | Manual update against same acceptance image | No changed software or unnecessary Rspamd recreate; config sync only if changed |
| W15 | Rebuild separate second reviewed exact PR SHA with different adapter content and same beta compatibility; explicit update | Verified downloads, self-update, one previous generation, correct mounts and SMTP/DKIM after update |
| W16 | Explicit rollback; controlled interruption and activation failure on disposable VM snapshot | Prior bytes, runtime and credentials preserved; no unsigned intermediate; recovery journal retained if foreign edits prevent recovery |
| W17 | Normal uninstall | Owned mounts/reference absent, original foreign settings unchanged, script/credentials retained; no signatures expected in lab |
| W18 | Reinstall normally, then uninstall --all | Initial ID retained on normal reinstall; full removal deletes only owned inventory and script |
| W19 | Reset Engine host binding after confirming full removal; copy Install again | New ID accepted, complete signature/DKIM check; no abandoned old process |
| W20 | Proven local and global managed legacy layouts, including deliberate migration failure on restored snapshots | Quarantine journal, verified original timer rollback on failure, old owned runtime removed only on success |
| W21 | Real multiworker Rspamd; inspect runtime cache digest and restart/reload | All workers agree on acknowledged current policy, rejected host binding is logged, no overlapping cycles |
| W22 | Copy Repair with damaged owned regular source/config in an isolated snapshot | Candidate verified before mutation, original binding retained, foreign files untouched, current settings restored, SMTP/DKIM verified after repair |
| W23 | Change two domains independently between CID and external | Exact sender domain controls rendering, CID attachments only when configured, no adapter restart, final MIME/DKIM valid |

W15–W16 need a second genuine reviewed source commit supporting acceptance
mode and a distinct adapter digest. Do not invent a SHA, alter downloaded
files, force a rollback with no previous generation or create a release to
satisfy this case. If only one acceptance-capable commit exists, W14 can
run now and W15–W16 remain blocked until a second candidate is available.
Fixture update/rollback tests are not a substitute.

Perform W11–W13 only on the disposable project. On the Engine host use the
same explicit Compose project/files from section A and stop/start only the
opensigweave service (not production or PostgreSQL). Compare the reported
policy digest with actual root-protected cache metadata; shell status shows
the admin snapshot, whereas periodic status reports the effective cache.
Do not infer SMTP acceptance from logs alone. Inspect the SMTP response and
queue plus controlled recipient raw message. For W12 do not change the live
host clock; use a separate restored lab snapshot for expiry fixtures.
The policy contract deliberately preserves durable v2 exemptions; a newer
unreceived required decision is not acknowledged and cannot revoke an old
trusted Off exemption during a partition. Stop if that risk is unacceptable.

The lifecycle commands for W14–W19 are:

```bash
sudo "$MAILCOW/osw-adapter.sh" update
sudo "$MAILCOW/osw-adapter.sh" verify
# Only after a verified different-content update:
sudo "$MAILCOW/osw-adapter.sh" rollback
sudo "$MAILCOW/osw-adapter.sh" verify
sudo "$MAILCOW/osw-adapter.sh" uninstall
# Reinstall from Configuration or use the retained installed script.
sudo "$MAILCOW/osw-adapter.sh" install
sudo "$MAILCOW/osw-adapter.sh" uninstall --all
test ! -e "$MAILCOW/osw-adapter.sh"
test ! -e "$MAILCOW/data/conf/osw-adapter"
sudo docker compose config --quiet
sudo docker compose exec -T rspamd-mailcow rspamadm configtest
sudo sha256sum docker-compose.yml mailcow.conf
```

Run these in order only at their individual matrix steps. After full removal
review the uninstalled evidence and explicitly reset host binding on save.
Then copy a fresh Install command from the current approved acceptance image.
If status delivery failed, review conflict/manual reset before accepting the
new host; never clear a binding simply to hide conflicting installations.

## D. Security and release decision

Record all W01–W23 outcomes with UTC timestamps, exact source and content
hashes, image digest, Rspamd version, sanitized error IDs, receipt and host
clock timestamps, actual SMTP response classes and recipient DKIM result.
Keep credentials, raw private messages, database contents, personal
addresses, full Compose config and secrets out of the PR. Restore the
isolated snapshots or cleanly remove the dedicated test project after review;
do not run a broad volume prune or remove foreign resources.

A failed or NOT RUN mandatory case blocks beta → main and production approval, not the CI-gated dev merge or beta promotion. A successful CI workflow,
a host self-report, matching manifest, SMTP success and recipient DKIM pass
are different forms of evidence. A complete Rspamd/Milter bypass remains an
explicit architecture risk; no second mandatory enforcement plane is
silently introduced. Reconfirm exact head, all required CI including CodeQL,
review findings and branch policy. The maintainer must separately approve
production eligibility and merging. No automatic release, no promotion or
protected branch write is authorized by this runbook.
