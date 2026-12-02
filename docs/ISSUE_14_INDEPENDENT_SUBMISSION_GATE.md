# Issue #14 — independent authenticated Submission acceptance gate (staging)

**Status: host-side staging integration implemented on dev, NOT live-tested or production-approved.**
This is an additional **opt-in host-side enforcement component**, NOT a new
Failure Policy mode. The web interface remains `Enabled` / `Disabled`,
with `Signature required` configured on each domain.

## Current implementation — December 2, 2026 (dev only)

**Safety status:** Source-only changes. No deployment, configuration mutation,
or restart was performed on WAL-TEST-01. The independent Submission service
and the exact one-command rollback now have **staged Python implementations**,
but their real Mailcow behavior and full upgrade lifecycle remain unapproved.
Issue #14 stays open, and beta promotion intentionally stays disabled.

The host installer now offers four **opt-in** actions. These require a verified
existing Stage-A managed Rspamd installation with Failure Policy Enabled,
active systemd, host PyMilter for /usr/bin/python3, authenticated HTTPS
domain-policy synchronization, and a private bridge IP verified as the **same
Docker gateway** for postfix-mailcow and rspamd-mailcow.

- **prepare-full:** validates existing Stage-A state, Postfix effective
  Submission-only Milter plan and source assets, captures a root-only exact-byte
  snapshot and expected installed inventory, writes an isolated root-only
  recovery backend and manifest **before** changing any Postfix/Rspamd managed
  file, installs the launcher at /opt/opensigweave/rollback.py, and stages the
  gate/milter systemd units and managed proof settings without starting them.
  The proposed master.cf remains in protected staging: Postfix is NOT rewired
  until the independent services are ready during activate-full.
- **activate-full:** validates protected recovery components and existing
  Mailcow state, starts the receipt gate and Milter under systemd with
  LoadCredential, checks liveness, restarts Rspamd, reloads Postfix, then
  checks TCP readiness for the private gate/policy and Milter ports, then
  atomically commits the protected Submission master.cf, reloads Postfix and
  checks effective postconf for last-in-chain Milter, tempfail and trusted
  Submission marker on every recognized authenticated listener.
- **status-full:** checks file/backend integrity, service liveness, Stage-A
  adapter integrity and effective Postfix overrides; not real SMTP evidence.
- **rollback-all:** serializes root operations, verifies foreign drift before
  changing services, journals exact-byte recovery to pre-integration Stage-A
  state, validates/reloads Postfix, restarts Rspamd, stops proof services, and
  records root-only completion proof bound to installation ID and manifest.
  The executable sudo /opt/opensigweave/rollback.py uses this protected
  backend and supports repeat invocation. Partial legacy rollback is blocked.

The dedicated offline CI tests staging, rollback, replay, interruption,
manifest integrity, foreign drift, service ordering, shared private bridge
validation, and refusal of partial rollback. Full GitHub Tests and
Security/CodeQL and real-host validation must independently pass.

**Remaining hard blockers:** The in-place update protocol is now implemented
but needs CI/security and real Mailcow update/recovery acceptance. Actual Postfix/
Milter ABI, private networking, 451-at-end-of-DATA guarantee, port-25
isolation, optional-domain behavior during service outages, recovery after
real service failure and SOGo/Thunderbird/Outlook/DKIM/CID tests have not
been proven. Do not remove Rspamd Lua modules, promote to beta, or close
issue #14 on offline tests alone.

## In-place Full-Stack updates (development, not live-approved)

The optional `update-full` command now uses the existing managed Stage-A
state, the original exact-byte `full-rollback-before.json` snapshot, and
a separate previous-generation update transaction. It is intentionally *not*
the legacy `prepare` path. It requires a working authenticated Submission
installation: protected installation metadata and recovery backend, unchanged
managed Postfix/Rspamd/host files, a valid original/legacy backup, both
independent services and listeners, the correct live Postfix Submission-only
Milter settings, and a shared private Docker bridge.

The source is accepted **only when its complete allowlisted source digest**
matches the explicit `--source-sha256` supplied from a separate trusted
verification channel (for example the vetted GitHub Actions result for an
approved immutable commit). The revision and a locally computed digest
**alone are not proof of authenticity**. Do not copy the hash from an
unverified checkout and call it a trusted release. The digest covers the
update's revision, all bundled Full-Stack host scripts, Rspamd modules and
policy helper. No unverified URL is fetched or executed by the installer.

Read-only generation of the *candidate* digest (compare independently):

```bash
cd /path/to/verified/OpenSigWeave
REVISION="$(git rev-parse HEAD)"
python3 -c 'from pathlib import Path; import sys; from scripts.mailcow_full_stack import source_hash; print(source_hash(Path.cwd(), sys.argv[1]))' "$REVISION"
```

**After verifying the same digest from the approved release CI or signed
release manifest** and when the future test-host acceptance is explicitly
authorized, the host-side command is:

```bash
sudo python3 scripts/mailcow_setup.py update-full \
  --mailcow-root /path/to/mailcow-dockerized \
  --source /path/to/verified/OpenSigWeave \
  --revision <approved-40-character-commit> \
  --source-sha256 <separately-verified-64-character-digest>
```

The root-only update journal captures the complete previous generation
before any managed change. The original Stage-A snapshot is **never modified
or replaced** by upgrades. Staging and update history are separate,
root-only artifacts. The independently pinned `recovery-bin/mailcow_setup.py`
and its hash-bound manifest identity remain intact. The launcher and
rollback-aware backend are installed before touching live files, so an
interrupted mixed state can still be authenticated and recovered.

Incompatible changes to the systemd unit template are intentionally rejected
by the updater until a separately reviewed service migration is implemented.
The verified source files are read exactly once and the pinned in-memory bytes
are used after verification to avoid a time-of-check/time-of-use race.

The update preserves engine credentials, the one-time receipt key, the
Rspamd managed configuration, domain-policy snapshot, all identity/policy
settings and Postfix `master.cf` byte for byte. It updates only known host
runtime scripts, Rspamd adapter modules, two managed systemd unit files and
the revision/file digests in the managed state. It restarts only the two
managed proof services and Rspamd; the Submission-only Postfix Milter remains
configured with `tempfail` throughout and is validated again after reload.
The temporary outage may reject **all** authenticated Submission traffic,
including optional-signature domains. Incoming port 25 must not be changed
by this update.

If activation, file writes, Postfix validation or any restart fails,
`update-full` automatically restores the last working Full-Stack generation.
A crash before finalization leaves the protected intent; `recover-full`
safely completes recovery to the previous version, and `update-full`
recovers or finalizes an interrupted transaction before refusing a new
attempt. Unexpected drift, modified snapshots or inconsistent metadata
stop recovery rather than overwriting unknown administrator changes. The
root-only history records successful and recovered transactions without
changing the immutable original snapshot.

```bash
sudo python3 scripts/mailcow_setup.py recover-full --mailcow-root /path/to/mailcow-dockerized
sudo python3 scripts/mailcow_setup.py status-full --mailcow-root /path/to/mailcow-dockerized
# At ANY generation, even after several updates:
sudo /opt/opensigweave/rollback.py
```

The one-command rollback restores the original Stage-A configuration and
the prior manual OpenSigWeave integration captured before the first managed
Full-Stack install; it retains the short launcher and root-only proof so
repeated invocation remains safe. It never uses the legacy partial
`rollback` path. In the case of interrupted updates it first recovers the
previous generation without requiring the failed proof services to restart,
then restores the original snapshot.

**Not a production approval:** These are host-side offline-verified
mechanisms, not evidence of an actual SMTP 451 response, safe client retry,
zero impact on port 25, DKIM/CID preservation, Mailcow compatibility or
successful live rollback. Such evidence is mandatory on WAL-TEST-01 before
Release 2, promotion, or closing Issue #14.


## Earlier preparatory audit — December 2, 2026 (historical)

The following notes describe source state **before** the dedicated full-stack
installer actions were implemented. Statements that the rollback-all backend
or short launcher *do not exist* refer to the earlier commits, not the
current development branch.

## Preparatory development audit — 2026-12-02 (historical)

All work in this update is on `dev` only. These commits do **not** install
or activate the independent Milter, do not modify any Mailcow host, and must
not be treated as evidence of real SMTP 451 acceptance. The full-stack
`rollback-all` backend and automatic short-launcher installation remain
blocking, so `sudo /opt/opensigweave/rollback.py` is **not ready**.

- Closed a regression-test mock error in `test_mailcow_rollback_entrypoint`
  that caused the previous Tests workflow to fail; skipped automatic beta
  promotion deliberately while the full-stack implementation is incomplete.
- Added `scripts/opensigweave_receipt_secret.py`: managed independent
  processes can read a non-symlinked, owner-restricted credential file via
  `OSW_SUBMISSION_RECEIPT_KEY_FILE`. Future systemd units should use
  `LoadCredential=`, not place secrets in unit environment or arguments.
  Direct `OSW_SUBMISSION_RECEIPT_KEY` remains for controlled legacy/prototype
  compatibility; both sources together are rejected.
- Hardened the gate: the same tuple cannot refresh or replace an outstanding
  receipt; duplicate policy attributes and duplicate receipt HTTP headers
  fail closed. Added dedicated credential/receipt regression tests.
- Added `scripts/render_mailcow_submission_master.py`: a pure, fail-closed
  renderer that consumes only a verified submission-only Milter plan, keeps
  inbound `smtp`/port 25 unmodified, preserves existing Mailcow overrides,
  and rejects ambiguous or duplicate `master.cf` settings. It does not write
  or activate any Postfix configuration.
- Added `scripts/mailcow_recovery.py`: root-metadata-preserving file
  snapshots, exact-byte restore, protected write-ahead journal, foreign-drift
  checks, and safe retry semantics with offline tests. This is a **library**,
  not a working full-stack service/network/SMTP rollback.
- The managed Rspamd block can now represent verified
  `submission_receipt_url` and `submission_receipt_key`; managed endpoints
  are limited to explicit private RFC1918 bridge addresses, and root-owned
  installer/legacy backup/credential metadata must not be readable by others.
  Pre-existing full-stack deployments cannot be upgraded via the legacy
  `prepare` path.
- Added `scripts/check_mailcow_full_stack_preflight.py`: read-only JSON
  host check for source assets, Postfix plan/rendering, private Docker bridge
  address, PyMilter availability, and conflicting deployment artifacts.
  Its output explicitly says installation and SMTP acceptance are **false**.

### Optional operator read-only preflight (no system changes)

From the verified OpenSigWeave `dev` checkout **on the Mailcow host**, choose
the actual Docker bridge IPv4 address used by the running Mailcow containers:

```bash
cd /opt/mailcow-dockerized
ip -br -4 address show
docker compose exec -T postfix-mailcow postconf -M
docker compose exec -T postfix-mailcow postconf -P
sudo python3 /path/to/OpenSigWeave/scripts/check_mailcow_full_stack_preflight.py \
  --mailcow-root /opt/mailcow-dockerized \
  --source /path/to/OpenSigWeave \
  --bridge-ip 172.22.1.1
```

**Example address only**: replace `172.22.1.1` with the host's confirmed
Docker bridge address. No credentials should be sent in chat. The preflight
currently requires host-side `PyMilter` to be installed; a dependency failure
is a hard safety blocker rather than permission to install packages silently.
The read-only preflight now requires a valid existing Enabled Stage-A managed
state and therefore needs root access to inspect protected installer metadata.
The operator should **not** change, stop, or remove either Rspamd Lua module
for these read-only checks.

### Remaining Release-2 blockers

1. Integrate and supervise actual independent gate/libmilter services through
   the existing managed installer, with `LoadCredential`, service liveness,
   private-only Docker bridge reachability, and verified Rspamd receipt wiring.
2. Persist the original manual or clean installation state before changing any
   Postfix/Rspamd/host service; complete the full, crash-recoverable
   `rollback-all` backend, installer-installed one-command entrypoint,
   safe upgrades, and exact original-state restoration.
3. Prove with actual WAL-TEST-01 submissions that required-domain failures,
   including both custom Lua modules missing, receive SMTP 451 before 250
   queued, while optional domains, port 25, other Milters, DKIM, CID and
   legitimate skips behave correctly. Test the one-command rollback and
   subsequent healthy submission. Run GitHub Tests, Security, and automatic
   promotion checks for the exact final commit.
4. Only then consider closing issue #14. No release sign-off or production
   rollout has been granted by these commits.

## Why this exists

The ordinary Rspamd adapter and the separate Rspamd guard do not detect the
case where both custom Lua modules disappear while Rspamd itself keeps running.
A host-side health check only reports misconfiguration; it cannot reject a
currently submitted mail. Previously, authenticated messages were delivered
without signatures in exactly this situation.

For **Enabled**, a separate Postfix Milter running **after Rspamd** checks a
fresh one-use receipt generated by `opensigweave.lua` only after successful
signature processing or a verified intentional skip. No receipt means SMTP 451
before acceptance. The second Milter must not run on the inbound port 25.

For a domain whose protected, authenticated `v2` snapshot explicitly says
`Signature required = Off`, the separate service may allow unsigned mail
without a receipt. Unknown domains, missing/invalid snapshots and required
domains cannot claim this exemption. The local SHA-256 digest checks data
consistency, not provenance; the file must be installed via authenticated HTTPS
in a root-managed, non-group-writable directory and mounted read-only.

## Files and trust boundaries

- `scripts/opensigweave_submission_gate.py`: Python standard-library
  one-time receipt cache and independent domain-policy check.
- `scripts/opensigweave_submission_milter.py`: optional `pymilter`/libmilter
  service; consumes a receipt at END-OF-MESSAGE.
- `rspamd/opensigweave.lua`: optional authenticated proof submission.
- `scripts/audit_mailcow_submission.py --independent-milter`: read-only
  effective Postfix wiring audit.
- `scripts/verify_mailcow_submission_proof.py`: read-only combined staging
  check for Postfix listener wiring, Rspamd proof settings, and root-owned
  authenticated offline domain-policy snapshot. Never prints secrets.
- `scripts/probe_mailcow_submission.py`: TLS-only, single-message SMTP
  acceptance/rejection probe for authorized disposable accounts on 465/587.

Two internal service ports are used by the gate: TCP 10044 for Rspamd receipts
(HTTP) and TCP 10043 for the independent Milter (Postfix-policy protocol).
TCP 10045 is the Postfix-facing libmilter listener. **None are public.**
All processes should run on an isolated trusted Mailcow network with
independent supervision, least privilege and a 32+ character unpredictable
secret accessible only to the involved processes. The internal policy port
requires this same secret; network separation is still mandatory.

The gate uses the SASL username, SMTP envelope sender and Postfix queue ID, not
headers supplied by the author. A successful signed/skip receipt is tied to
this tuple, expires after 90 seconds and can be consumed only once.
Legitimate MIME/PGP skip decisions and rule `NONE` have their own distinct
proof codes. The gate never stores message bodies or SMTP passwords.

## Controlled, **isolated** deployment plan

1. Preserve the running test-Mailcow configuration, adapter version, current
   v2 domain-policy snapshot and rollback. Generate a secret locally, using
   for example `python3 -c 'import secrets; print(secrets.token_urlsafe(48))'`.
   Supply it securely as `OSW_SUBMISSION_RECEIPT_KEY` to both independent
   services and as `submission_receipt_key` to Rspamd. Avoid terminal history
   and check that secrets are never written to logs or source control.
2. Run `scripts/opensigweave_submission_gate.py` with
   `OSW_SUBMISSION_BIND`, `OSW_SUBMISSION_POLICY_PORT` (10043),
   `OSW_SUBMISSION_RECEIPT_PORT` (10044), and
   `OSW_SUBMISSION_POLICY_FILE` pointing to the root-owned protected
   v2 snapshot. The service must not be reachable outside the trusted network.
   Without this file **no domain can claim an Off exemption**.
3. On an **unmanaged test integration only**, add the following options to
   the existing `opensigweave` Rspamd configuration, preserving its other
   settings:

   ~~~ucl
   failure_policy = "enabled";
   submission_receipt_url = "http://opensigweave-submission-gate:10044/receipt";
   submission_receipt_key = "<unique-secret-not-for-git>";
   ~~~

   The current **managed** `mailcow_setup.py` intentionally verifies its own
   exact managed Rspamd block and will reject unrecognized manual edits.
   **Do not bypass its tamper check.** A verified managed-deployment
   integration is still required before Release 2.
4. Start `scripts/opensigweave_submission_milter.py` separately, with the
   matching key, `OSW_SUBMISSION_GATE_HOST`,
   `OSW_SUBMISSION_POLICY_PORT` and
   `OSW_SUBMISSION_MILTER_SOCKET=inet:10045@0.0.0.0`.
   This component requires `pymilter` and libmilter outside the web app.
   Never expose port 10045 to untrusted clients.
5. On each authenticated **test** Submission listener (587, 465, SOGo/588 and
   applicable proxy listeners 10587/10465), configure the existing Rspamd
   Milter first and the independent Milter last. Preserve other Milters and
   all SASL/sender-authorization rules. The schematic Postfix service
   overrides are:

   ~~~text
   -o smtpd_milters=inet:rspamd:9900,inet:opensigweave-submission-milter:10045
   -o milter_default_action=tempfail
   -o milter_macro_daemon_name=OPENSIGWEAVE_SUBMISSION
   ~~~

   These are **not drop-in Mailcow edits**; first inspect the installed
   service topology, overrides, and Postfix's effective configuration.
   Do not add the independent Milter to SMTP port 25 or non-user listeners.
6. Read-only audit from Mailcow's Compose directory:

   ~~~bash
   python3 /path/to/OpenSigWeave/scripts/audit_mailcow_submission.py \
     --postconf-command "docker compose exec -T postfix-mailcow postconf" \
     --expected-milter rspamd \
     --independent-milter opensigweave-submission-milter
   ~~~

## New preflight and isolated SMTP probe (development support)

The new read-only verification script is **not** a deployment installer. It
must run from a verified OpenSigWeave checkout on the Mailcow host,
with read access to the actual host's configuration. Run the command
from Mailcow's existing Compose directory (adjust paths):

```bash
cd /opt/mailcow-dockerized
sudo python3 /path/to/verified/OpenSigWeave/scripts/verify_mailcow_submission_proof.py \
  --mailcow-root "$PWD" \
  --postconf-command "docker compose exec -T postfix-mailcow postconf"
```

If Mailcow uses a different Compose root, replace the path. The verifier only reads Postfix's
effective `postconf -n/-M/-P`, the local Rspamd configuration, and the v2
policy file. It requires the independent proof Milter to follow Rspamd on
each discovered authenticated Submission listener, a trusted
`OPENSIGWEAVE_SUBMISSION` daemon marker and `tempfail`. It must not be
present on inbound port 25. The verifier also requires
`failure_policy=enabled`, the exact protected domain policy path,
a valid internal receipt URL and a nontrivial configured key (without
printing it). The policy file must be root-owned, non-group-writable,
regular, non-symlinked and have a matching v2 digest.

**The verifier cannot** prove that the configured key equals the
independent gate's runtime key, that the services are listening/reachable
or supervised, that Postfix exposes the expected SASL/queue macros, or
that EOM ordering yields a real SMTP 451. A successful preflight is
necessary but insufficient. It will correctly **FAIL** on the prior
unmanaged Mailcow installation that uses only Rspamd.

After an independently reviewed, isolated deployment of the proof
service and Milter, use a disposable authenticated SMTP account and
recipient for one controlled acceptance probe:

```bash
python3 scripts/probe_mailcow_submission.py \
  --host smtp.example.test --port 587 --tls starttls \
  --username sender@example.test --sender sender@example.test \
  --recipient receiver@example.test \
  --expect temporary-reject --confirm-isolated-test
```

For healthy signed mail use `--expect accepted` instead. For port 465,
use `--tls implicit`. Credentials are entered at a hidden local prompt,
not as command-line options. The script prints only a random correlation
ID and the numeric SMTP result; no raw server response, addresses or
passwords. The operator must compare the test ID with **redacted Postfix
and Rspamd logs**, verify no `250 queued` occurred during a mandatory
failure, then separately verify signatures, CID/attachments and external
DKIM on a successful submission.

SOGo/588, applicable proxy listeners 10587/10465 and other mail clients
require their own controlled test paths; the CLI probe is intentionally
limited to TLS submissions 587/465. Never disable both Rspamd Lua modules
on a non-isolated or production mail stream to exercise this tool.

**Release boundary:** The standalone receipt gate and Milter still require
supported, reviewed host service installation, secret synchronization,
network isolation and verified managed-setup integration. The scripts
above are preflight and test tooling, not authorization for rollout.

## Read-only Postfix Submission wiring planner

Mailcow mounts its own `data/conf/postfix/master.cf`; using `extra.cf`
affects `main.cf` globals instead. Applying the independent Milter globally
would also affect inbound SMTP and must be avoided. Before any service or
Postfix modification, generate a review-only plan **from the actual Mailcow
host**:

```bash
cd /opt/mailcow-dockerized
python3 /path/to/verified/OpenSigWeave/scripts/plan_mailcow_submission_milter.py \
  --postconf-command "docker compose exec -T postfix-mailcow postconf"
```

The planner fetches effective `postconf -n`, `-M` and `-P`, then emits
a **non-executable JSON proposal** for detected `submission`, `smtps`,
`588`, `10587` and `10465`. It keeps all existing Milters in order,
places the independent Milter after Rspamd and requires
`milter_default_action=tempfail` plus the trusted
`OPENSIGWEAVE_SUBMISSION` marker. It refuses to generate an applicable plan
if a Submission listener lacks its Rspamd Milter, if the proof Milter appears
in global or inbound configuration, if its position is unsafe or if the
existing daemon marker conflicts. It does **not** make edits, write secrets,
restart containers, change firewall rules or install a daemon.

**A successful JSON plan is neither configuration applied nor protection
active.** A separate transactional, managed host installation must preserve
the exact master.cf, validate Postfix before and after the change, establish
independent gate/Milter supervision and secret distribution, test the
SOGo/588 authentication context, and support rollback when services or
network access fail. No production modification should be inferred from this
planner.

## Mandatory one-command full rollback (Release-2 acceptance requirement)

The existing `mailcow_setup.py rollback --mailcow-root <Mailcow root>`
currently handles only the managed Rspamd adapter and policy timer. **It is
NOT yet a full rollback of the independent proof gate, libmilter, and Postfix.**
Do not rely on it for a whole-stack uninstall or issue #14 acceptance.

Before approval, the **same single command** must undo every change made by
the managed OpenSigWeave-Mailcow installation, including the independent gate:

```bash
sudo /opt/opensigweave/rollback.py
```

The new `scripts/mailcow_rollback_entrypoint.py` is a **guarded
development-stage implementation** of this short interface. It checks a
root-owned, protected full-stack manifest at
`/etc/opensigweave-mailcow/full-rollback-manifest.json` against the
installation-state and rollback-backend hashes. A unique 128-bit installation
ID must be present in both this manifest and the protected completion record
to prevent success evidence from one installation being reused for another.
Its inventory must account for Postfix Submission, Rspamd, receipt gate,
proof Milter, policy sync, systemd units and secrets. It will only delegate to a future explicit
`rollback-all` backend action, and only report success after a protected
completion record matches the manifest. The existing installer has neither
that action nor the complete manifest/recovery protocol, so the launcher
currently **fails safely and must not be deployed as ready**.

Once all backend requirements are met, the managed installer must install
the audited, executable launcher at `/opt/opensigweave/rollback.py`
(owner root, non-writable by group/others, no replacement of unrelated
files). It must automatically determine the verified installation state
and Mailcow root; no working-directory assumptions, arguments or
passwords should be needed. It must invoke the transactional full rollback,
**not** the current Rspamd-only `rollback`. An unsuccessful or incomplete
rollback must exit nonzero and retain recoverable state.

The implementation must meet all these requirements:

1. **Exact pre-install state, not blanket deletion.** Snapshot original
   Postfix `master.cf` and relevant configuration/overrides (plus any
   Compose overrides if changed), Rspamd configuration and modules, service
   unit states, owned runtime files, and policy snapshot metadata **before**
   modifications. On a previously unmanaged installation such as
   `WAL-TEST-01`, restore the legacy OpenSigWeave configuration and Lua files,
   not an empty Mailcow; on an initially clean host restore its original,
   OpenSigWeave-free configuration.
2. **All managed components.** Remove only verified/owned Submission-specific
   Postfix proof-Milter changes; stop/disable and remove the independent
   Milter, proof gate, credential provisioners, and owned systemd units/timers;
   restore Rspamd adapter and guard state, managed policy sync and owned files,
   and undo any explicitly tracked network/container changes. Keep inbound
   SMTP, other Milters, unrelated services and local administrator edits intact.
3. **Fail safely.** Validate the recorded manifest/ownership and original
   backup digest before modifying anything. Refuse to overwrite any
   administrator modifications not recorded by the installer. Preserve
   backups and confidential keys securely for recovery until full validation.
   Do not log secrets or include them in diagnostic output. On interrupted
   or failed rollback, retain a rerunnable recovery journal and report which
   step failed; never claim success when a step did not finish.
4. **Safe order and validation.** Avoid unsafe temporary Milter bypasses or
   partial Postfix listener rewrites. Verify `postfix check`, effective
   `postconf -n/-M/-P`, `rspamadm configtest`, service status and the
   actual restored file hashes after changing files. Restart/reload only
   the services necessary. If a rollback intentionally restores an earlier
   **unprotected legacy** configuration, report that its signature guarantee
   is weaker than the new independent proof gate.
5. **Idempotency and tests.** A second identical rollback must be harmless.
   Cover clean install, unmanaged adoption, partial installation, existing
   file conflicts, service/restart failures, failed validation and interrupted
   rollback with automated tests. Exercise one-command rollback and
   subsequent successful SMTP on the isolated Mailcow test host before issue
   #14 can close.

The one-command rollback is **not optional**, and a collection of separate
`systemctl`, `postconf`, Docker, and manual file-restore commands does
**not** satisfy this requirement. Full uninstallation of a pre-existing
manual integration, if desired, is a separate explicit action rather than
overloading restoration of the pre-install state.

## Acceptance — **blocking before Issue #14 closes**

Run against a disposable test domain and test accounts, recording host version,
exact commit, redacted Postfix/Rspamd logs, queue IDs and SMTP transcripts:

- Healthy signed delivery, deliberate NONE/disabled-reply and protected MIME:
  exactly one intended signature or a legitimate unchanged skip, then SMTP 250.
- Required domain, API/database failure, Rspamd outage, missing injector,
  **both Rspamd modules missing**, independent gate/Milter unavailable:
  SMTP 451 (4.x.x) **before** any queue acceptance.
- With validated `Signature required = Off` snapshot, a technical
  OpenSigWeave outage can deliver unsigned; unknown/corrupt snapshot cannot.
- No blocking of unauthenticated inbound mail, no sender impersonation, intact
  CID attachments and externally verified DKIM.
- Recovery with a new submission, no unauthorized receipt reuse, SOGo,
  Thunderbird and Outlook client feedback, support-alert relay failure/retry,
  deduplication and recovery.

**Known limits:** A missing Postfix Submission Milter chain or wrong listener
can still bypass the gate; changing UI settings alone does not deploy it.
This cannot protect non-SMTP queue injection, a malicious process holding the
proof secret or a compromised mailserver root account. A green synthetic CI
test does **not** prove EOM ordering or real Mailcow SMTP behavior.

When `Failure Policy = Disabled` is deliberately selected, remove/disable
the independent Milter on the relevant test Submission listeners as part of
the host policy switch; simply changing the web UI is insufficient.
Do not globally switch the productive mailserver while testing this design.
