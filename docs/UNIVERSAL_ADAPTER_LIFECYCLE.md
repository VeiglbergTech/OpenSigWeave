# Universal adapter installation and lifecycle — architecture (Prompt 01)

> **Historical baseline:** PR #57 supersedes this proposed package/global-manager/timer architecture with the [Engine-owned shell lifecycle](MAILCOW_SHELL_LIFECYCLE.md). Retained for migration and regression evidence, not current installation instructions.

Status: proposed implementation contract for 2026.12-beta; documentation only.
Baseline: dev f65cb12cce49cccf126e193a0ed0d192f53b49fd (2026-12-14).
This extends [mail adapter architecture](MAIL_ADAPTER_ARCHITECTURE.md) and
[internal adapter contract](INTERNAL_ADAPTER_CONTRACT.md), not their mail data
plane semantics. [Mailcow integration](MAILCOW_RSPAMD_INTEGRATION.md) documents
the existing procedure until migration ships. No live acceptance is implied.

## 1. Baseline inventory and gaps

Reviewed repository tree, AGENTS.md, contributor guidance, CI workflow
definitions, relevant installer/sync paths, web configuration and auth
interfaces. Source anchors refer to the baseline commit.

| Source | Existing responsibility / reuse |
|---|---|
| adapters/mailcow/mailcow_setup.py (26–45, 377–450, 552–817, 822–1061) | Four Lua files, delimited configuration, root key, source manifest, prepare/activate/diff/status/sync/rollback/rollback-update/recover, allowlisted snapshots, journal, legacy adoption, configtest and restart |
| adapters/mailcow/sync_domain_policy.py (23–27, 54–193, 217–281) | HTTPS without redirects, X-Engine-Key, bounded strict JSON, v2 fingerprint, legacy v1 handling, root ownership checks, atomic replacement, offline status JSON |
| adapters/mailcow/rspamd/opensigweave.lua and opensigweave_domain_policy.lua | Engine calls and local fallback policy; MIME/CID modules remain independent of installer |
| adapters/mailcow/rspamd/opensigweave_guard.lua | Existing experimental guard; not one of the four normal managed modules; do not silently enable |
| main.py (1684–1698, 2471–2537), core/domain_failure_policy.py | Authenticated policy export, single system settings row, admin-only setup and read-only probe |
| core/adapter_monitor.py (159–298), templates/index.html, static/js/portal.js | Current two generated terminal blocks, pinned published tag + commit + six matching hashes, masked key entry, no usable commands without release identity |
| core/access_control.py, core/mail_activity.py, core/monitor_scheduler.py, models.py, migrations/versions/0020_system_setup.py and 0021_mail_adapter_activity.py | Existing role grants, authenticated adapter contact and diagnostic monitoring; not host attestation |
| scripts/release_bundle.py, release_tags.py, release_target.py | Existing application bundle, bounded downloads, allowed hosts, archive checks, SHA-256, tag identity; reuse appropriate primitives, not application package as adapter package |
| scripts/install_manager.py, update_manager.py, deploy_common.py, install.sh, update.sh; src/backup_* | Application deployment and backup/recovery patterns, not host adapter lifecycle; do not restore retired host-backup engine |
| .github/workflows/release.yml, tests.yml, security.yml, auto-promote-beta.yml | Protected release gates, exact-SHA promotion, existing test and publishing infrastructure. Seven workflows maximum. |
| adapters/postfix/milter.py, adapters/stalwart/ | Existing experimental data-plane code; no supported lifecycle implementation for these targets |

Current limitations: policy is under a Mailcow-owned tree, so the reported
container ownership rewrite conflicts with sync's root-ownership validation.
No signed adapter-specific package, independent versioning, unified CLI, or
authenticated installed-package report currently exists. The existing
installer embeds the engine key in the managed Rspamd block as well as a
0600 key file; neither may be logged or exposed. A GitHub digest and embedded
file hashes are not a publisher signature. Current monitoring does not prove
a running Milter or a successful SMTP delivery.

### Current normal managed resources (host)

Let M be the validated Mailcow checkout; R = M/data/conf/rspamd.

| Resource | Current treatment |
|---|---|
| R/plugins.d/opensigweave.lua | Installed Lua plugin |
| R/lua/opensigweave_mime.lua | MIME helper |
| R/lua/opensigweave_cid.lua | CID helper |
| R/lua/opensigweave_domain_policy.lua | Offline policy helper |
| R/rspamd.conf.local | Only BEGIN/END OpenSigWeave managed Mailcow adapter block; preserve unrelated bytes; config contains key |
| R/local.d/opensigweave-policy/ and policy.json | Legacy root-owned policy location; 0755 directory, 0644 file when written by sync |
| /usr/local/lib/opensigweave-mailcow/{mailcow_setup.py,sync_domain_policy.py} | Installer and sync runtime |
| /etc/opensigweave-mailcow/{engine.key,install-state.json,legacy-backup.json,previous-managed.json,transaction-pending.json} | Secret, state, original legacy backup, update backup and journal; sensitive files 0600 |
| /etc/systemd/system/opensigweave-mailcow-policy.{service,timer} | Root oneshot; boot + 5-minute synchronization |
| .opensigweave-mailcow-source.json | Temporary source manifest, not persistent trust root |

The current source transaction map includes all named files except the
journal itself. The existing installer snapshots the full local config for
recovery; never restore over concurrently changed foreign content. Neither
the independent submission gate nor an extra Milter is part of normal
installation. Preserve accepted missing-plugin residual risk, disclose it,
and do not claim independent fail-closed enforcement where none exists.

## 2. Component boundaries

* Engine: stores one desired adapter configuration per instance; existing
  HTTPS API, RBAC, policy export, signing and status presentation. Generates
  commands with non-secret validated parameters. Never executes host
  commands, initiates SSH, accesses remote Docker or installs updates.
* Bootstrap: minimal official shell entry, pinned digest in generated
  command; run from protected staging after verification; delegates to
  verified manager. No package code execution until signature, identity,
  compatibility and content checks succeed.
* Manager: local, root-operated, daemonless CLI; owns distribution, lock,
  planning, state, transaction journal, backups, compatibility, migration
  dispatch, exit codes, rollback and health/status reporting.
* Mailserver adapter: only registered implementation for beta is
  mailcow_rspamd. Owns discovery, scoped resource mapping, validation,
  configtest, activation and undo; reuse existing Mailcow code incrementally.
  No dynamic plugin loading or arbitrary scripts from configuration.
* Sync: existing Python helper, root oneshot/timer, HTTPS authenticated
  policy fetch, atomic installation; reports separately from mail delivery.
* Release: existing protected CI pipeline builds deterministic artifacts,
  gates exact commit and authorized channel, publishes signed metadata and
  assets; no production signing material in untrusted PR jobs.

Data plane remains Rspamd -> existing Engine HTTPS endpoints, independently
of Manager. No additional long-running management daemon. Standalone
Rspamd, Postfix and Stalwart remain unsupported by this manager in beta.

## 3. Internal contract

Proposed Python protocol in adapters/lifecycle/; typed immutable context
(adapter ID, canonical root, validated desired config, installed state,
package manifest, transaction handle), structured results with redacted
error codes. Context passes secret references, not plaintext in repr.
No adapter gets arbitrary package paths or arbitrary command strings.

| Operation | Contract |
|---|---|
| discover(ctx) -> Discovery | Read-only inventory, installed version, ownership/provenance, state and conflicts |
| preflight(ctx, package) -> Findings | Supported host, API, mailserver and compose checks; no changes |
| plan(ctx, intent) -> Plan | Exact allowlisted resources, expected before/after hashes, service actions, confirmation |
| snapshot(ctx, plan) -> Checkpoint | Backup bytes, ownership/mode, absence, original config section and effective runtime facts |
| stage(ctx, plan) | Verified files and validated policy in protected staging |
| apply(ctx, plan) | Journaled allowlisted changes; no implicit network downloads |
| validate(ctx) -> Findings | Config syntax, effective compose mount, file integrity and key access |
| activate(ctx, plan) | Minimal service change, verify actual mounts and active runtime |
| verify(ctx) -> Findings | Compare managed files/state, mounts and service; no modification |
| rollback(ctx, checkpoint) | Restore only expected owned resources; reconcile runtime and verify |
| uninstall(ctx, plan) | Explicit destructive plan; restore adopted legacy or remove exclusively owned files |
| sync(ctx) -> SyncResult | Reuse policy helper, report success/failure, keep last valid snapshot |
| status(ctx) -> Status / doctor(ctx) -> Findings | Local, bounded redacted diagnostics; no assertion of SMTP success |

CLI maps install, update, check, status, verify, repair, rollback, backup,
uninstall, sync, doctor, version, recover onto these operations. Auto is a
bootstrap selection, not implicit repair. Stable schema for JSON read
commands includes schema_version, code, state, findings, timestamps; no
keys, raw config, mail or foreign diagnostics. Proposed exit codes:
0 success/no change, 2 invalid input, 3 pending policy/approval, 4 conflict
or incompatibility, 5 trust/integrity failure, 6 lock busy, 7 unavailable
network/dependency, 8 recovery required, 9 operation/activation failed.
check reports update_available as data, not an error. Preserve old CLI
exit behavior via compatibility entry points where necessary.

Discovery states: absent, legacy, managed_current, managed_outdated,
damaged, interrupted, incompatible, conflict, unknown (offline version check).
Interrupted/conflict take precedence. Same-version intact install is no-op;
damaged needs explicit repair and reviewed expected originals; unknown
ownership is never automatically adopted. Local lock plus compare-before-
write; same lock coordinates policy sync and lifecycle mutations, with
bounded wait/defer and no double lock in nested sync.

## 4. Host layout and trust boundary

Proposed Linux/systemd layout (one managed adapter per host for beta;
a second Mailcow root is rejected rather than overwritten):

    /usr/local/bin/osw-adapter                      root:root 0755
    /usr/local/lib/opensigweave-adapter/             root:root 0755
      releases/<verified-package-id>/               root:root 0755
      current                                      root-controlled pointer
    /etc/opensigweave-adapter/                       root:root 0700
      config.json                                   0600
      engine.key                                    0600
      trust/                                        root-controlled trust roots
    /var/lib/opensigweave-adapter/                   root:root 0755
      policy/                                       root:root 0755
        policy.json                                 root:root 0644
      private/                                      root:root 0700
        install-state.json                          0600
        transaction-pending.json                    0600
        backups/                                    0700 (files 0600)
    /run/lock/opensigweave-adapter/                   root:root 0700
    /etc/systemd/system/opensigweave-mailcow-policy.{service,timer}

The existing Mailcow unit names and runtime/secret paths stay compatible
during migration; no simultaneous old/new timers. Prompt 02 changes only
policy paths and the required mount; relocation of remaining legacy state
is deferred to Prompt 03. Protect every ancestor and directory entry from
untrusted writes; use no-follow directory-relative operations where
possible, reject symlinks/hardlink surprises, fsync file and directory,
write temp in same protected filesystem. Never recursively chown Mailcow.
Only policy directory (not its parent, key, backups, or runtime) mounted
read-only at /etc/opensigweave-policy. The entire directory must be mounted
so atomic rename remains visible. Rspamd worker must read but cannot write.
No docker.sock, privileged sidecar, remote shell, or insecure TLS fallback.

Existing Rspamd configuration must remain readable by its required runtime
identity without exposing key to ordinary host users; preserve existing
secret handling pending a tested improvement. Backups and temporary files
containing keys are root-only; never upload them to GitHub or diagnostics.

## 5. Additive Compose integration (critical gate)

A new OSW-owned override must be included by ordinary Mailcow Compose and
update/recreate invocations, not just by osw-adapter's own -f arguments.
Do not assume arbitrary compose fragments are automatically discovered.

Preferred case: on an explicitly tested Mailcow/Compose layout with no
existing recognized override, create the canonical auto-discovered
docker-compose.override.yml (or exact supported equivalent), owned by OSW,
with only the rspamd-mailcow directory bind and read_only: true. Verify
actual default file selection, project identity, effective config and
running container mount. If an override already exists, preserve it
byte-for-byte. A separately named OSW file may be used only via an existing,
supported persistent composition mechanism that includes all foreign
overrides and is proven effective for normal Mailcow updates; no modification
to foreign overrides, original Compose files, mailcow.conf, entrypoints,
images, or project-wide environment. Otherwise stop with conflict and
explain required supported admin integration. A temporary COMPOSE_FILE or
manager-only explicit -f is insufficient. Verify against supported real
Mailcow update/recreation paths before claiming compatibility.

Check normalized Compose output without logging interpolated secrets;
reject target conflicts, wrong source, unexpected mount access or project
identity. A mount addition/removal requires controlled container recreation
rather than mere restart. Validate proposed configuration with the new
mount in an isolated/configtest context before activation where possible;
after recreation inspect live Mounts and configtest plus worker readability.
No-op updates must not restart. Preserve rollback of prior mount and
service state. Do not remove the old policy before successful migration;
retain recoverable copy until rollback retention permits removal.

## 6. Versioning and distribution

Engine continues its existing calendar release tags. Manager and each
adapter get independent semantic versions (initial numbers assigned at
implementation, not invented as released). API compatibility uses explicit
major/version capability contract; current routes are /api/v1. Policy format
is independently versioned: current v2 and explicitly bounded legacy v1
read support. Preserve v2's existing offline semantics (content hash is
not a signature; no new expiry merely because Engine is unreachable).
Do not conflate policy freshness with release metadata expiry.

Signed manifest schema v1: adapter_type, adapter_version, manager_version,
channel, release_id, source_commit, build platform/architecture, supported
OS/Python/systemd/Compose ranges, Engine version range, API version/
capabilities, read/write policy formats, tested Mailcow/Rspamd ranges,
monotonic channel sequence, expiry for online update metadata, archive
size/hash, allowlisted file names/sizes/hashes/modes, signature key ID and
detached signature. Ranges need actual test evidence; do not use 'any' or
guess from a version string. Unsupported detection fails before mutation.
Stable channel accepts only authorized stable artifacts from protected
main; Beta only authorized exact-SHA-tested beta artifacts; channel
switch and downgrade explicit, reviewed, compatible, with backup.
No arbitrary branch downloads. Immutable package identity is version +
source SHA + digest; reject same version with different bytes.

Proposed signature: Ed25519 over exact deterministic manifest bytes using
a maintained verifier (e.g. OpenSSL with supported Ed25519 version; verify
platform prerequisites). Pin a publisher root in trusted bootstrap and
installed manager; key rotation requires old trusted root authorization,
explicit recovery for lost root, signed metadata sequence/expiry to prevent
rollback/freeze; never auto-trust a newly downloaded public key. Persist
highest accepted channel sequence; local rollback does not reset it.
Pin initial bootstrap SHA-256 in release Engine's generated command;
download exact immutable GitHub asset into root-controlled private staging,
verify before execution, then verify signed manifest and archive before
extracting/executing manager. Never curl | bash. No unsafe redirect hosts,
unbounded downloads, duplicate JSON keys, archive path traversal,
symlinks, hardlinks, special devices or unlisted members. Reuse existing
release_bundle validation patterns. Deterministic sorted files, timestamps,
permissions and compression; sign separately; compare reproducible output.
Signing private keys only in protected release environment, separate from
PR tests, and never in artifacts. Key provisioning and release approval
are explicit prerequisites; no fabricated production trust root.

Extend existing release workflow, not an eighth workflow. Separate build,
exact-SHA tests and restricted signing/publishing jobs. Existing release
tag verifier is main-oriented; implement a distinct authorized beta gate
within it, preserving stable gates and permissions. CI promotion itself
is not publication. Public immutable release assets require no GitHub
credentials on hosts. Do not publish from this task branch.

## 7. Lifecycle and migration

Flow: acquire lock -> recover/stop if journal -> discover -> validate
signed target and compatibility -> show redacted plan -> explicit consent
-> backup -> journal durable intent -> stage and validate -> apply ->
activate and verify -> commit installed state -> clear journal -> report.
Noninteractive mode requires explicit action/approval; no secret argv or
shell history; input from masked terminal or protected local key file.
A bootstrap on a managed installation uses existing settings/key by
default; changes to Engine URL, root or channel are explicit, not inferred.
Revalidate plan and source before apply, reject foreign changes since plan.

Journal has schema, transaction ID, intent, phase, before/after resource
hashes, checkpoint reference and service actions. Record intent before
external effects; after process kill reconcile actual files/mount/unit
state; if unknown, stop in recovery-required, never claim healthy. Before
runtime change restore automatically only if safe; after uncertain runtime
change verify/reconcile and require explicit recovery if needed. No
rollback to incompatible policy or adapter. Backup snapshots include
mode/ownership/absence, state, keys and original adopted config; restore
only allowlisted paths, preserve latest valid policy where compatible.
Protect backup integrity, retain at least last known-good plus original
legacy backup; explicit uninstall consent for deleting secrets/backups.

| Starting state | Migration action |
|---|---|
| Clean | Confirm no OSW conflicts, install verified package, get key securely, fetch validated policy, activate |
| Legacy manual | Explicit adoption only; reuse narrow parser and exact URL/key match; preserve supported settings and complete original bytes; refuse unknown/duplicate blocks |
| Existing managed | Validate old state, verified code hashes, key and config ownership; preserve original rollback lineage and channel; migrate using old-state reader |
| Old policy changed owner by Mailcow | Never relax normal root check or trust merely readable content. Obtain authenticated current v2 policy into new protected directory; old bytes retained as untrusted evidence. If authenticated fetch fails and old snapshot cannot be independently trusted, abort without disturbing old runtime. Do not transform old untrusted bytes into trusted root-owned policy. |
| Valid old policy | Validate using verified old helper; stage same valid snapshot, verify authenticated fetch/compatibility, switch mount and timer transactionally |
| Identical current | Verify, report no change; don't replace prior checkpoint or restart |
| Damaged, conflicting or interrupted | Explicit repair/recover only; preserve evidence and unknown resources, no overwrite |
| Unsupported platform/channel/version | No writes; actionable diagnostics |
| Uninstall/rollback | Explicit plan; restore adopted legacy if safe, otherwise remove only owned resources; preserve foreign configuration and runtime evidence |

Fail-open/fail-closed behavior stays unchanged, including unknown domain
handling, system-mail eligibility, MIME/CID, signed/encrypted messages and
no duplicate signing. Existing missing-plugin residual risk remains
documented. Never report that installing a package proves live SMTP.

## 8. Engine/UI and status contract

Extend existing /api/admin/mail-adapter-setup and Configure Mailserver
section rather than new page; server validates HTTPS URL, adapter enum,
normalized absolute Mailcow root, channel, allowed adapter settings and
release identity. Generate shell-quoted argv from an allowlist; no eval,
shell templates with user fragments, secret URLs, custom download sources
or browser-side secret material. Preserve CSRF/CSP, responsive light/dark
design, current copy behavior and admin-only enforcement. Auditor or backup
role does not gain install configuration rights. Existing authenticated
contact and read-only monitoring stay distinct from reports.

Proposed bounded versioned adapter report endpoint authenticated using
existing Engine machine credential, with a persistent installation ID
bound to configured adapter type and Engine instance (one-to-one beta).
Reports contain manager/adapter versions, source/package digest, channel,
installation status, policy version, successful sync timestamp, failure
count/category, last local verify result, compatibility and sequence.
Store server receive time separately from untrusted reported time; reject
oversize, unknown fields, wrong binding and stale/replayed sequence.
No arbitrary URLs, paths, mail content or secrets. Do not use shared
machine key as independent identity or attestation: a holder can forge
reports. Never let a self-report clear a security gate requiring separate
evidence. UI distinguishes desired config, reported state, observed
authenticated contact, independent probe, stale/unknown data and live
acceptance. Sync success and policy fingerprint are not SMTP evidence.
Automatic update check is read-only and bounded; no automatic installation.
No new management daemon, remote command channel or engine Docker access.

## 9. Test and delivery gates

Keep all existing assertions, seven workflows, exact-SHA checks and
protected branches. Add focused tests in the existing CI suite:
- Prompt 02: existing test_mailcow_setup.py and test_domain_policy_sync.py,
  Lua domain-policy tests; temp-root ownership/symlink attacks, foreign
  override and COMPOSE_FILE conflicts, effective Compose selection,
  recreated container read-only mount, atomically replaced policy visible,
  timer, injected failure/rollback at each stage. Real Mailcow update
  behavior remains separate acceptance.
- Prompt 03: contract/state/CLI, no-op/restart count, concurrency, secret
  redaction, old CLI and legacy state fixtures, journal kill/recover,
  repair/uninstall/foreign edits, backup integrity and rollback.
- Prompt 04: reproducible build, signed fixtures and negative signatures,
  tampered metadata/asset, wrong key/channel/commit/sequence, expired
  metadata, downgrade and malicious archives; CI publish gating.
- Prompt 05: bootstrap tests with fixture HTTPS/downloads, root/private
  staging, shell metacharacters, no execution on hash mismatch, masked
  secret, explicit approval, simulated offline and interrupted operations.
- Prompt 06: RBAC matrix, CSRF/CSP, server parameter validation, shell
  injection/XSS cases, no-secret and exact clipboard/browser smoke tests.
- Prompt 07: authenticated report replay/staleness/binding tests, failed
  sync, legacy migration and all state transitions; update checks never
  mutate, report not attestation.
- All prompts: PYTHONPATH="$PWD:$PWD/src" python -m unittest discover -s
  tests -v plus existing Lua, Docker, browser, security and relevant
  benchmark checks as defined by CI. Confirm exact PR SHA results.
- Release gate: authorized isolated Mailcow/SOGo acceptance (new, reply,
  forward, CID, attachment, DKIM, fail-open/closed, actual Rspamd recreate
  and Mailcow update, rollback). No changes to WAL-TEST-01 or production
  without separate authorization.

## 10. Change map and sequencing

Prompt 02 touches adapters/mailcow/mailcow_setup.py, adapters/mailcow/sync_domain_policy.py,
Rspamd config/example and policy helper only as necessary, existing setup
and sync tests, integration docs. Prompt 03 proposes adapters/lifecycle/
(manager, registry, contracts, Mailcow implementation and transaction
helpers), scripts/osw_adapter.py or thin entry, legacy compatibility
wrapper and tests. Prompt 04 extends scripts/release_bundle.py reusable
primitives, adds adapter-specific package/trust module and existing release
workflow jobs; do not alter app bundle contract. Prompt 05 adds
adapters/bootstrap.sh and tests. Prompt 06 extends core/adapter_monitor.py,
main.py, templates/index.html, static/js/portal.js, relevant model/schema
migration if persistence requires it. Prompt 07 extends existing monitoring,
activity/state and API with additive Alembic migration and tests. Keep root
engine scripts and source layout stable. Actual filenames for new modules
may be refined without changing these boundaries.

Use feature/universal-adapter-manager based on dev; intermediate commits
carry [no-beta-promotion]. Do not merge or allow scheduled integration
until all approved phases have exact-SHA CI and maintainer release
authorization; draft PR is a review surface, not merge approval. Existing
automatic promotion reacts to dev pushes, so keep work off dev until final
integration. No direct writes to beta/main and no release publication.
Each phase must pass its gate before starting the next.

## 11. Open verification items

This is a documentation-only architecture decision, not a complete runtime
audit. Full line-by-line review of all engine backup internals and every
test is not evidenced; verify touched call sites during implementation.
Actual Mailcow/Compose default override inclusion, update script behavior,
supported version ranges, real file ownership, runtime key readability
and signing key provisioning must be proven before implementation/release
claims. The reported ownership issue is user-provided operational evidence,
not newly reproduced here. Current v2 policy does not expire solely due
to Engine outage; a different cluster policy lifetime is outside scope.
Prompt 07 input was truncated during the migration list; obtain remaining
requirements before closing that phase. No live server access or testing
performed for this document.
