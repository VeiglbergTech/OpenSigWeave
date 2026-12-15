# Engine-owned adapter distribution (transition)

This is a non-installable intermediate state for PR #57. The draft and
automation exclusions remain mandatory. No adapter publication is authorized
by this document.

The core/adapter_manifest.py inventory contains the four existing Mailcow
Lua sources and scripts/osw-adapter.sh in the trusted Engine tree. It derives Engine identity from the
existing release environment and emits exact-commit raw.githubusercontent.com
URLs, per-file SHA-256 and size, and a content hash independent of commit
and channel. A changed Engine commit alone is not an update requirement;
the channel must remain unchanged and compatibility must still be checked.

The authenticated Engine manifest endpoint is intended for the new host
lifecycle only. The inventory is explicitly installable=false until the
verified shell bootstrap and host compatibility checks are implemented. It is not a production release or acceptance proof.

## Build-time integrity

The Docker build writes the canonical inventory to the root-owned, read-only
/usr/local/share/opensigweave/adapter-manifest.json outside the application's
writable tree. Supported stable and beta builds must have an exact source
revision. Alpha and unversioned builds do not generate release inventory.
The authenticated endpoint checks the frozen record against current Engine
identity and local source bytes, and returns HTTP 503 on missing or inconsistent
metadata. It never regenerates the trusted record at runtime. The existing
protected Engine build provenance remains the trust boundary; this record
does not independently attest the checkout or claim host compatibility.

## Transition inventory

- Keep structured validation, save/discovery separation, Engine identity,
  authenticated status, domain policy and MIME handling.
- Production target selection now reads only the verified build manifest;
  it does not contact GitHub Releases, require a publisher, or select a
  separate adapter version. Installation commands remain disabled until
  the replacement shell lifecycle is implemented. Historical signed-release
  discovery is retained only as an explicit test fixture.
- Migrate local configuration and status fields without losing valid host
  preferences. Distinguish desired and applied configuration revisions.
- Preserve safe file ownership, mount checks, rollback and transaction recovery.
- Independent adapter publication and signing jobs, their publication CLI
  and publication-only tests have been removed. Engine releases no longer
  require a separate publisher key. Existing Engine release approval and
  provenance checks remain in place.
- Keep the old signed-package reader, publisher validation, bootstrap and
  host manager temporarily for existing installations and explicit legacy
  regression fixtures. The Engine no longer selects their releases. Remove those remaining callers together with their replacements.
  No independent adapter release can be published by the current workflow.
- Remove global launcher, Python host lifecycle and systemd integration
  only with the replacement lifecycle and migration in place.
- Retain generic Engine release, promotion and security gates unchanged.

## Remaining interface work

Use authenticated GET /api/v1/engine/adapter-manifest (source inventory),
GET /api/v1/engine/adapter-config (desired settings and revision),
POST /api/v1/engine/adapter-status (reported applied revision and state),
and the existing domain-policy endpoint (dynamic policies). Configuration
and status schema changes require coordinated host and backend tests.
No automatic software update or channel switch is permitted.

The inventory alone does not establish host compatibility, SMTP/DKIM
acceptance, immutable build provenance or successful installation.

## Phase 1 handoff

The implemented distribution boundary is the verified inventory of the current
Engine, not a separately published adapter. Phase 1 does not authorize an
installation, claim live acceptance, or require the new host lifecycle to be
implemented before phase 2. Source/CI baseline:
`941f860bd9f0cf83fd7516aa0293bb81eda355ed` (both PR workflows passed).
PR #57 remains a draft and excluded from automated integration.

### Component disposition

| Component | Decision and completion phase |
| --- | --- |
| `Dockerfile`, `compose.build.yaml`, `scripts/deploy_common.py`, `scripts/install_manager.py`, `scripts/update_manager.py` | Keep exact Engine identity, trusted build and managed Engine lifecycle. |
| `core/adapter_manifest.py`, `core/adapter_build_manifest.py`, `core/adapter_release_selection.py` | Keep the Engine-owned manifest, frozen hashes and local target selection; add the shell script to the allowlist in phase 2. |
| `.github/workflows/release.yml`, `scripts/adapter_release.py`, `tests/test_adapter_release.py` | Independent publication removed; retain protected Engine release gates. |
| `scripts/adapter_package.py`, `scripts/adapter_distribution.py`, `scripts/adapter_trust.py`, `scripts/adapter_publisher.py`, `scripts/adapter_bootstrap.py` | Retain only for the existing host lifecycle and historical regression fixtures during transition; replace/remove their runtime callers in phase 2, finish cleanup in phase 3/4. Do not introduce any new dependency on the legacy distribution. |
| `scripts/osw_adapter.py`, `scripts/mailcow_setup.py`, `scripts/mailcow_lifecycle.py`, `scripts/adapter_lock.py`, `scripts/mailcow_policy_mount.py` | Replace with one shell lifecycle in phase 2. Preserve ownership checks, safe locking, effective/live mounts, migration journals, and rollback semantics. |
| `scripts/sync_domain_policy.py`, systemd service/timer definitions | Replace in phase 3 with in-process Lua and manual sync; no new legacy timer installations after the replacement. |
| Existing four Rspamd Lua modules and domain policy contract | Keep MIME, CID, signing, DKIM ordering and fail-safe behavior; extend runtime in phase 3 without rewriting working MIME logic. |
| `main.py`, `core/adapter_setup_errors.py` | Keep structured/redacted validation, independent configuration saves and authenticated APIs. Replace legacy command and status dependencies in phases 3/4. Preserve duplicate JSON field rejection when removing the package parser. |
| `core/adapter_bootstrap_settings.py`, `scripts/adapter_bootstrap_command.py`, `core/adapter_status.py`, `core/adapter_monitor.py` | Migrate stored host preferences and evidence; replace legacy identity, candidate and publisher fields and command rendering in phases 3/4. Do not treat legacy status as proof of the new lifecycle. |
| `SystemSetupDB.adapter_bootstrap`, `SystemSetupDB.adapter_status_report` | Migrate JSON contracts without losing root, endpoint or valid host preferences; discard obsolete trust pins and never convert old evidence into new verified evidence. Keep historical schema migrations. |
| `static/css/portal.css`, `static/js/portal.js`, `templates/index.html` | Keep current validation and clipboard safeguards; phase 4 replaces legacy controls with Configuration and System Status tabs. |
| `tests/adapter_browser.cjs`, `tests/adapter_browser.py`, `tests/adapter_distribution_smoke.py`, `tests/adapter_probe_fixture.py`, `tests/legacy_adapter_release_selection.py`, `tests/test_adapter_release_selection.py` | Keep existing lifecycle regression coverage while transitioning. Replace the signed-release fixture and host probes with the new lifecycle tests in phases 2–5; never report fixture success as real Mailcow acceptance. |
| `tests/test_adapter_manifest.py`, `tests/test_adapter_build_manifest.py`, `tests/test_engine_manifest_selection.py`, `tests/test_adapter_monitor.py`, `tests/test_first_run_setup.py`, `tests/test_rbac_prompt03_matrix.py`, `tests/test_deployment_manager.py`, `tests/frontend_csp_smoke.cjs`, `.github/workflows/tests.yml` | Keep regression coverage and security assertions; adapt contracts with their replacements. Seven workflow files remain. |
| Adapter release, bootstrap, distribution and manager checkpoint docs; setup acceptance docs and index | Retain historical migration information, not active instructions for separate releases. Rewrite operational runbook against the replacement in phases 2–5. |

### Stable interface contract for the next phases

All host calls use HTTPS with full certificate validation and the existing
`X-Engine-Key` header. Never put secrets into URLs, logs or process arguments.
All sensitive responses use `Cache-Control: no-store, private`. JSON input
must be bounded, schema-validated and reject duplicate keys.

**Manifest (implemented): GET /api/v1/engine/adapter-manifest.**
Schema version 1 includes repository, adapter_type, engine_version, channel,
source_commit, content_sha256, engine_api, policy_write, installable and files.
Each file contains path, size, sha256 and url. The allowlist is fixed in source;
phase 2 adds the actual `osw-adapter.sh` repository path and any indispensable
static configuration file. Never use a host-supplied path or redirect to an
unapproved origin. Each file URL is derived from the exact 40-character commit
and the official repository. Verify byte count and hash before activation or
execution. The bootstrap script itself must be verified before running it.

**Compatibility (existing): GET /api/v1/engine/compatibility.**
Keep schema version 1, engine_version, source_commit, engine_api and
policy_write. The manifest must match these Engine facts. Host preflight must
verify Mailcow, Rspamd and effective/live Compose compatibility before changing
anything. Current inventory is not a tested host compatibility matrix; do not
invent supported version ranges. The manifest remains installable=false until
the replacement lifecycle and required compatibility checks are available.

**Desired configuration (phase 3): GET /api/v1/engine/adapter-config.**
Return schema_version, adapter_type, config_revision and a validated settings
object containing the normalized mailcow_root, engine_url, failure_policy and
policy_sync_interval_seconds (default 30). Additional settings, including
policy age limits, must correspond to actual runtime support and preserve
the existing security semantics. Revision is SHA-256 of canonical UTF-8 JSON
of the validated settings (sorted keys, compact separators); no secrets or
timestamps in the hash input. Never return the Engine API key in this endpoint.
Keep the admin save and actual applied revision separate.

**Dynamic policy (existing): GET /api/v1/mail/domain-policy.**
Keep the existing v2 format, policy version, validity constraints and domain
semantics. The periodic worker changes only the dynamic policy cache, never
the desired admin settings or installed software. Explicit install/update/sync
may apply administrative settings, and sync must not change software.

**Host status (phase 3): POST /api/v1/engine/adapter-status.**
Keep the existing authenticated v1 report for transition; introduce a v2
schema with installation_id, root_sha256, observed_at, installation_state,
source_commit, content_sha256, engine_version, channel, rspamd_version,
applied_config_revision, policy_version, last_sync_result, last_successful_sync_at,
integrity, integrity_checked_at and compatibility. Use null/unknown for
unavailable evidence rather than claiming success. Preserve root binding,
replay and conflict checks. Distinguish Engine-observed receipt time from
host time. Reports are host assertions, not SMTP, DKIM or independent integrity
proof. A missing/stale report alone cannot establish mailserver downtime.

**Version/update selection (phase 2):** the only target is the current Engine
manifest; compare channel and content_sha256 with the installed manifest and
verify the installed files and required API/policy compatibility. If compatible
and unchanged, report no software update required even if source_commit or
engine_version changed. If hashes differ, stage and verify each target file
before an explicit update. Channel mismatch requires explicit operator action;
never switch automatically. A failed manifest or compatibility check must not
trigger an installation or overwrite a working generation.

### Completion boundary

The separate publication infrastructure, production release discovery and
publisher prerequisite are removed. A clean host install, actual individual
file downloads, shell self-update, removal of old host files and timers, v2
status/configuration APIs, and the final UI are intentionally deferred to their
assigned phases. A complete local checkout is unavailable in the current
execution environment; the exact code baseline above has passed the repository
CI. No live SMTP/DKIM/Mailcow acceptance or production readiness is claimed.

## Phase 2 shell implementation

See [Shell adapter lifecycle](MAILCOW_SHELL_LIFECYCLE.md) for the implemented
administrative commands, local transaction layout, tests and remaining live
activation gates. The shell script is now part of the frozen source manifest.
The previous phase-1 handoff above records the earlier baseline; it is not a
claim that the remaining legacy migration or runtime work has been accepted.

## Phase 2/3 integrated runtime update

The immutable inventory now includes the shell and five Lua modules.
The configuration and status API contracts described above are implemented,
with v2 host status timestamps in UTC epoch milliseconds, a separate Engine
receipt time, and explicit unknown or stale evidence. The shell consumes
the desired configuration, posts administrative status, and preserves
supported foreign Compose override content. The new primary-controller
runtime refreshes only dynamic policy and sends a heartbeat. The static
mounts and administrative policy snapshot are read-only; the separate
worker-owned runtime cache is writable.

See [Shell adapter lifecycle](MAILCOW_SHELL_LIFECYCLE.md) for the updated
contract, source-level Rspamd compatibility evidence and test scope.
Canonical active managed legacy local/global layouts now have an ownership-
proven, journaled migration path with rollback and verified cleanup. Unknown,
mixed, altered or unsupported layouts are refused. The new host lifecycle
does not install or execute legacy management components. Centrally validated
MIME/CID settings participate in the desired revision and migration checks.
The old host programs and publisher are excluded from the Engine image;
CI injects them only into its isolated historical regression container.
The phase-4 replacement removes legacy release selection, package command
rendering and candidate status from the production Engine path. Historical
regression fixtures are kept out of the Engine image. The manifest remains
installable=false pending live Mailcow acceptance; earlier handoffs are historical.

## Phase 4 management replacement

The Engine exposes current target identity, saved/applied revisions, command
eligibility and bounded status evidence. It generates administrative commands
only on an authenticated, CSRF-protected HTTPS POST; the install key is neither
included in settings responses nor rendered in the browser. The new two-tab
page and API are described in [Shell adapter lifecycle](MAILCOW_SHELL_LIFECYCLE.md).
Legacy v1 host reports remain migration evidence only. No package publisher,
independent adapter release or legacy manager is needed in the Engine image.
The phase-5 live acceptance gate is unchanged.
