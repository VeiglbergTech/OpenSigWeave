# Mailcow shell adapter lifecycle — staging

PR #57 introduced the Mailcow lifecycle entry point, now implemented at `adapters/mailcow/osw-adapter.sh`; `scripts/osw-adapter.sh` remains a compatibility wrapper for the same administrative
entry point. The Engine's immutable build inventory now includes the script
and five Lua files (including the controller runtime). Normal versioned beta builds freeze `installable: true`; Stable freezes `installable: false`. Alpha or unversioned builds have no manifest. Beta eligibility is not production approval. See [OSW-TEST-01 acceptance](MAILCOW_SETUP_ACCEPTANCE.md).

## Host contract and prerequisites

Use a supported Linux Mailcow host with Bash, the existing system Python 3
(standard library only), system CA certificates, and local Docker Compose.
No pip packages, separate Python manager files, global launcher, systemd
unit, cron job, or resident adapter process are installed by the new script.
The embedded Python is part of the single shell file and is executed only
for an administrative command. Static analysis explicitly extracts its body.

The Engine-generated installation command verifies the script's
SHA-256 before execution from a trusted root-owned location. The initial
install also validates its own hash, Engine URL, Engine release version,
channel, exact source commit, and Engine compatibility response. The Engine
returns a short-lived registration token separately from the three-line
command; the token is entered only at a controlling-terminal prompt with echo
disabled. It is never embedded in the command, argv, environment variables,
URLs or logs. The older `--registration-token-stdin` and `--key-stdin` options
remain for compatibility; new portal commands do not distribute the global
Engine API key. Later commands use a root-only per-adapter credential.

The default root for a blank or omitted Engine Mailcow directory is `/opt/mailcow`.
The local script derives its root from its own containing directory; initial bootstrap may specify `--root`. Paths and ancestors must be root-owned, normalized,
not symlinked, and not writable by other users. Only the local Docker
socket is selected. Root-level Mailcow Compose and mailcow.conf are not
modified. A canonical block-style YAML override may contain foreign settings: the
shell inserts a marked integration block, checks the effective Compose
delta before activation, and removes only its own block on uninstall.
Noncanonical, ambiguous or unsupported override structures are rejected
without modifying them.

## Commands

| Command | Behavior in the new lifecycle |
| --- | --- |
| `install` | Validate local Mailcow, authenticated Engine identity, trusted target, configuration and policy; stage individually verified files, install or re-enable the managed generation. A fresh host registers with a one-time token; an existing host reuses its saved per-adapter credential. |
| `update` | Select only the current Engine target; no automatic channel switch; retain one previous software generation and replace the root script when its bytes change. |
| `sync` | Fetch desired administrative settings and immediate domain policy; never fetch adapter software. Only a changed config causes a recreate. |
| `status` | Read local state, file integrity, policy and effective/live mount evidence. Does not claim SMTP verification. |
| `verify` | Check the local generation, script, configuration, policy and mount identity. |
| `rollback` | Recover an interrupted journal or swap to the verified previous generation; retain current credentials and current dynamic policy. |
| `uninstall` | Remove the owned integration reference and Compose override; retain local generation, configuration, key and script for reinstallation. |
| `uninstall --all` | Remove only the fixed, verified adapter inventory and root script; abort on unknown files or foreign changes. |
| `repair` | Verified full reconfiguration of owned files and mounts, preserving the host binding and previous valid rollback generation. Ordinary repair reuses the saved per-adapter credential; an explicit credential replacement adds `--replace-credential` and redeems the separate one-time token. Copy Repair from the portal to recover an older or damaged root script. |
| `help` | Usage without root or mailserver access. |

For a managed legacy generation whose controller cannot pass current runtime
qualification, run `update` from the corrected Engine-generated adapter
entrypoint. It still validates local integrity, ownership, Compose state,
container identity and live mounts, then requires full runtime qualification
of the signed candidate before the update transaction commits. `verify`
remains fail-closed until that update succeeds; a no-op update still requires
full qualification of the installed controller. The empty plugin file Docker
creates for its bind is ignored only when its ownership, mode and emptiness,
verified managed generation, Compose bind and live bind all match; altered or
additional legacy files remain blocking.

The initial bootstrap options include `--root`, `--engine-url`,
`--registration-token-prompt`, `--commit`, `--channel`, `--engine-version`,
and `--script-sha256`. The prompt requires `/dev/tty` and fails closed if a
no-echo terminal cannot be opened. `--registration-token-stdin` and
`--key-stdin` remain for older automation.
Exit code 4 means an operation was refused or failed; no success is claimed.
Argument syntax errors use the parser's exit code 2.

### Beta acceptance for a reset Mailcow reference (#165)

On the affected schema-2 installation the preflight refusal came from
`Lifecycle.reference`. The host and container both had Mailcow's exact
20-byte `# rspamd.conf.local` file with a final newline, so the count of
managed includes was zero. The placeholder verifier treated the failed
integrity check as an unverified legacy path. The file reset's origin is
unknown. Mailcow's separate Restic root bind also conflicts with the
private-storage guard.

Only `update` can restore that exact stock reference on an otherwise
verified active installation with the verified plugin placeholder. The
host and running container must agree on the reference bind and contents.
The transaction records the reference owner, group, mode and access ACL.
The adapter recreates and fully qualifies Rspamd even for unchanged
software. Other reference edits, invalid generations and unverified
mounts still block recovery. Preserve the journal on any rollback refusal.

The administrator's approval is conditional. Before passing
`--trust-mailcow-restic`, verify the repository is encrypted, repository
and recovery-key access is restricted to the designated backup operators,
and the approved backup can be restored. Keep repository credentials out
of logs and shell history. These repository and key controls cannot be
verified from Compose or Docker inspect, so they remain operator checks.

The flag authorizes the recognized Restic container to read the project
for one invocation. It does not change mounts or persist approval. The
adapter checks the reviewed image identity and command, capability set,
security options, the complete expected mount inventory, and matching
Compose and live mounts. It checks each named volume's local driver and
name, and rejects custom volume drivers or options. The project bind must
be read-only. The checked layout is Mailcow commit `c9084e02` with image
`ghcr.io/mailcow/restic:nightly-09112026` and the known OCI or platform
image IDs. Image and layout changes fail closed. Review each new image,
command, capability or mount set before adding support. This exception
does not apply to legacy migration.

1. Wait for verified dev CI and automatic Beta promotion. Confirm that
   the Engine's eligible Beta manifest includes this change. Schedule a
   maintenance window and verify the encrypted backup and recovery key
   through the site's approved procedure. Confirm repository and key access
   is limited to designated backup operators. Record the approved source
   commit and script hash. Keep the original placeholder.
2. On the Mailcow host capture the following baseline locally. Do not
   publish configuration, ACL identities, credentials or message contents.

   ```bash
   cd /opt/mailcow-dockerized
   p=data/conf/rspamd/plugins.d/opensigweave.lua
   r=data/conf/rspamd/rspamd.conf.local
   sudo stat -c '%i %u:%g %a %s %h %Y %Z' "$p" "$r"
   sudo getfacl -ncp "$p" "$r" | sha256sum
   sudo sha256sum osw-adapter.sh "$r"
   sudo docker compose config --quiet
   ```

3. Copy a fresh **Update** block from the verified Beta Engine. After
   administrator approval only, append `--trust-mailcow-restic` to the
   adapter's `update --root /opt/mailcow-dockerized` arguments before the
   semicolon. Preserve the pinned URL, hash, size and shell checks. Stop
   on any error. The previously installed updater cannot repair this case.
4. Run update first. Verify cannot succeed against the stock reference
   because the managed include is absent. After update succeeds, run the
   remaining checks in order. Repeat the baseline. Require unchanged
   placeholder inode and metadata, unchanged ACL digest and reference
   ownership/mode/ACL, exactly one include, the expected active content and
   rollback generation, and no transaction journal.

   ```bash
   sudo ./osw-adapter.sh update --trust-mailcow-restic
   sudo ./osw-adapter.sh verify --trust-mailcow-restic
   sudo ./osw-adapter.sh sync --trust-mailcow-restic
   sudo ./osw-adapter.sh verify --trust-mailcow-restic
   sudo test ! -e data/conf/osw-adapter/transaction.json
   sudo grep -Fxc '.include(try=false) "/etc/osw-adapter/opensigweave.conf"' "$r"
   sudo docker compose exec -T rspamd-mailcow rspamadm configtest
   sudo docker compose exec -T rspamd-mailcow rspamadm configdump -m
   ```

5. Confirm the module is enabled, the controller heartbeat is fresh and
   the Engine acknowledges the expected policy version after three configured
   intervals. From the approved checkout use authorized disposable accounts
   and a controlled external recipient. The probe prompts for the password.

   ```bash
   python3 scripts/probe_mailcow_submission.py --host "$SMTP_HOST" --port 587 \
     --tls starttls --sender "$TEST_SENDER" --username "$TEST_LOGIN" \
     --recipient "$TEST_RECIPIENT" --expect accepted --confirm-isolated-test
   ```

6. Require SMTP 250, delivery, exactly one expected signature and
   recipient-side `Authentication-Results` with `dkim=pass` for the expected
   signing domain. Repeat with HTML and inline images. Record UTC time,
   revisions, test ID, sanitized pass/fail results and policy/health evidence.
   Keep #165 open and Stable blocked until the affected host passes.

## Local ownership and transactions

All durable state except necessary references and the root management
script is located beneath `data/conf/osw-adapter/`:

- `adapter.conf` (root-only JSON credentials)
- `state.json` and the private Git exclusion marker
- `active/`: exact source manifest, desired/applied settings, the verified
  Lua sources, script bytes for integrity checks, and root-only UCL
- `policy/policy.json`: root-owned administrative policy snapshot
- `policy/runtime/`: dedicated Rspamd worker-owned policy cache and
  generation-bound heartbeat receipt
- `rollback/`: at most one previous software generation, no credential file
- `transaction.json`: temporary, root-only bounded recovery journal

The root `docker-compose.override.yml` is an owned integration reference
containing fixed bind declarations. The existing Rspamd
`rspamd.conf.local` receives only one exact marked include referencing
the mounted UCL file. Unrelated bytes and modes are preserved. Static
module/config mounts and the administrative policy directory are read-only.
Only the nested runtime cache is writable. The script discovers the image's
_rspamd UID/GID and version, translates the account through the running
container's host UID/GID maps, creates a restricted cache directory with the
mapped host ownership, and checks read/write access in the active container.
Legacy Rspamd module and policy paths accept only root ownership or that
exact mapped worker identity; protected OpenSigWeave storage stays root-owned.
The migration inventory also records and verifies file ownership and POSIX
ACL metadata before moving and cleaning legacy files. Real-image behavior still
requires live confirmation before production manifests may be enabled.

A nonblocking lock on the Mailcow root directory serializes operations
without introducing a global lock file. Candidate files are staged in
a private temporary directory and are individually size/hash verified.
The transaction journal records only fixed managed paths and before/after
bytes, not arbitrary restoration destinations. Atomic file replacement,
fsync, ownership and permission checks protect local state. On failure,
rollback restores the old files and previous runtime configuration;
if recovery fails or detects a foreign edit, the journal remains for
explicit recovery. It never blindly overwrites external changes.

Effective Compose configuration and actual running Rspamd container
identity/mounts are checked. Configuration is validated with a temporary
Compose run of rspamadm, then only rspamd-mailcow is recreated and its
configuration checked again. This temporary validation container is not a
resident service. An unchanged compatible content hash does not cause a
software download or recreate merely because the Engine commit changed.
Actual Mailcow image entrypoint behavior and runtime mount permissions
remain to be validated on a real host.

## Legacy migration

For canonical active managed installations using either the former local
or global external layout, the shell checks the old root-owned installation
record, file hashes, exact control references, effective and live mounts,
and exact systemd unit content. It verifies the new candidate and obtains
authenticated policy and desired settings before changing the old installation.

The migration requires the same Engine endpoint, credentials, channel and
normalized administrative settings, including existing MIME and CID options.
Unknown, mixed, manually adopted, inactive, altered or incomplete layouts
are refused. Cross-filesystem quarantine moves are not supported. Do not
uninstall an existing working adapter to circumvent these checks.

The verified legacy inventory is moved into a root-only journaled quarantine
under `data/conf/.osw-adapter-migration/`. Only verified legacy systemd units
are stopped. The new integration is activated without first recreating an
unsigned Rspamd generation. Failed activation or explicit `rollback` restores
the old files, references, configuration and timer. After successful activation
and verification, the owned quarantine is removed, with recoverable cleanup.
Foreign files or references are never deleted to make migration succeed.

The old host implementation is excluded from the Engine Docker build and
is retained in source only for historical regression coverage. The CI
checks that the ten retired programs and publisher file are absent in the
regular Engine image. Only the disposable networkless legacy test container
receives explicit fixture copies. The new host lifecycle does not execute them.

## Runtime/API boundary and evidence

The shell consumes the phase-1 contract for authenticated
GET /api/v1/engine/adapter-config (schema 1, exact validated settings,
optional centrally validated MIME/CID adapter_settings and canonical config_revision), the existing domain-policy endpoint, and the
manifest/compatibility endpoints. The administrative config endpoint and authenticated v2 host status are
implemented. The shell reports after successful administrative operations
and a failed sync where evidence is available. The desired revision is
independent of the applied revision and the dynamic policy version. Legacy
v1 reports remain accepted for legacy installations but cannot overwrite v2.
The periodic controller poll does not apply administrative settings.

The new test_shell_adapter_lifecycle suite exercises the single-file entry
point, real local file transactions, unchanged content, self-update,
sync without software download, rollback, failure recovery, uninstall,
foreign-file protection, symlink rejection, manifest origin/hash checks,
channel mismatch, and effective/live mount validation. Engine HTTPS and
Docker operations are simulated; no SMTP, DKIM, Rspamd live activation,
or production acceptance is established by these fixtures.

## Rspamd controller runtime (phase 3)

The upstream Rspamd 4.2.3 source supports a primary controller worker,
`add_on_load` and `add_periodic` (see
[elastic.lua](https://github.com/rspamd/rspamd/blob/4.2.3/src/plugins/lua/elastic.lua),
[lua_worker.c](https://github.com/rspamd/rspamd/blob/4.2.3/src/lua/lua_worker.c)),
and taskless asynchronous HTTPS using the config/event base
([lua_http.c](https://github.com/rspamd/rspamd/blob/4.2.3/src/lua/lua_http.c)).
This is the source-reviewed baseline, not a version allowlist. Mailcow image
tags and Rspamd's reported version can differ (for example, the current
`ghcr.io/mailcow/rspamd:4.3.2-1` image reports `4.3.2-dev`). The adapter accepts
any syntactically valid Rspamd version only after runtime checks pass. Install,
update, migration and verification run Rspamd's effective `rspamadm configtest`;
an active generation must also appear in `rspamadm configdump -m` as enabled and
not failed. The managed Lua modules check the controller, HTTP, utility and UCL
APIs they use. Qualification creates a synthetic Rspamd task and invokes the
native authentication lookup and SMTP soft-reject API, then confirms that the
task records the expected reject action. The managed controller must load,
register its periodic callback and receive an accepted startup heartbeat before
active verification succeeds. The controller writes a small generation-bound
receipt into the existing worker-owned runtime cache after Engine acceptance;
this is the qualification signal because Mailcow configures Rspamd logging at
`silent`, so a successful `infox` log line is not available in `docker logs`.
The host verifies receipt ownership, mode, generation identity and timestamp
against the current container start. Authenticated signature processing
separately checks the required task methods before making changes. An unreviewed version
is reported as a warning only after these checks pass. Malformed version
output, failed config tests, unavailable modules, missing or throwing runtime
APIs, rejected registration or a missing controller heartbeat block the
operation.

If candidate activation fails, transaction recovery restores the prior
verified generation and reruns configtest, module-load, container-identity,
mount and worker-access checks. Recovery does not require the prior
controller's Engine heartbeat: that network acknowledgement is required to
commit the candidate, but it cannot prevent restoring a known generation or
clearing the interrupted journal. A later update still has to pass full
candidate qualification before it can commit.

Capability checks are preflight evidence only. They do not prove compatibility
with the actual Mailcow image, Milter behavior or delivered mail. Run the live
acceptance matrix in [OSW-TEST-01](MAILCOW_SETUP_ACCEPTANCE.md) against the exact
Rspamd image and adapter revision before release. Record the version string,
image identity, CI evidence, signature processing, SMTP failure behavior and
recipient-side DKIM result. Do not mark an unreviewed Rspamd version release
qualified from configtest or mock tests alone.

The primary controller polls every 30 seconds by default (configurable
30–3600 seconds), with at most one poll/report cycle in flight. HTTPS
requests verify certificates and have bounded timeouts and response sizes.
Policy v2 validation retains the existing no-expiry semantics; legacy v1
expiry and required-signature fail-closed behavior are unchanged. Fresh
network snapshots must pass the version, timestamp and canonical-content
checks before atomic publication. All workers read the shared cache;
administrative and runtime writers have separate paths. A failed network
refresh leaves the prior valid snapshot untouched. An invalid newer cache
must not silently revive an older Off policy. Heartbeats are host claims,
not an SMTP/DKIM test or an independent integrity scan. Status v2 uses
UTC epoch milliseconds for host timestamps; the Engine records receipt
time independently.

## Remaining acceptance blockers

Keep normal production manifests non-installable until actual Mailcow/Rspamd/Compose
activation and migration, multiworker behavior, SMTP, MIME delivery and DKIM
have been validated before beta → main. OSW-TEST-01 live acceptance is also required before closing Issue #66. Regular beta builds are eligible for testing after verified CI; the live acceptance does not gate merge to `dev` or normal CI-gated promotion from `dev` to `beta`. Historical distribution programs remain solely as regression fixtures and
are excluded from the Engine image. Legacy report parsing is retained only
for migration; it never certifies the current lifecycle. Main and Stable require separate live acceptance.

The exact Mailcow image regression pins `ghcr.io/mailcow/rspamd:4.3.2-1`
and checks its reported `4.3.2-dev` version, effective silent logging
configuration, managed module registration, configtest and controller receipt
logic. Transaction tests cover failed candidate activation, verified rollback,
and recovery of a retained `transaction.json` before retrying the update.

CI baseline `2931c9a4009f6e54b28872bf91ae879cc1b8b618`: both PR workflows passed, 1,320 Python tests,
the Lua controller fixture and all six legacy migration tests. The image
exclusion change requires a fresh CI run. Live mailserver acceptance is
not implied by those results.

## Phase 4: Mailserver management

The administration page has two tabs: **Configuration** and **System Status**.
Configuration contains Mail Server Settings, Adapter Settings and Adapter
Management. Save desired settings independently of release eligibility or host
contact. Disabled controller monitoring does not validate unused probe values.
The saved revision covers the supported host settings, including policy interval,
MIME size and response limits, timeout, inline image mode and system senders.
Only `sync` or explicit installation/update applies these settings on the host.

The management actions are install, update, sync, status, verify, rollback,
uninstall, uninstall --all and repair. The browser requests a command on demand with
POST `/api/admin/mail-adapter-command`, the saved revision and current target
commit/content hash. The endpoint requires an authenticated administrator
browser session, CSRF token and HTTPS; it rejects stale configuration or target
identity. It never executes a command. GET/PUT settings expose eligibility,
not credentials or secret-bearing commands. The global Engine API key stays
masked and is not distributed to the host. A no-store response contains the
token-free, three-line command and a separate short-lived token; the browser
keeps that token only in transient memory and clears it at server expiry. The
host bootstrap checks the exact downloaded bytes before execution and reads a
required token from `/dev/tty` with echo disabled.

The System Status tab has eight compact evidence rows. Missing or stale host
reports are Unknown, not Online, and a previous integrity scan does not become
a new scan on heartbeat. Advanced Diagnostics is collapsed by default and
shows revisions, hashes, report timestamps and detailed evidence. Installation
and update remain blocked while `installable: false`; a regular verified beta image exposes the eligible-target path even before the first host report, with a pre-production warning. Eligibility is frozen at build time, not an environment switch at runtime. Live SMTP, DKIM and Mailcow acceptance remain mandatory before beta → main. After a successful full
uninstall, explicitly reset the host binding in Configuration before reinstalling
and accepting a new installation ID; do not reset a binding to hide a conflict.

## Final file inventory

```text
MAILCOW_ROOT/
├── osw-adapter.sh
├── docker-compose.override.yml    # owned mount block; preserve foreign content
└── data/conf/
    ├── rspamd/rspamd.conf.local   # one managed include
    └── osw-adapter/
        ├── .gitignore
        ├── adapter.conf          # root-only credentials
        ├── state.json
        ├── active/
        │   ├── manifest.json
        │   ├── settings.json
        │   ├── opensigweave.conf  # root-only UCL, mounted read-only
        │   ├── scripts/osw-adapter.sh
        │   └── rspamd/
        │       ├── opensigweave.lua
        │       ├── opensigweave_cid.lua
        │       ├── opensigweave_domain_policy.lua
        │       ├── opensigweave_mime.lua
        │       └── opensigweave_runtime.lua
        ├── policy/
        │   ├── policy.json        # administrative snapshot
        │   └── runtime/policy.json # controller cache when populated
        ├── rollback/              # optional previous manifest/settings/source bytes
        └── transaction.json      # present only during/recovering a transaction
```

Temporary candidate and migration quarantine paths are not additional services.
The shell `status` command reports the administrative snapshot's policy version;
use the periodic host evidence and runtime cache version to assess the actual
controller-synchronized version. No command proves SMTP delivery or DKIM.

### Recover a damaged administrative policy snapshot

If the protected administrative snapshot is missing or corrupt, the runtime refuses to use a worker cache as an independent exemption anchor. Run `osw-adapter.sh sync` with an available authenticated Engine to restore a verified snapshot without changing software. Unsafe ownership, symlinks, or other integrity violations still require operator investigation; sync does not override them. An unsuccessful repair must not report a valid policy or verified integrity.

## Simplified configuration and domain images

The System Status tab opens first. Configuration no longer exposes input/output
MIME size, request timeout, response size or transport-wide image mode controls.
Managed configuration uses the existing maximum bounds of 100 MiB input and
125 MiB output. This does not raise Postfix or Mailcow message limits. Hidden
legacy timeout/response preferences are retained for compatible migration.
Domain Management controls CID (default, including existing domains after the
schema migration) versus external links. Update the adapter software to use
this mode; older managed adapters use the CID transport fallback after sync.
The new managed Rspamd declares an additional domain capability header alongside
its existing CID request, so older Engines continue the legacy CID behavior.
Domain setting changes take effect on subsequent signature lookups without an
adapter restart. Other adapters keep their explicitly supported image mode.

Repair downloads and verifies every candidate before mutation, rebuilds known
local configuration and reloads/recreates Rspamd. It deliberately does not run
an unguarded uninstall followed by install: that would create a possible unsigned
mail window and destroy recovery data. Protected state, manifest/config metadata,
credentials and ownership references must still be valid. Repair can replace
missing or damaged owned regular files; foreign files, symlinks, conflicts,
ambiguous layouts and unavailable Rspamd preflight require manual review. A failed
repair retains its recovery journal if the previous state cannot be reactivated.
