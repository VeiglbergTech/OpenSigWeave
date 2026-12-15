# Mailcow shell adapter lifecycle — staging

PR #57 introduces `scripts/osw-adapter.sh` as the sole new administrative
entry point. The Engine's immutable build inventory now includes the script
and five Lua files (including the controller runtime). The Engine still publishes
`installable: false`; do not attempt production installation from this draft.

## Host contract and prerequisites

Use a supported Linux Mailcow host with Bash, the existing system Python 3
(standard library only), system CA certificates, and local Docker Compose.
No pip packages, separate Python manager files, global launcher, systemd
unit, cron job, or resident adapter process are installed by the new script.
The embedded Python is part of the single shell file and is executed only
for an administrative command. Static analysis explicitly extracts its body.

The future Engine-generated installation command must verify the script's
SHA-256 before execution from a trusted root-owned location. The initial
install also validates its own hash, Engine URL, Engine release version,
channel, exact source commit, and Engine compatibility response. The key
is supplied noninteractively via original stdin (`--key-stdin`), not argv,
environment variables, or URL. Use a protected terminal/clipboard; the
future copied command may leave a secret in shell history. Do not copy
credentials into issue reports. Later commands use the protected local key.

The default root is the script's containing directory. Initial bootstrap
may specify `--root`. Paths and ancestors must be root-owned, normalized,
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
| `install` | Validate local Mailcow, authenticated Engine identity, trusted target, configuration and policy; stage individually verified files, install or re-enable the managed generation. |
| `update` | Select only the current Engine target; no automatic channel switch; retain one previous software generation and replace the root script when its bytes change. |
| `sync` | Fetch desired administrative settings and immediate domain policy; never fetch adapter software. Only a changed config causes a recreate. |
| `status` | Read local state, file integrity, policy and effective/live mount evidence. Does not claim SMTP verification. |
| `verify` | Check the local generation, script, configuration, policy and mount identity. |
| `rollback` | Recover an interrupted journal or swap to the verified previous generation; retain current credentials and current dynamic policy. |
| `uninstall` | Remove the owned integration reference and Compose override; retain local generation, configuration, key and script for reinstallation. |
| `uninstall --all` | Remove only the fixed, verified adapter inventory and root script; abort on unknown files or foreign changes. |
| `help` | Usage without root or mailserver access. |

The initial bootstrap options are `--root`, `--engine-url`,
`--key-stdin`, `--commit`, `--channel`, `--engine-version`,
and `--script-sha256`. No interactive credential prompt is implemented.
Exit code 4 means an operation was refused or failed; no success is claimed.
Argument syntax errors use the parser's exit code 2.

## Local ownership and transactions

All durable state except necessary references and the root management
script is located beneath `data/conf/osw-adapter/`:

- `adapter.conf` (root-only JSON credentials)
- `state.json` and the private Git exclusion marker
- `active/`: exact source manifest, desired/applied settings, the verified
  Lua sources, script bytes for integrity checks, and root-only UCL
- `policy/policy.json`: root-owned administrative policy snapshot
- `policy/runtime/`: dedicated Rspamd worker-owned runtime cache
- `rollback/`: at most one previous software generation, no credential file
- `transaction.json`: temporary, root-only bounded recovery journal

The root `docker-compose.override.yml` is an owned integration reference
containing fixed bind declarations. The existing Rspamd
`rspamd.conf.local` receives only one exact marked include referencing
the mounted UCL file. Unrelated bytes and modes are preserved. Static
module/config mounts and the administrative policy directory are read-only.
Only the nested runtime cache is writable. The script discovers the image's
_rspamd UID/GID and version, creates a restricted cache directory, and
checks read/write access in the active container. Real-image behavior still
requires live confirmation before installable manifests are enabled.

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

## Legacy installation boundary

The shell detects previous global launchers, runtime/trust directories,
systemd components, Lua references and unmanaged OpenSigWeave sections.
It refuses a legacy or mixed installation without removing anything.
Existing working legacy installations must not be dismantled during this
draft. A fully journaled, ownership-proven migration of old installations
is still required before legacy components can be deleted. In particular,
do not blindly delete a foreign override, disable arbitrary units, or
restore a credential from an old backup. Inspect the old manager's
verified state, record owned paths and plan recovery before the migration.
The previous manager and legacy regression fixtures remain temporarily.

## Runtime/API boundary and evidence

The shell consumes the phase-1 contract for authenticated
GET /api/v1/engine/adapter-config (schema 1, exact validated settings and
canonical config_revision), the existing domain-policy endpoint, and the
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
The [Mailcow Rspamd Dockerfile](https://github.com/mailcow/mailcow-dockerized/blob/master/data/Dockerfiles/rspamd/Dockerfile)
inspected during development uses Rspamd 4.2.3 and the _rspamd identity.
These are source-level findings, not proof of runtime compatibility on a
specific installed Mailcow image.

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

The previous active legacy installation is still detected and refused;
ownership-proven, journaled migration and removal of the old global manager,
timer and synchronizer are not complete. Do not uninstall a functioning
legacy adapter just to bypass this safeguard. A controlled migration must
preserve mandatory-signature enforcement and rollback capability across
activation and failure. The legacy implementation is retained temporarily
for existing installations and regression coverage. Keep the manifest
non-installable until the migration and live Rspamd/Compose validation are
completed. No protected-branch merge or beta promotion is authorized.

Local evidence for this change: 20 Python tests (15 shell lifecycle, five
runtime contract) passed with simulated Engine and Docker interactions;
Bash syntax validation and the mocked Lua controller fixture passed
using texlua. The CI additionally runs Lua 5.1 and the full repository
regression suite. A real Mailcow instance, multiple actual workers,
SMTP, MIME delivery and DKIM still require live acceptance.
