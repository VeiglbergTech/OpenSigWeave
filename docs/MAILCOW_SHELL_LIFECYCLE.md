# Mailcow shell adapter lifecycle — staging

PR #57 introduces `scripts/osw-adapter.sh` as the sole new administrative
entry point. The Engine's immutable build inventory now includes the script
and the four existing Lua files. The Engine still publishes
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
modified. A noncanonical Compose base or pre-existing foreign override is
rejected without modifying it. This is a conservative compatibility
boundary; support for arbitrary existing overrides is not yet established.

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
- `policy/policy.json`: independent dynamic policy area
- `rollback/`: at most one previous software generation, no credential file
- `transaction.json`: temporary, root-only bounded recovery journal

The root `docker-compose.override.yml` is an owned integration reference
containing fixed bind declarations. The existing Rspamd
`rspamd.conf.local` receives only one exact marked include referencing
the mounted UCL file. Unrelated bytes and modes are preserved. Static
module/config mounts are read-only; the separate policy directory is the
only planned writable adapter mount. The actual Rspamd worker identity
and minimum write permissions must be established in phase 3 before
installable manifests are enabled.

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
manifest/compatibility endpoints. The administrative config endpoint,
v2 host status, initial/administrative status upload and periodic Lua
policy/heartbeat implementation are phase-3 integration work. The
policy cache ownership and config option support must be aligned with the
actual Rspamd worker. Do not enable the manifest or issue install commands
until these checks and the migration path are complete.

The new test_shell_adapter_lifecycle suite exercises the single-file entry
point, real local file transactions, unchanged content, self-update,
sync without software download, rollback, failure recovery, uninstall,
foreign-file protection, symlink rejection, manifest origin/hash checks,
channel mismatch, and effective/live mount validation. Engine HTTPS and
Docker operations are simulated; no SMTP, DKIM, Rspamd live activation,
or production acceptance is established by these fixtures.
