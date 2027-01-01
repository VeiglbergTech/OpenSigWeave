# Mailcow ACL trust boundary and protected activation

Issue: [#66](https://github.com/VeiglbergTech/OpenSigWeave/issues/66). ACL implementation history: [#77](https://github.com/VeiglbergTech/OpenSigWeave/pull/77) (merged into `dev`).

## Reproduced host layout

The Mailcow root `/opt/mailcow-dockerized` and its ancestors can be owned by `root:root` and have mode `0775`, with a named-user access ACL and inheritable default ACL for an administrator. An empty explicit group-0 member list does **not** make the named-user ACL safe. The ACL mask is material: the same `rwx` entry can be effectively read-only if its mask removes write permission.

## Non-negotiable boundary

A principal with effective write access to any ancestor of a path can rename or replace that path, regardless of the owner and mode bits shown by `stat` for the final file. Root executing a file from such a directory, reading root-sensitive secrets from there, or running `docker compose` against replaceable project inputs grants the writer a privilege-escalation opportunity. Simply placing a `0600` file below that ancestor does not protect it.

- Do **not** change existing Mailcow ownership, permissions or ACLs automatically.
- Do **not** treat a web-form acknowledgement, an admin display name, group `root` as a label, or a remembered user ID as independent proof that its owner is root-equivalent.
- Keep OSW secrets, publisher trust, backup/recovery state and executable release artifacts under a separately established **root-controlled** path with root-controlled ancestors. A pathname under Mailcow is not root-controlled merely because its last component is root-owned.
- Treat `docker compose config` as parsing untrusted project data when its directory is ACL-writable. The resulting configuration must not be used by a privileged Docker client until it has been resolved and verified against a protected input/snapshot with no replaceable dependencies.
- For activation, avoid later re-opening verified paths by name in a writable directory. Use directory-file-descriptor-relative, no-follow and inode-checked operations and a root-controlled staging location. Explicitly handle symlinks, parent renames, inherited default ACLs, mount aliases and alternate Compose inputs (including environment files and includes).
- Reject with a path-specific `OSW-BST-002` reason when the trust or atomic activation conditions cannot be proved. Do not retry commands or weaken integrity, publisher, release and rollback checks.
- Revalidate effective named-user/group write ACLs on the **opened file descriptor** before reading protected managed files. Root-equivalent Docker membership must be rechecked rather than cached across security checks; otherwise revoked rights may remain erroneously approved.
- Traverse protected managed-file paths through pinned directory descriptors using `O_DIRECTORY | O_NOFOLLOW` for every ancestor, then open the final inode with `O_NOFOLLOW`. A filename-only `O_NOFOLLOW` check is insufficient when a parent can be renamed or replaced.

## Credential and Compose execution boundary

The current Mailcow Rspamd block writes an `engine_api_key` value into
`data/conf/rspamd/rspamd.conf.local`. Even if that file itself is mode
`0600`, a non-root principal with write access to one of its parent
directories can replace the pathname and potentially recover the key during
a privileged update/rewrite. Simply moving OSW's original key file to
`/etc` does not fix that second copy.

A complete non-root-equivalent ACL mode must therefore **both**:

1. Keep the manager, signing trust, backups, history, journal and credentials
   under independently root-controlled ancestors, and deliver secrets to
   Rspamd through a deliberately scoped, read-only mechanism that does not
   leave an equivalent credential in an ACL-writable Mailcow file.
2. Avoid invoking privileged `docker compose` against replaceable project
   YAML, environment files, include/extends sources or other indirect inputs.
   A stable, verified, root-owned snapshot and a no-race activation mechanism
   are required. Merely checking a hash and later re-opening the original
   file by name is not sufficient.

A protected first-use key-staging primitive additionally requires a private
root-controlled host parent and creates a single 0644 read-only-container
credential under that parent, with an exclusive no-clobber publication.
Integrity-bound staged-key verification and rollback primitives now also
reject untracked changes, invalid key formats and unexpected permission modes.
The rollback step never unlinks a key that no longer matches the recorded
digest. Effective Compose verification also rejects other services and named
volumes that alias the OSW policy source; if a staged key is present it guards
the private parent as well. This is not a substitute for journaling or a
protected Compose snapshot.

## Fresh installation: optional protected Engine key

An explicitly selected `--protected-engine-key` option in the signed
bootstrap or direct adapter manager installs a new managed Mailcow adapter
with a **separate** key mount, never reusing the ordinary policy directory.
It is accepted only for fresh installs; existing installations are not
silently migrated.

The installer creates a root-owned 0700 private host parent at
`/var/lib/opensigweave-adapter/private` if absent, exclusively stages the
key under `engine-key/engine.key`, and records a SHA-256 integrity digest.
A v7 recovery snapshot journals the intended key digest **before** the
file is created and retains its previous value, so failed installation
can remove only the exact staged key.

The Rspamd managed block uses
`engine_api_key_file = "/etc/opensigweave-key/engine.key"` from the first
prepare step; no transient inline key is written. Activation includes and
verifies the dedicated read-only bind mount and then checks Rspamd.
Subsequent updates and repairs verify the staged key and keep its identity.
The original protected host key under `/etc/opensigweave-mailcow` remains
available to the root-owned policy synchronization timer.

**Not yet covered:** secure migration of existing installations and
independently verified root-controlled Compose snapshots for environments
where non-root-equivalent principals can replace Mailcow project inputs.
The CLI flag does not bypass the existing `OSW-BST-002` ACL safety gate.
Beta host verification is still required.

Until both conditions and migration/recovery are implemented and tested,
**non-root-equivalent ACL writers must continue to be rejected**. This is an
intentional security boundary, not a cosmetic installer preflight bug.

## Existing-installation migration preflight

The `osw-adapter migration-check --json` read-only action now verifies an
already-activated external-policy installation before any prospective key
migration: installed files and trusted state, active container and policy
mount, the original Compose override digest, the existing managed inline
configuration, the key source, clean transaction state, private destination
ancestry and cross-service/named-volume isolation. It returns eligibility
metadata only; it never includes the key, changes host files, stages a key
or recreates Rspamd.

Passing preflight is **not** permission to bypass the protected Compose
trust boundary. On a previously activated, independently trusted installation,
the explicit `osw-adapter migrate-key` command now performs a journaled
cutover after an administrator approves it. It repeats preflight immediately
before any mutation, computes exact old/new Compose and Rspamd block hashes,
stages a dedicated key, and replaces only the verified OSW-managed Compose
override and configuration block.

The v7 journal retains the old override and inline configuration, new
key digest and both override hashes. Before Rspamd recreation, a failure
restores the original files and removes only the verified staged key. An
uncertain container recreation **retains the journal**: run
`osw-adapter recover` explicitly after inspecting the host. Recovery
reinstates the prior Compose override and configuration, recreates the old
Rspamd runtime where required, then discards the staged key after the old
runtime is verified. Unrelated or modified resources cannot be adopted.

A successful cutover verifies the new bind mount and its readability as the
`_rspamd` worker, validates the configuration and leaves SMTP acceptance
unverified until a real beta host test. Downgrading to a previous adapter
release without protected-key support is blocked instead of silently
restoring an inline secret.

This is **not** general ACL trust-boundary support: non-root-equivalent writers
to the Mailcow project are still rejected. The separate root-controlled
Compose snapshot/cutover architecture needed to support them remains open.

## Root-approved Compose snapshot and privileged command isolation

The adapter now ships the signed `mailcow_compose_snapshot.py` helper.
Its first-use approval consumes a **separately reviewed, root-owned,
SHA-256-pinned, fully resolved Compose JSON** document, not Mailcow's
ACL-writable project YAML. Approval is deliberate and cannot adopt an
existing or modified receipt, configuration or protected `.env` file.
The approved material lives under
`/var/lib/opensigweave-adapter/private/compose-snapshot` (0700).
A SHA-256 approval receipt binds it to the exact Mailcow root and project.

For a root-run approval from a trusted copy of this source tree:

```bash
python3 -m scripts.mailcow_compose_snapshot \
  --root /opt/mailcow-dockerized \
  --candidate /root/reviewed-mailcow-compose.json \
  --sha256 <approved-64-character-sha256>
```

The candidate must be placed independently under a root-owned protected
ancestor and reviewed *before* approval. Do not generate or approve one by
blindly running Docker Compose as root against a writable Mailcow directory.

When an approval is present, OpenSigWeave's central Compose runner,
effective configuration inspection, container lookup, bootstrap discovery
and compatibility probes use explicit `-f`, `--project-directory` and
`--env-file` values referencing the protected snapshot. Other Mailcow
Compose override files and implicit environment files are not selected.
Any changed/missing approval material fails closed. Validation rejects
indirect Compose includes, build contexts, service `env_file`, variable
interpolation, privileged Rspamd configuration, unresolved bind paths,
Docker socket mounts and aliases of private OSW storage outside the
one expected Rspamd read-only Engine key mount.

An expressly reviewed replacement can use
`--replace-previous-sha256 <existing-approved-sha256>` with a new
candidate and digest. The transactional snapshot lifecycle provides:

- **Exclusive concurrency control:** mutating operations (`approve`, `replace`,
  `recover_replacement`, `rollback`) acquire a non-blocking exclusive host lock
  (`.transaction.lock`, mode `0600`, `O_NOFOLLOW`) and fail closed with
  `OSW-SNP-006` on contention.
- **Pre- and post-update integrity verification:** every transition verifies
  directory privacy, rejects symlinks, validates the Compose JSON schema and
  security rules, and confirms SHA-256 digests before and after mutation
  (`OSW-SNP-001`).
- **Atomic activation and automatic rollback:** `replace()` journals the
  previous snapshot and receipt into `replace-pending.json` before swapping
  `compose.json` and `approval.json` atomically. If post-update verification or
  an activation callback fails, the previous snapshot is restored automatically
  (`OSW-SNP-003`) and the previous verified generation is retained for explicit
  `--rollback` (`OSW-SNP-004` on missing/conflicting backup).
- **Durable transaction logging:** all lifecycle transitions are appended to
  `transactions.jsonl` (`0600`, `O_NOFOLLOW`, `fsync`) with timestamps,
  transaction IDs, old/new SHA-256 digests, and error codes — never credentials
  or Compose payloads.
- **Crash recovery and lifecycle gating:** while `replace-pending.json` exists,
  all Compose commands and `mailcow_setup` lifecycle operations (`install`,
  `update`, `repair`, `rollback`, `status`) fail closed with `OSW-SNP-002`.
  Both `--recover-replacement` and `osw-adapter recover` restore only the exact
  verified previous generation.
- **Read-only stale snapshot detection:** approvals record SHA-256 fingerprints
  of tracked Mailcow configuration files (`docker-compose.yml`,
  `docker-compose.override.yml`, `mailcow.conf`) using `O_NOFOLLOW` without
  executing Compose or modifying Mailcow permissions/ACLs. `--verify` and
  `--status` detect drift (`OSW-SNP-005`) while remaining backward-compatible
  with earlier 3-key receipts.

**The snapshot is deliberately not automatic ACL permission approval.**
Existing Mailcow directory/adapter-runtime integrity guards (`OSW-BST-002`)
remain active. Additionally, every change to the Compose project requires an
explicitly reviewed, re-approved snapshot. No existing Mailcow permissions or
ACLs are changed.

## Protected Rspamd runtime isolation and architectural trust boundary

`adapters/mailcow/mailcow_rspamd_runtime.py` isolates OpenSigWeave's static executable
Lua modules under `/var/lib/opensigweave-adapter/rspamd-runtime` (mounted
read-only at `/etc/opensigweave-runtime`) with a root-only SHA-256 manifest at
`/var/lib/opensigweave-adapter/private/rspamd-runtime-manifest.json` (`0600`):

- **Protected components:**
  - Static OSW Lua modules (`opensigweave.lua` and sibling modules) verified by
    SHA-256, `O_NOFOLLOW`, directory-ACL checks (`OSW-RSP-001`), and prepended
    in `package.path` ahead of `/etc/rspamd/lua` so writable Mailcow Lua
    directories cannot shadow OSW sibling modules.
  - Dynamic domain policy store (`/var/lib/opensigweave-adapter/policy` ->
    `/etc/opensigweave-policy:ro`) and Engine API key
    (`/var/lib/opensigweave-adapter/private/engine-key` ->
    `/etc/opensigweave-key:ro`) verified against mount aliasing, overlapping
    targets, writable mounts, and cross-service exposure (`OSW-RSP-002`).
  - Rspamd configuration audit rejecting untrusted `.include` directives,
    dynamic Lua path overrides (`OSW-RSP-003`), and unauthorized OSW policy
    modifications such as `fail_closed = false` or inline keys (`OSW-RSP-004`).
  - Container-state reconciliation (`activate_rspamd_container` and
    `rollback_activate`) ensuring Compose snapshot replacement and rollback
    reconcile both files and running container state.

- **Fundamental architectural blocker (same-process Rspamd boundary):**
  - A read-only bind mount protects OSW's static files from direct tampering,
    **but it does NOT establish a complete security boundary against an
    untrusted writer to Mailcow's ACL-writable `data/conf/rspamd`**.
  - Because Mailcow runs Rspamd as a single `_rspamd` process loading
    `/etc/rspamd` (`data/conf/rspamd`), any principal who can write
    `rspamd.conf.local`, `local.d/`, or `lua/` executes arbitrary Lua **inside
    the same OS process** that holds read access to
    `/etc/opensigweave-key/engine.key` and processes mail.
  - **Consequence:** `OSW-BST-002` **remains active** for untrusted
    non-root-equivalent ACL writers on Mailcow's `data/conf/rspamd`. Full
    isolation against an untrusted `data/conf/rspamd` writer requires either
    (1) restricting write access to `data/conf/rspamd` to trusted Mailcow
    administrators, or (2) moving OSW signing and key handling out of the
    Mailcow Rspamd process into a separately approved isolated milter/proxy
    service.

## One-time adapter registration and per-adapter credentials

To eliminate global `ENGINE_API_KEY` distribution and remove the need for host-level Linux administrator ACL allowlists (`authorize-mailcow-admin`), OpenSigWeave uses a short-lived, single-use registration flow:

1. An authorized OpenSigWeave administrator generates a short installation command via `POST /api/admin/mail-adapter-command`.
2. The Engine issues a 10-minute, single-use registration token (`oswreg_...`) bound to the derived `adapter_id`, `adapter_type`, `target_root`, and `config_revision`, stored only as a salted PBKDF2-HMAC-SHA256 digest.
3. The administrator receives a three-line command without a token and a separate, no-store one-time token. The command downloads `osw-adapter.sh` over HTTPS, verifies its exact SHA-256 digest, and runs it. When a token is required, the script reads it from `/dev/tty` with terminal echo disabled; it never enters shell history, argv, the environment, URLs, or logs. The older `--registration-token-stdin` interface remains available for compatibility.
4. `osw-adapter.sh` redeems the token atomically at `POST /api/v1/adapter/register` for a dedicated, narrowly scoped adapter credential (`oswadp_...`) bound to that adapter's identity and `target_root`. Install and ordinary repair reuse a saved credential; explicit credential replacement uses a repair command marked `--replace-credential` and activates a new credential while revoking the previous one.
5. The adapter secret is persisted atomically in root-only `0600` host storage under `/var/lib/opensigweave-adapter/private/` (outside ACL-writable Mailcow directories), with any inherited ACLs stripped.
6. Mailcow ownership, permissions, and ACLs are never modified. A layout with named-user or default ACL writers is accepted only when every effective writer is independently verified as root-equivalent under the trust rules above; otherwise preflight rejects the affected path with `OSW-BST-002`. World-writable directories, symlinks, non-root ownership, and unsafe OSW-owned secret directories remain strictly rejected.

Administrative lifecycle and uninstallation:
- **View credential status:** `GET /api/admin/mail-adapter-credentials` (metadata only; secret values are never returned).
- **Replace credentials:** `POST /api/admin/mail-adapter-credentials/{credential_id}/replace` issues a one-time replacement token that atomically revokes the previous credential upon activation.
- **Revoke credentials:** `POST /api/admin/mail-adapter-credentials/{credential_id}/revoke`.
- **Uninstall (`osw-adapter.sh uninstall`):** removes active integration while preserving reinstall-compatible configuration.
- **Full removal (`osw-adapter.sh uninstall --all`):** attempts narrowly scoped self-revocation (`POST /api/v1/adapter/revoke`), removes local integration and protected host secret files even if the Engine is unreachable, and emits `OSW-ADP-028` with the `adapter_id` if remote revocation could not be confirmed.
- **Legacy migration:** Existing installations using `ENGINE_API_KEY` remain backward-compatible until re-registered via a freshly generated installation command; administrators should rotate `ENGINE_API_KEY` once all legacy adapters have migrated.
- **Accepted Rspamd trust boundary (Option C):** OpenSigWeave retains the existing single-container Mailcow Rspamd architecture without an additional proxy, sidecar, or Milter. Because `rspamd-mailcow` executes Lua modules in a single process, arbitrary Lua execution within `rspamd-mailcow` (e.g., by a writer with write access to `data/conf/rspamd`) can expose **that adapter's** dedicated credential. Per-adapter credentials still prevent exposure of the global `ENGINE_API_KEY`, block cross-adapter and administrative API access, and can be individually revoked or replaced at any time.

## Implementation stages and acceptance

1. **Implemented in PR #77 and merged into `dev`:** classify effective named-user/group ACL writers, ACL masks and default ACLs, and report the rejecting path; validate protected Mailcow and Compose inputs before root-run Compose operations. An ACL writer is accepted **only when already independently root-equivalent through a verified root-owned, root-served Unix Docker socket, unrestricted rootful Docker daemon without authorization plugins or user namespaces, and actual OS group membership**, or a root-only GID-0 group. A user name, web checkbox, or ordinary sudo group alone never authorizes an ACL writer. A daemon with non-root peer credentials fails closed. This narrow host authorization does not imply a general safe protected activation design.
2. **Required:** isolate all sensitive managed storage and releases from writable Mailcow ancestors, with explicit migration/recovery for previously installed local storage; reject stale or untrusted symlink references. Existing sites may remain on their current layout only when the boundary is safe.
3. **Required:** replace root-privileged Compose operations that implicitly consume ACL-writable Mailcow sources with verified, root-controlled Compose input snapshots and audited activation. Restore Mailcow project identity and relative paths safely without reading unapproved includes, mounts, env files or secrets.
4. **Live acceptance and issue closure:** exercise install/update/repair/recover and rollback with real Linux POSIX ACLs, root-only storage, controlled file-replacement races, malicious unprivileged ACL writers, trusted/non-trusted principal scenarios, and the affected beta host. affected beta deployment SMTP/DKIM acceptance is required before Stable promotion and before closing Issue #66. Synthetic CI does not establish live acceptance. This host acceptance does not gate Dev integration or normal CI-gated Beta promotion.
5. **Dev integration and Beta promotion:** verify exact-state CI (including Security Audits), then merge into `dev` by **squash and merge**. The existing automation may fast-forward `beta` after its exact-SHA checks pass. Never manually advance `beta`.

**Current operator action:** no Mailcow ACL changes are needed for diagnostics. Do not run installer workarounds that bypass `OSW-BST-002`. The named-user ACL layout can pass the principal check only if it is **already** authorized for a root-served Docker daemon. Do not add a user to the Docker group merely to make the installation pass: that independently grants root-equivalent host privileges. The remaining protected activation and migration stages still require validation on the actual beta host.
