# Adapter error codes

The portal displays stable codes and, for server errors, a request correlation reference. Search the Engine container logs for the complete reference. The API retains its existing structured code, safe detail and field errors for compatibility. No request values, credentials or command contents are written to the diagnostic log.

| Code | Meaning / operator action |
| --- | --- |
| OSW-ADP-001 | Invalid settings or request. Review highlighted fields. |
| OSW-ADP-002 | Saved configuration changed. Reload and review. |
| OSW-ADP-003 | Command unavailable. Review target, release channel, host binding and management availability. |
| OSW-ADP-004 | Target changed. Refresh and review the exact target before copying again. |
| OSW-ADP-005 | HTTPS required. Review trusted reverse proxy configuration. |
| OSW-ADP-006 | Command integrity verification failed. Review Engine manifest and installed build. |
| OSW-ADP-007 | Client command copy failed. Check connectivity, HTTPS and clipboard permission. |
| OSW-AUTH-001 | Administrator permission required. |
| OSW-AUTH-002 | CSRF validation failed. Reload the page. |
| OSW-AUTH-003 | Session expired. Sign in again. |
| OSW-AUTH-004 | Session verification unavailable. Retry when service is healthy. |
| OSW-SYS-001 | Database or service unavailable. Review Engine logs. |
| OSW-SYS-002 | Internal or unclassified server response. Review Engine logs. |
| OSW-NET-001 | Network request failed. Check connectivity. |

Codes are not authorization tokens. Do not retry secret-bearing commands automatically after a target change. This catalog covers adapter configuration and command-copy operations, not all portal APIs.

## Additional command blockers (HTTP 409)

- `OSW-ADP-018` — Mail server configuration missing. Check the saved adapter configuration, the corresponding installation state and Engine logs; do not bypass verification.
- `OSW-ADP-019` — Host binding conflict or invalid evidence. Check the saved adapter configuration, the corresponding installation state and Engine logs; do not bypass verification.
- `OSW-ADP-020` — Installed and target channels disagree. Check the saved adapter configuration, the corresponding installation state and Engine logs; do not bypass verification.
- `OSW-ADP-021` — Verified build manifest unavailable. Check the saved adapter configuration, the corresponding installation state and Engine logs; do not bypass verification.
- `OSW-ADP-022` — Source target is not released for installation. Check the saved adapter configuration, the corresponding installation state and Engine logs; do not bypass verification.
- `OSW-ADP-023` — Engine credential unavailable. Check the saved adapter configuration, the corresponding installation state and Engine logs; do not bypass verification.
- `OSW-ADP-024` — Host integrity requires administrative review. Check the saved adapter configuration, the corresponding installation state and Engine logs; do not bypass verification.

## Managed and legacy state conflicts (`OSW-ADP-033`)

A host-side adapter preflight may report `phase`, a fixed `reason`, an `action`, and a JSON-quoted `paths` array. The list identifies only the fixed legacy artifact paths that blocked the operation. It does not include file contents, configuration values, credentials, or tokens. Inspect every listed path and preserve the managed state; do not remove or ignore artifacts until their ownership and provenance are verified. A single `data/conf/rspamd/plugins.d/opensigweave.lua` candidate is ignored only when it is a zero-byte root-owned regular file with mode `0644` and one link. Acceptance also requires active signed state, while the effective Compose configuration and running Rspamd container must prove the exact parent-directory bind and read-only managed-file overlay. Nonempty files, symlinks, metadata mismatches, missing, duplicate, or unexpected mounts remain blocked with `OSW-ADP-033`.

## Host-side legacy migration inventory (`OSW-ADP-029`)

`OSW-ADP-029` reports an entry whose owner does not match the legacy root-owner rule, the exact UID/GID of the verified running Mailcow Rspamd worker for a Rspamd path, an unreadable ACL record, a nested host mount, an unknown entry, a Docker bind mismatch, a source/quarantine filesystem boundary, or the path that would exceed the 4,096-entry or 256 MiB legacy inventory limits. Mount diagnostics name the Compose, live Docker, or prepare phase and include expected, observed, and missing targets or safe source metadata. The container identity is read from the live `_rspamd` account and translated through that container's `/proc/<pid>/{uid,gid}_map`; UID 101 is not assumed. The owner and POSIX ACL metadata of legacy Rspamd files and directories are recorded and rechecked during migration and rollback. Protected OpenSigWeave storage and the separately verified registration credential remain root-owned. Paths are JSON-quoted so unusual characters cannot disguise the diagnostic. The authenticated registration credential is tracked separately from legacy inventory accounting, but remains in the integrity and rollback record. No other legacy entry is exempt.

Run these read-only commands on the adapter host. They print metadata and names, never file contents:

```sh
root=/var/lib/opensigweave-adapter
failed_path='/path/copied/from/the/OSW-ADP-029/diagnostic'
sudo stat -c 'uid=%u gid=%g mode=%a type=%F path=%n' -- "$failed_path"
sudo getfacl -cp -- "$failed_path"
sudo findmnt -R -T "$root" -o TARGET,SOURCE,FSTYPE,OPTIONS
sudo find -P "$root" -xdev -printf '.\n' | wc -l
```

For a Rspamd owner mismatch, derive the identity from the deployed container without printing its environment or configuration:

```sh
mailcow_root=/path/to/mailcow-dockerized
container_id=$(sudo docker --host unix:///var/run/docker.sock compose --project-directory "$mailcow_root" ps -q rspamd-mailcow)
pid=$(sudo docker --host unix:///var/run/docker.sock inspect --format '{{.State.Pid}}' "$container_id")
sudo docker --host unix:///var/run/docker.sock compose --project-directory "$mailcow_root" exec -T rspamd-mailcow id -u _rspamd
sudo docker --host unix:///var/run/docker.sock compose --project-directory "$mailcow_root" exec -T rspamd-mailcow id -g _rspamd
sudo cat "/proc/$pid/uid_map" "/proc/$pid/gid_map"
```

Interpret the count only after checking `findmnt`; a mount beneath the inventory root must be reviewed and is never ignored by migration. For an owner mismatch, compare the host file's UID/GID with the deployed container identity translated through those maps, and inspect ACLs on the file and parents. Do not change ownership, permissions, ACLs, remove entries, or share raw command output; report only the error code and safe reason. Rspamd-owned legacy files are accepted only in the known Mailcow Rspamd locations. Other legacy resources and protected OpenSigWeave storage remain subject to their existing ownership checks.

## Compose and live mount verification (`OSW-ADP-030`)

The legacy mount inventory is checked twice before migration: first against `docker compose config --format json`, then against the running `rspamd-mailcow` container's Docker inspect mounts. Required legacy targets must be present exactly once as read-only binds whose canonical sources are the verified old-manager paths. Harmless repeated or trailing path separators are normalized. Symlink aliases, `..` path components, missing required targets, writable binds, duplicate targets, stale container labels, mounts nested under or above managed targets, and binds exposing protected storage remain refusals. The diagnostic names the `compose` or `live` phase and reports expected, observed, and missing targets or the mismatched source metadata. A live host snapshot is needed to tell which condition caused a particular report.

The external `/etc/opensigweave-policy` bind is required by the current target adapter. Its lifecycle history has two stages: commit `7b5a15e9` added protected mount primitives and explicitly left installer activation for later; commit `169467e2` wired the mount into the managed `mailcow_setup` activation transaction. Older verified adapter layouts can therefore lack the mount and still keep their policy at the Rspamd `local.d/opensigweave-policy` path. Later managed layouts may already have the external bind. Legacy migration validates these old layouts separately: the policy bind may be absent, or it may be present only with the known old-manager source, read-only mode, and matching Compose/live inventory. This exception is limited to policy-target presence during legacy preflight; active target installations still require the complete current policy and runtime mounts.

After the verified old state is journaled and quarantined, the activation transaction writes a freshly authenticated policy into protected OSW storage, prepares the worker-owned runtime cache, writes the target Compose override, checks the Compose delta, and then recreates Rspamd. The active verifier requires the read-only policy snapshot bind and the separate writable runtime-cache bind. A migration journal records whether the old policy bind existed so rollback restores and validates that same layout; older schema-1 journals imply it existed because their preflight required it. An absent old bind is never copied from an unverified path or silently treated as an active target installation.

## Migration preflight and transaction (`OSW-ADP-030`, `OSW-ADP-031`)

`OSW-ADP-030` marks a preflight or evidence read that could not be verified. `OSW-ADP-031` identifies prepare, Compose delta validation, rollback, finalization, or quarantine cleanup. Both include a stable phase and safe reason; filesystem failures include a quoted path where the operating system supplied one. Recovery permission failures include the path, expected and actual mode, UID, GID, and ACL fingerprints; ACL bytes are never printed. An inventory change during rollback or cleanup includes the first changed path. These codes do not authorize a retry, repair, ownership change, journal edit, or quarantine deletion.

## Mailcow Compose command failures (`OSW-ADP-032`)

Compose failures report `operation`, `stage`, a bounded reason token, `exit_status`, and a read-only follow-up action. The temporary Rspamd configtest stage also reports one allowlisted `diagnostic` token: `temporary_container_initialization_failed` means the temporary command did not reach its wrapper; `rspamd_init_*` identifies a guarded `cjson`/mount setup check; and `rspamd_configtest_failed` means `rspamadm configtest` started and returned failure. Raw Compose and Rspamd output stays suppressed because it can contain resolved environment values, configuration, or secrets. The safe diagnostic remains in the returned error after successful rollback and is included in the combined error if rollback fails. Review the failing stage on the host without copying raw output or changing ACLs. The checks do not modify Mailcow ownership or permissions and do not weaken the existing candidate/live mount comparisons.

For baseline checks, run from a root shell in the Mailcow directory. The wrapper prints only a check label and success or exit status; all Compose output stays redirected. A generated-override candidate is temporary and is not retained after the adapter exits, so use its reported stage to identify the failing validation rather than trying to recreate or edit the temporary file.

```sh
cd /opt/mailcow-dockerized
compose_check() {
  local label="$1" status
  shift
  if env -i PATH="$PATH" HOME=/root LANG=C docker --host unix:///var/run/docker.sock compose "$@" >/dev/null 2>&1; then
    printf '%s: ok\n' "$label"
  else
    status=$?
    printf '%s: failed exit_status=%s\n' "$label" "$status"
  fi
}
compose_check compose_config config --format json
compose_check rspamd_container_query ps -q rspamd-mailcow
compose_check rspamd_version exec -T rspamd-mailcow rspamd --version
compose_check rspamd_identity_uid exec -T rspamd-mailcow id -u _rspamd
compose_check rspamd_identity_gid exec -T rspamd-mailcow id -g _rspamd
compose_check rspamd_configtest exec -T rspamd-mailcow rspamadm configtest
```

Use the following read-only commands for `OSW-ADP-030` and `OSW-ADP-031`. They show mount and filesystem metadata only; they do not print Compose environment values, adapter credentials, or migration-journal contents:

```sh
mailcow_root='/path/to/mailcow-dockerized'
failed_path='/path/copied/from/the/diagnostic'
container_id=$(sudo docker --host unix:///var/run/docker.sock compose --project-directory "$mailcow_root" ps -q rspamd-mailcow)
sudo docker --host unix:///var/run/docker.sock compose --project-directory "$mailcow_root" config --format json \
  | jq -r '.services["rspamd-mailcow"].volumes[]? | [.type, .source, .target, (.read_only // false)] | @tsv'
sudo docker --host unix:///var/run/docker.sock inspect --format \
  '{{.State.Running}} {{.State.Pid}} {{index .Config.Labels "com.docker.compose.project"}} {{index .Config.Labels "com.docker.compose.service"}}' "$container_id"
sudo docker --host unix:///var/run/docker.sock inspect --format \
  '{{range .Mounts}}{{printf "%s\t%s\t%s\t%t\n" .Type .Source .Destination .RW}}{{end}}' "$container_id"
sudo findmnt -R -T "$mailcow_root" -o TARGET,SOURCE,FSTYPE,OPTIONS
sudo findmnt -T "$failed_path" -o TARGET,SOURCE,FSTYPE,OPTIONS
sudo namei -l -- "$failed_path"
sudo stat -c 'uid=%u gid=%g mode=%a type=%F path=%n' -- "$failed_path" "$(dirname -- "$failed_path")"
sudo getfacl -cp -- "$failed_path" "$(dirname -- "$failed_path")"
```

For worker ownership failures, derive `_rspamd` IDs from the deployed container and translate them with the live namespace maps; do not assume UID 101:

```sh
pid=$(sudo docker --host unix:///var/run/docker.sock inspect --format '{{.State.Pid}}' "$container_id")
sudo docker --host unix:///var/run/docker.sock compose --project-directory "$mailcow_root" exec -T rspamd-mailcow id -u _rspamd
sudo docker --host unix:///var/run/docker.sock compose --project-directory "$mailcow_root" exec -T rspamd-mailcow id -g _rspamd
sudo cat "/proc/$pid/uid_map" "/proc/$pid/gid_map"
```

For an `OSW-ADP-031` journal stop, this command prints only the journal phase, layout flag, and top-level inventory names. It does not display saved configuration or credentials:

```sh
sudo python3 -c 'import json; p="/path/to/mailcow-dockerized/data/conf/.osw-adapter-migration/journal.json"; d=json.load(open(p, encoding="utf-8")); print("phase="+str(d.get("phase")), "local="+str(d.get("local")), "entries="+",".join(sorted(d.get("entries", {}))))'
```

Inspect only permission metadata for the exact failed path, the migration quarantine, and the transaction's named targets. This reports saved modes and lifecycle status without decoding or printing before/after file contents:

```sh
migration_journal="$mailcow_root/data/conf/.osw-adapter-migration/journal.json"
transaction_journal="$mailcow_root/data/conf/osw-adapter/transaction.json"
sudo stat -c 'uid=%u gid=%g mode=%a type=%F path=%n' -- "$failed_path" \
  "$mailcow_root/data/conf/.osw-adapter-migration" \
  "$mailcow_root/data/conf/.osw-adapter-migration/journal.json" \
  "$transaction_journal" 2>/dev/null
sudo getfacl -cp -- "$failed_path" "$mailcow_root/data/conf/.osw-adapter-migration" 2>/dev/null
sudo python3 - "$migration_journal" "$transaction_journal" <<'PY'
import json, os, sys
for label, path in zip(("migration", "transaction"), sys.argv[1:]):
    if not os.path.exists(path):
        print(label + "_journal=absent")
        continue
    with open(path, encoding="utf-8") as stream:
        data = json.load(stream)
    print(label + "_journal=present")
    if label == "migration":
        failure = data.get("original_failure") or {}
        print("migration_phase=" + str(data.get("phase")),
              "reference_mode=" + str(data.get("reference_mode")),
              "reference_uid=" + str(data.get("reference_uid", "legacy-unrecorded")),
              "reference_gid=" + str(data.get("reference_gid", "legacy-unrecorded")),
              "original_code=" + str(failure.get("code", "legacy-unrecorded")),
              "original_phase=" + str(failure.get("phase", "legacy-unrecorded")),
              "original_reason=" + str(failure.get("reason", "legacy-unrecorded")))
    else:
        rows = data.get("rows", {})
        for name, row in sorted(rows.items()):
            print("transaction_target=" + name,
                  "journal_mode=" + str(row.get("mode", "invalid")),
                  "before_present=" + str(row.get("before") is not None),
                  "after_present=" + str(row.get("after") is not None))
PY
```

New migration journals record the original failure's safe code, phase, reason, bounded detail, and path before rollback. Journals from older Beta versions may not contain that field, so the first failure can only be recovered from host logs or the operator's captured output. In either case, the migration journal and quarantine are authoritative for recovery and must remain intact.

The supported recovery command is the adapter's built-in `recover` action. It rechecks the journal, verified Mailcow worker mapping, reference mode/owner/ACL, quarantine owner/mode/ACL, file integrity, mount boundaries, and rollback state before restoring a prepared migration or completing cleanup of an activated migration:

```sh
sudo "$mailcow_root/osw-adapter.sh" recover --root "$mailcow_root"
```

Run it only after the read-only diagnostics identify no unexplained permission or ownership drift. If it reports a mismatch, retain the quarantine and journal for host review. Do not use `chmod`, `chown`, edit either journal, move quarantined files, or delete the quarantine as a recovery shortcut.

Keep the migration directory and journal intact until the reported phase and filesystem state have been reviewed. Do not copy, print, or upload the journal.

After a stale-target response, the portal may refresh **non-secret** setup metadata only when the local form has no unsaved changes. It never automatically retries an installation command, changes the host, or copies credentials. A live occurrence still requires its exact code and correlation reference for root-cause confirmation.
