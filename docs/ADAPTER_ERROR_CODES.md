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

## Host-side legacy migration inventory (`OSW-ADP-029`)

`OSW-ADP-029` reports an entry whose owner does not match the legacy root-owner rule, the exact UID/GID of the verified running Mailcow Rspamd worker for a Rspamd path, an unreadable ACL record, or the path that would exceed the 4,096-entry legacy inventory limit. The container identity is read from the live `_rspamd` account and translated through that container's `/proc/<pid>/{uid,gid}_map`; UID 101 is not assumed. The owner and POSIX ACL metadata of legacy Rspamd files and directories are recorded and rechecked during migration and rollback. Protected OpenSigWeave storage and the separately verified registration credential remain root-owned. The path is JSON-quoted so unusual characters cannot disguise the diagnostic. The authenticated registration credential is tracked separately from legacy inventory accounting, but remains in the integrity and rollback record. No other legacy entry is exempt.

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

After a stale-target response, the portal may refresh **non-secret** setup metadata only when the local form has no unsaved changes. It never automatically retries an installation command, changes the host, or copies credentials. A live occurrence still requires its exact code and correlation reference for root-cause confirmation.
