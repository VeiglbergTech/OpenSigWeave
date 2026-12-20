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

`OSW-ADP-029` reports either an entry whose owner UID is not the expected root UID, or the path that would exceed the 4,096-entry legacy inventory limit. The path is JSON-quoted so unusual characters cannot disguise the diagnostic. A registration credential proven against the authenticated Engine exchange is recorded separately from legacy inventory accounting, but remains in the integrity and rollback record. No other entry is exempt.

Run these read-only commands on the adapter host. They print metadata and names, never file contents:

```sh
root=/var/lib/opensigweave-adapter
failed_path='/path/copied/from/the/OSW-ADP-029/diagnostic'
sudo stat -c 'uid=%u gid=%g mode=%a type=%F path=%n' -- "$failed_path"
sudo getfacl -cp -- "$failed_path"
sudo findmnt -R -T "$root" -o TARGET,SOURCE,FSTYPE,OPTIONS
sudo find -P "$root" -xdev -printf '.\\n' | wc -l
```

Interpret the count only after checking `findmnt`; a mount beneath the inventory root must be reviewed and is never ignored by migration. For an owner mismatch, inspect the path and its ACL locally, including parent directories. Do not change ownership, permissions, ACLs, remove entries, or share raw command output; report only the error code and safe reason.

After a stale-target response, the portal may refresh **non-secret** setup metadata only when the local form has no unsaved changes. It never automatically retries an installation command, changes the host, or copies credentials. A live occurrence still requires its exact code and correlation reference for root-cause confirmation.
