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
