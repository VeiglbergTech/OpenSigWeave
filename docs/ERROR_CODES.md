# OpenSigWeave error-code catalog

Stable error identifiers are intended for operator diagnosis. API failures handled
by the application middleware include `X-OSW-Error-Code` and
`X-OSW-Correlation-ID` response headers. Existing response bodies and status
codes are unchanged. Adapter setup additionally returns the same values in JSON.
Search Engine logs for the complete reference. Never share credentials, raw
request data, or secret-bearing commands.

## General HTTP categories

| Code | Meaning / next action |
| --- | --- |
| OSW-REQ-001 | Invalid or unclassified client request; review request. |
| OSW-REQ-002 | Resource not found; reload and check target. |
| OSW-REQ-003 | HTTP method not supported. |
| OSW-REQ-004 | Conflict; refresh current state before retrying. |
| OSW-REQ-005 | Request too large; review documented limits. |
| OSW-REQ-006 | Unsupported media type. |
| OSW-REQ-007 | Validation failed; review field feedback. |
| OSW-REQ-008 | Rate limit reached; wait according to Retry-After when supplied. |
| OSW-AUTH-001 | Forbidden; check role or security requirements. |
| OSW-AUTH-002 | CSRF check failed; reload the page. |
| OSW-AUTH-003 | Authentication required; verify session or API authentication. |
| OSW-AUTH-004 | Session verification unavailable; retry when healthy. |
| OSW-SYS-001 | Service unavailable; review health and logs. |
| OSW-SYS-002 | Internal or unclassified server error. |
| OSW-SYS-003 | Upstream service failure. |
| OSW-SYS-004 | Upstream timeout. |

## Component-specific catalogs

- [Adapter and browser command errors](ADAPTER_ERROR_CODES.md)
- [Bootstrap and Mailcow permission errors](BOOTSTRAP_ERROR_CODES.md)

HTTP fallback codes categorize status, not the underlying cause. An
unhandled ASGI/server exception or reverse-proxy failure can occur outside
this middleware. This is the first shared diagnostic layer, not a claim that
every operation has a distinct domain-specific code or that all portal
notifications have been migrated. Adapter command failures still require an
actual returned code/reference from the affected installation.
