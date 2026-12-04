# Engine service boundary

**Status:** Implemented; deployed beta candidates are promoted only from fully green `dev` commits  
**Scope:** One framework-independent signature-selection and rendering service shared by every transport adapter. For Release 2 this interface is **internal**; no public adapter compatibility guarantee or SDK is provided. See [the private internal adapter contract](INTERNAL_ADAPTER_CONTRACT.md).

## Current implementation

The extraction is implemented in these components:

- `core/engine_contract.py` defines immutable `SignatureEngineRequest` and `SignatureEngineResult` objects, the shared sender/request normalizer and the transport-neutral `SignatureEngineError`.
- `core/engine_service.py` contains `SignatureEngineService.resolve()`. It owns domain and override policy, selector checksum validation, identity lookup, rule evaluation, group selection, asset retrieval, sanitization and rendering.
- `main.py` provides `resolve_signature_engine()`, which constructs the service with the application-owned identity resolver and signature file store. The SQLAlchemy session is passed per call.
- The versioned HTTP endpoint and legacy Rspamd endpoint are thin wrappers around that same service.
- The Stalwart DATA hook authenticates its own Bearer token and calls the shared service directly. It no longer fabricates a FastAPI `Response`, calls the HTTP handler or passes the internal `ENGINE_API_KEY`.

The service module does not import FastAPI, inspect HTTP request/response objects, authenticate transport credentials or read process environment variables. Identity resolution and signature storage are constructor-injected dependencies.

## Contracts

`normalize_engine_request()` validates and normalizes the envelope sender and carries an optional concrete signature name/checksum selector in an immutable request. Invalid sender addresses are rejected. The retired AUTO/INTERNAL/PROFESSIONAL modes are **not** engine inputs. Adapters may strip old mode headers for cleanup, but mode values never select a signature. Selector checksum validation remains in the service.

The result contract preserves the established response fields:

- `html`
- `inject_on_replies`
- `trim_whitespace`
- `strip_device_signatures`

`SignatureEngineResult.to_payload()` is the single JSON serialization definition for those fields. No adapter may create a second selection or rendering implementation. A zero-length `html` is the legacy **no-signature** result, not a transport failure. The [internal adapter contract](INTERNAL_ADAPTER_CONTRACT.md) distinguishes `SIGNATURE_SELECTED`, `NO_SIGNATURE`, `UNCHANGED`, `SIGNATURE_APPLIED` and `TECHNICAL_ERROR`. Only the adapter may claim final MIME mutation; the core cannot claim SMTP acceptance or DKIM success.

## Behavior and persistence invariants

The extraction preserves the existing decision order and persistence boundaries:

1. Reject inactive or unknown domains and administrator-disabled user overrides with an empty result.
2. Validate explicit concrete-signature selectors using the four-character SHA-256 checksum **and** the current signature/domain assignment before automatic policy. Missing, stale, malformed, ambiguous or foreign-domain selectors **fall back** to the ordinary schedule/rule policy instead of becoming an untrusted no-signature override. Legacy mode selectors have no effect.
3. Prefer an exact-domain signature-name match; use a global signature only when no exact-domain match exists, and reject ambiguous matches.
4. When there is no explicit selector, apply the highest-priority active schedule for the domain. A schedule may target one signature or one group.
5. Without an active schedule, apply a permitted personal override.
6. Otherwise evaluate persisted rules in deterministic precedence (active time-window rules first, then descending priority and stable rule ID). A rule targeting an inactive/deleted or foreign-domain signature/group cannot veto a lower-priority eligible rule. An explicit `NONE` rule remains final. When no eligible rule matches, **return no signature**: legacy domain master templates are stored for migration compatibility, **not** silently used as a fallback.
7. Select eligible, enabled group members with positive weights. Exclude the previously selected signature when another eligible member exists; a one-member group may repeat. Keep selection state per provider-namespaced immutable principal and group in the caller's PostgreSQL transaction (`SELECT FOR UPDATE`), with preview reads deliberately nonmutating.
8. Sanitize stored HTML and nested group fragments before rendering; keep profile values autoescaped.
9. Keep rotation changes pending until rendering succeeds; an adapter may defer the commit until its final message mutation succeeds.

The selection repositories flush rotation updates but never commit them. By default, the service commits only after the complete signature (including nested group fragments) has rendered successfully. Callers may pass `commit_selection=False` to keep rotation updates pending while an adapter performs its final message mutation. The Stalwart hook uses this mode and commits only when it returns a `replaceContents` modification; signed, malformed, already-injected or otherwise unchanged messages roll back the pending rotation. On an exception, the caller must roll back or close the session before reusing it. Direct service tests cover render-failure rollback and deferred commit ownership.

These safety refinements are covered by explicit selector-fallback and scoped-rule regression tests. Do not silently change selector/schedule precedence, sanitization, template behavior or the default commit policy as part of adapter work. Any future change to these invariants requires explicit regression tests.

## Reply signature placement

Signature placement is performed by the transport adapter after the shared engine
has selected and rendered the signature. It is deliberately separate from signature
selection and template rendering.

- Python adapters use `core/signature_placement.py` to recognise common plain-text
  reply separators (English and German Outlook headers, "On … wrote:", "Am … schrieb:",
  original-message separators and quoted `>` lines) and HTML quote containers
  (Gmail/Yahoo quote wrappers, Outlook reply containers, Mozilla cite prefixes,
  `blockquote` and related markers).
- Stalwart uses this detector for both `text/plain` and `text/html` MIME parts.
- The Rspamd Lua adapter already has native equivalents for its client-specific
  splitter patterns and inserts before the earliest recognised boundary.
- If no known boundary is found, adapters retain the safe end-of-body fallback.
  Detection is heuristic: unknown client markup cannot be guaranteed, so the
  implementation must never claim perfect quote-boundary recognition.
- Signed/encrypted MIME content remains untouched according to the existing
  adapter safety policy.

This behaviour is covered by placement unit tests and Stalwart MIME-adapter tests.
New adapters must implement the same placement contract rather than blindly
appending after the complete conversation.

## Transport boundaries

### HTTP engine endpoint

`GET /api/v1/engine/signatures/{url-encoded-envelope-sender}` validates `X-Engine-Key`, normalizes the request, calls the shared service and serializes the typed result. It returns `Cache-Control: no-store, private`. The legacy `GET /api/signature/{email}` route remains an alias for existing Rspamd installations.

Current typed engine error mapping:

| Engine error | HTTP status |
|---|---:|
| `INVALID_STORED_RULE` | 500 |
| `INVALID_TEMPLATE` | 422 |
| Missing signature/version metadata or unavailable assets | 503 |

Malformed sender input is rejected with HTTP 400 before service invocation. Unexpected exceptions are not converted into empty signatures.

### Stalwart MTA hook

`POST /api/v1/adapters/stalwart/mta-hook` validates `STALWART_HOOK_TOKEN`, requires DATA-stage context, and obtains the sender from the SMTP envelope. It normalizes the same request contract and invokes `resolve_signature_engine()` directly, then translates the result into Stalwart message modifications.

The hook does not use `ENGINE_API_KEY`; its Bearer token authenticates the hook transport only. Presence of an authenticated SASL login is not proof that the principal may send as the envelope sender. Stalwart's SMTP authorization policy must enforce aliases and delegated send-as before the hook runs. Rotation changes remain uncommitted until MIME rewriting produces a `replaceContents` modification; otherwise the hook rolls them back.

Engine errors are translated through the same safe error mapping as the HTTP adapter. They must never be mistaken for an empty signature.

### Remote adapters

Rspamd and other separate-process/host adapters use the versioned HTTP endpoint and `X-Engine-Key`. In-process adapters call the shared service through the application boundary. Both paths must consume the same result contract and business logic.

## Remaining verification and release gates

- Keep direct service tests alongside HTTP-route and Stalwart contract tests.
- Verify parity for default templates, explicit concrete-signature selectors, body markers, user overrides, persisted rules, group selection, missing assets, template failures and transaction rollback.
- Run the complete CI suite, including static security checks, migrations, Docker smoke tests and encrypted backup/restore.
- Stalwart remains experimental until isolated SMTP/DKIM end-to-end tests cover the complete filter chain, sender spoofing/alias authorization, MIME edge cases, retries and duplicate prevention.
- Do not infer production readiness or deployment from CI success. No live deployment is part of this refactor.
