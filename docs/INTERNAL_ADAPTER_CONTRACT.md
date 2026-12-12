# Release 2 — private engine / mail-adapter contract

> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


**Status:** Internal Release-2 boundary, not a public API, stability guarantee or
universal mail-server support promise. See `core/adapter_contract.py`,
`core/engine_contract.py`, `core/engine_service.py`, and the audited
canonical [mail architecture](MAIL_ADAPTER_ARCHITECTURE.md).

## Scope and compatibility

Existing adapters keep using the same `GET /api/v1/engine/signatures/{email}`
JSON response fields (`html`, `inject_on_replies`, `trim_whitespace`,
`strip_device_signatures`). The legacy `/api/signature/{email}` alias
remains available to deployed Rspamd installations. Both paths still require
the protected `X-Engine-Key`; neither path is a public third-party SDK.
The version prefix in the HTTP URL does not imply a public V2 protocol.

Python's **internal** `prepare_adapter_context()` validates contract version
`1`. Missing optional metadata uses the defined legacy-compatible defaults.
Unknown versions (including `2`, strings or booleans) fail explicitly with
`UNSUPPORTED_CONTRACT_VERSION`; no automatic downgrade or silent capability
fallback. Do not send internal context/metadata through the current Mailcow
HTTP endpoint without a separate compatibility review and adapter upgrade.

## Trust boundaries and metadata

| Field | Source and invariant | Current release state |
| --- | --- | --- |
| `authenticated_principal` | Trusted MTA-authenticated login; bounded, nonempty, never sourced from a message header | Required for normal submission |
| `envelope_sender` | Trusted SMTP envelope, normalized and bounded by shared `normalize_engine_request()` | Required for engine selection |
| `header_from` | **Untrusted informational value**; may differ from envelope, never grants sender authorization | Optional, bounded; never an auth fallback |
| `domain` | Derived from normalized envelope sender, never a caller-controlled independent domain | Required internally |
| `message_kind` | `new`, `reply` or `forward`, determined by trusted adapter parsing and capabilities | Supported authenticated classes |
| `system`, `dsn`, `bounce`, `inbound` | Require an independently reviewed sender/provenance and safe routing contract | **Explicitly unsupported**, not auto-signed |
| `correlation_id` | Optional bounded opaque diagnostic ID, **not** a proof of processing or deduplication | Optional; never trust it for exactly-once |
| `signature_name` / `signature_code` | Optional requested selector passed to engine; checksum validation remains in engine service | **Not** proof of actual selected signature ID |
| `selected_signature_id` | Optional internal **actual catalog ID**, populated after Engine resolution for catalog-based signatures | Absent for personal overrides, freeform previews, or no-signature results; never serialized to existing HTTP JSON |
| `selection_source` | Optional internal origin: explicit selector, schedule, personal override, rule group, rule signature, or preview | Provides provenance, not SMTP success or an authorization decision |
| `adapter_name` / `adapter_version` | Bounded internal adapter identity and version label | Currently Stalwart marked experimental; not mail-server release certification |
| `contract_version` | Internal version 1 only | Explicit version rejection |
| `capabilities` | Advertised subset of supported MIME/features; unsupported requests fail, not silently enabled | See below |

**Send-as authorization is the MTA's job.** A valid Engine API key or SASL
login alone does not establish that the account may use an arbitrary envelope
sender. Mailcow/Postfix must enforce sender-login mappings/aliases; Stalwart
must enforce equivalent policy before DATA-stage hooks. The Engine is not a
second independent SMTP authorization authority.

## Capabilities

The internal `AdapterCapabilities` model supports exactly:
`text/plain`, `text/html`, `reply_placement`, `forward_placement`,
and `cid_images`. A capability must be explicitly present before an adapter
requests it. This is *negotiation/validation*, not an instruction to blindly
rewrite unsupported MIME or an assertion that all mail platforms support the
same capabilities. Reply/forward processing needs explicit placement support.

Signed/encrypted, attached/embedded, malformed or unsupported messages remain
subject to each adapter's parser and safe skip/failure rules. The MIME layer
owns mutation, boundaries, DKIM ordering and size checks. The core must not
import Mailcow, Postfix, Rspamd, PyMilter or transport-specific SMTP responses.

## Unambiguous outcomes

`AdapterOutcome` defines five mutually exclusive states:

| Status | Meaning | Permitted action owner |
| --- | --- | --- |
| `NO_SIGNATURE` | Engine successfully evaluated policy, but returned empty HTML | Adapter decides whether unmodified delivery is valid |
| `SIGNATURE_SELECTED` | Engine returned nonempty rendered HTML; **not yet modified, queued or DKIM signed** | Adapter still must validate and mutate MIME |
| `UNCHANGED` | Adapter intentionally left a message byte-identical (e.g. protected MIME or reply policy), with bounded skip code | Adapter must not report signing success |
| `SIGNATURE_APPLIED` | Adapter actually completed a safe MIME/body rewrite after a selected signature | Adapter determines delivery and future retries |
| `TECHNICAL_ERROR` | Explicit safe machine code and category, never collapsed to empty HTML or an intentional skip | Adapter's configured failure policy maps to SMTP reject/tempfail/pass where supported |

Internal failure categories are `authentication`, `invalid_input`,
`unsupported_capability`, `policy`, `engine`, `mime`, and `transport`.
The core communicates **what happened**; the mail-server-specific adapter
determines **how SMTP responds**. `AdapterOutcome.applied()` refuses an
empty selected signature; invalid outcome field combinations are rejected.

The internal `SignatureEngineResult` also carries optional
`selected_signature_id` and `selection_source`. The real catalog ID is
available only when an actual catalog signature was selected; a user override
or preview has no such ID. `AdapterOutcome.from_engine()` preserves these
fields, and `AdapterOutcome.applied()` may be called only after actual MIME
mutation. Both internal metadata fields are excluded from `to_payload()`. The `applied()` transition additionally requires `mutation_verified=True` from the transport after a real `replaceContents`/MIME rewrite; selection alone cannot be promoted to an applied result.

The existing HTTP Engine wire response remains unchanged to protect deployed
adapters. Its empty HTML is the legacy `NO_SIGNATURE` encoding; HTTP
4xx/5xx are technical errors and **must not** be converted into that state.
Whether a message was intentionally left unmodified is known only after
the adapter's MIME/placement evaluation, not by the Engine alone.

## Idempotency, replay and transaction boundary

- Selection/rotation is owned by the shared Engine/transaction and is
  serialized for concurrent senders in PostgreSQL. `commit_selection=False`
  keeps rotation pending when the adapter must first attempt a rewrite.
- The Stalwart in-process hook commits only after `replaceContents`;
  all other outcomes roll back. The normal Mailcow HTTP adapter keeps
  its existing behavior until separately approved implementation work.
- Neither correlation IDs nor client-controlled headers/comments are trusted
  idempotency receipts. Exact-once across independent SMTP resubmissions
  **is not guaranteed**. Retries need trusted queue/transaction identity and
  an explicit versioned persistence design before claiming stronger semantics.
- Do not retry a technical error as if it were a deliberate no-signature policy.
  The adapter applies its configured Enabled/Disabled behavior; monitoring,
  health checks and alert delivery do not become SMTP enforcement.

## Bounds and security

- Envelope sender is bounded to 254 UTF-8 bytes, local part to 64 bytes.
  CR/LF, controls, whitespace inside, malformed domains and path/query
  delimiters are refused. Requested marker name/code and other metadata
  are bounded and non-control-bearing.
- Authenticated principal, adapter labels, header sender, correlation ID and
  capabilities are validated before creating a trusted context. Raw values
  are not included in validation error codes or recorded as secrets.
- Application-wide request limits, verified HTTPS, protected engine key,
  CID asset limits, parser-backed MIME rewriting and existing sender
  authorization remain unchanged. No new public endpoint, database schema,
  secret or host daemon is introduced.

## Automated proof and limits

- `tests/test_internal_adapter_contract.py`: version/capability negotiation,
  provenance, result-state exclusivity, error codes, invalid selectors,
  bounded deterministic fuzz, backward-compatible wire fields.
- `tests/test_engine_contract.py`, `tests/test_engine_service.py`,
  `tests/test_signature_api.py`: existing Engine and HTTP/Stalwart parity.
- `tests/test_rspamd_contract.py`, Lua MIME fixtures and isolated
  Postfix/Stalwart tests: verify actual adapter contracts at their current
  scope without claiming live Mailcow or release certification.
- Real Mailcow SMTP, SOGo/Thunderbird/Outlook, systemmail, DKIM, failure
  policy, legacy upgrades and restore acceptance remain open. No new public
  adapter contract is promised until a future explicit product decision.

## Prompt-21 capability claims

This versioned adapter/engine contract remains **internal only** in Release 2. A declared `SIGNATURE_SELECTED` outcome is not evidence that MIME was successfully rewritten or SMTP accepted; only an independently verified transport mutation can support `SIGNATURE_APPLIED`. Postfix Milter/Submission Gate and Stalwart are experiments with separate capability envelopes and may not be advertised as universal production features. The portal's native HTTPS certificate is not an adapter mTLS credential; each adapter must independently validate transport TLS, sender authenticity and supported MIME behavior. Real Mailcow sign/skip/tempfail cases are still R2-06–R2-20.
