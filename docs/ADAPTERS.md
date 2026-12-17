# OpenSigWeave adapter architecture

> **PR #57 staging:** [Engine-owned Mailcow shell lifecycle](MAILCOW_SHELL_LIFECYCLE.md) replaces the independent signed-package manager and timer for the new integration. Historical release documentation is retained by immutable reference for migration. Regular verified beta builds are eligible for testing; production remains blocked until live acceptance before beta → main.

> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


**Status:** Shared adapter contract; Rspamd integration plus experimental Postfix Milter and Stalwart MTA-hook adapters. Automated adapter coverage exists, but no adapter is production-certified.  
**Scope:** Mail-server integration boundary; this document does not claim that planned adapters are implemented. The versioned Engine HTTP endpoint and typed Python contract are **internal to OpenSigWeave for Release 2**. A version prefix supports current integrations and migration work; it does not imply a public, stable SDK, third-party compatibility promise or guaranteed maintenance window.

## Design rule

Initial mail-client compatibility targets and their automated format-level fixtures are tracked in [CLIENT_COMPATIBILITY.md](CLIENT_COMPATIBILITY.md). Client compatibility is separate from transport-adapter support.

OpenSigWeave core owns signature catalog, identity resolution, policy/rules, group selection, sanitization and HTML rendering. Adapters own mail-server-specific event handling, authenticated sender attribution, MIME parsing/mutation, duplicate prevention, retry/failure policy and placement before DKIM signing.

No adapter may duplicate signature-selection or template-rendering logic. No adapter may bypass sender authorization performed by the mail platform.

## Engine service extraction

The framework-independent service is implemented and documented in [ENGINE_SERVICE.md](ENGINE_SERVICE.md). HTTP/Rspamd and in-process adapters share the same typed request/result contract and selection/rendering implementation. External adapters use the versioned HTTP endpoint; in-process adapters call the shared service directly. Direct service, route and adapter regression tests are part of the CI verification.

## Internal Release-2 capability and outcome contract

The adapter-specific metadata model and validated capability/outcome types are
[documented here](INTERNAL_ADAPTER_CONTRACT.md). It distinguishes trusted
MTA principal/envelope sender from untrusted header `From`, checks internal
version 1 and declared MIME/placement capabilities, rejects unsupported
systemmail/inbound/DSN classes until the dedicated integration work, and
separates selected HTML from successfully rewritten MIME. The existing HTTP
response fields remain unchanged for installed Rspamd adapters; the internal
version is **not** a public stability guarantee.

## Versioned engine contract

Adapters running as separate processes or on separate hosts MUST call:

`GET /api/v1/engine/signatures/{url-encoded-envelope-sender}`

Required header:

- `X-Engine-Key: <engine API key>`

Optional selection headers:

- `X-OpenSigWeave-Signature: <signature name>`
- `X-OpenSigWeave-Signature-Code: <four-character selector checksum>`

The endpoint returns `Cache-Control: no-store, private` and JSON:

```json
{
  "html": "<p>Rendered signature</p>",
  "inject_on_replies": false,
  "trim_whitespace": true,
  "strip_device_signatures": false
}
```

For CID delivery, request `X-OpenSigWeave-Inline-Images: cid`. The managed Rspamd additionally sends `X-OpenSigWeave-Domain-Images: 1` to select the authenticated sender domain's configured image mode (CID by default). Older engines ignore the capability header, and older/manual adapters retain their explicit transport mode. The JSON response adds
`inline_assets`: locally stored, content-addressed images with their validated
base64 bytes, MIME type and `Content-ID`. The adapter validates the fields
again, checks duplicates, wraps the modified HTML MIME body as
`multipart/related`, and never downloads image URLs during message processing.
A plain-text-only message receives no orphan image attachments.

An empty `html` means do not inject a signature. HTTP 401 means adapter credentials are invalid; 400 means malformed sender input; 422 means a stored template cannot be rendered; 503 means required signature assets are unavailable. Adapters must not interpret API errors as an empty signature: they must apply their explicitly configured fail-open/fail-closed policy and emit an operational log/metric.

The legacy `GET /api/signature/{email}` endpoint remains an alias for existing Rspamd installations. External adapters MUST use the versioned path. An adapter running inside the OpenSigWeave application may call the same engine implementation in-process, but it must preserve the same sender normalization, selection semantics, response fields and error behavior; it must not implement a second selection or rendering path.

## Domain failure-policy contract

The Mailcow/Rspamd adapter supports an opt-in, locally synchronized,
domain-specific outage policy. Its source of truth is the authenticated
OpenSigWeave API; its *offline* decisions are made from an atomic, protected
mailserver-local snapshot. V2 preserves trusted durable exemptions while legacy v1 has an expiry. An unknown domain never inherits a parent-domain
exemption. This currently applies to the **Rspamd** adapter only; other
mailserver adapters must implement and test the same offline contract before
claiming equivalent behavior. See
[Mailcow domain-specific failure policies](MAILCOW_DOMAIN_FAILURE_POLICIES.md).

## Adapter lifecycle

Every adapter implementation must document and test:

1. **Identity:** obtain the SMTP envelope sender from the trusted mail transaction, not an untrusted message header.
2. **Authorization:** verify that the authenticated principal is allowed to send as that envelope sender, including aliases and delegated send-as.
3. **Selection:** pass the envelope sender and optional validated concrete-signature selector to the engine API.
4. **MIME safety:** modify only supported MIME structures using a parser/library. Never reconstruct multipart messages with regular expressions or raw boundary concatenation.
5. **Idempotency:** prevent duplicate processing using trusted adapter/queue state. Never treat client-supplied `X-OpenSigWeave-Injected` headers or `<!-- OpenSigWeave:INJECTED -->` body comments as proof that an insertion already occurred; both are forgeable by the sender.
6. **Replies:** honor `inject_on_replies` and preserve quoted history.
7. **Ordering:** mutate the message before DKIM signing; verify the final delivered DKIM signature in an end-to-end test.
8. **Failure handling:** bounded network timeout/response size, TLS certificate verification, explicit fail-open/fail-closed behavior and observable errors.
9. **Security:** keep credentials outside source control, use least-privilege credentials, prevent SSRF/configurable arbitrary URL abuse, and do not trust client-supplied sender identity.
10. **Compatibility:** publish supported mail-server versions, installation/uninstall instructions and upgrade tests.

## Adapter roadmap

| Adapter | Integration mechanism | Status |
|---|---|---|
| Rspamd | Lua prefilter / HTTP engine call | Parser-backed multipart text rewrite implemented on dev; nested plain/HTML MIME and attachment fixture CI; live Mailcow SMTP/DKIM acceptance still required |
| Postfix | PyMilter sidecar using the versioned engine HTTP API | Experimental; isolated Postfix E2E verifies authenticated injection, unauthenticated no-op, control-header removal and final local delivery using a mock engine. Live engine HTTPS/API and DKIM-chain tests remain open |
| Stalwart | Native SMTP/MTA hook at DATA | Experimental adapter implemented; MIME and live SMTP validation still required |
| Exim | ACL/system-filter integration or external content filter | Planned |
| Haraka | Plugin | Planned |
| OpenSMTPD | Filter API | Planned; validate mutation support |
| Microsoft Exchange | Transport Agent / supported transport extensibility | Research required; deployment/runtime compatibility varies |
| Proxmox Mail Gateway | Postfix/Rspamd integration layer | Evaluate as a deployment recipe, not automatically a distinct engine adapter |
| Generic SMTP gateway | Explicitly configured SMTP proxy/filter | Future; requires careful queue, retry and DKIM design |

A product is not considered supported merely because it can make HTTP requests. It must expose a trusted sender identity and a safe message-mutation point before DKIM signing.

## Credential evolution

The current private Mailcow/Rspamd integration uses the protected `ENGINE_API_KEY` over verified HTTPS. Do not put adapter secrets into source code or tracked Lua/config examples. Independently revocable scoped adapter credentials (adapter ID, secret hash, scopes, last-used time and revocation) are a **future contract/security design consideration**, not an already implemented or silently mandatory public API in Release 2. Any additional adapter or multi-tenant use requires a separate threat model and acceptance.

## Built-in authenticated connection status

Admin → System displays the selected mail server and the last successful authenticated
adapter request to OpenSigWeave. The existing engine API (X-Engine-Key) and the
Stalwart DATA hook (Bearer token) are the only sources of this activity timestamp.
An unauthorized call, a failed engine request, saving the settings, or a successful
Rspamd /symbols probe **never** completes initial verification.

The timestamp is persisted in system_setup.last_authenticated_at, aggregated
to at most about one write per 45 seconds across workers, and pushed to
authenticated administrator WebSocket subscribers. The browser only updates
relative labels locally: at most two minutes = Active; then Active Xm;
from one to eight hours = Active Xh [Ym]; after eight hours = Unverified.
There is **no** basic inactivity error; a confirmed missing Rspamd module is the
only current optional advanced Error. Controller unavailable/unsupported
remains unknown, not a negative inference about SMTP.

A successful engine lookup does **not** prove MIME rewriting, SMTP acceptance,
final DKIM verification or current Rspamd health. A configured mail adapter
that sends no mail may appear Unverified. This mechanism uses the existing
shared adapter credential; deployments needing cryptographically distinct
mailserver identities should migrate to per-adapter revocable tokens when that
feature becomes available.

The same setup works when OpenSigWeave and a mailserver share a host, use
different Docker networks, or run on separate hosts: configure a reachable
HTTPS engine URL and trusted TLS certificate and the matching existing API
key. No additional Compose service, published Rspamd controller port, Docker
socket or monitoring plugin is required. OpenSigWeave's Admin → System screen
offers copyable commands from the immutable Engine manifest; the shell verifies
individual files and pins them to the exact tested source. The controller
refreshes policy without installing new software. Production eligibility
requires separate live acceptance and maintainer approval. Reconfiguring the mail adapter or engine URL requires a fresh
authenticated request; enabling advanced monitoring does not reset verification.

## Release gates

An adapter is releasable only after unit/contract tests, static analysis, supported-version documentation and an isolated SMTP end-to-end test covering plain text, HTML, multipart/alternative, attachments, inline Content-IDs, transfer encodings, replies, retries, duplicate prevention, sender spoofing rejection and final DKIM validation. Unsupported MIME cases must be skipped safely, not corrupted.

## Postfix Milter adapter (experimental)

`adapters/postfix_milter.py` implements the SMTP Milter sidecar using PyMilter 1.0.6. It obtains the envelope sender from the Postfix transaction, requires a non-empty SASL identity, passes the optional mode/signature selectors to the versioned engine endpoint over HTTPS, and leaves sender/alias authorization to Postfix (`smtpd_sender_login_maps` plus `reject_authenticated_sender_login_mismatch`). It performs bounded MIME rewriting, preserves binary attachment payloads in tests, skips signed/encrypted messages, honors reply placement, removes client-supplied OpenSigWeave control headers and adds a processing marker after successful injection. Neither the processing header nor an HTML body comment is trusted as an idempotency signal on input, because either can be forged by the SMTP sender. The isolated CI integration starts the real adapter callback class in PyMilter, connects a disposable Postfix SMTP server, and verifies final delivered MIME for authenticated and unauthenticated messages. The engine is stubbed in that test: real API credentials/TLS trust, DKIM ordering and a production Postfix deployment are not yet certified. See [POSTFIX_MILTER_DESIGN.md](POSTFIX_MILTER_DESIGN.md).

## Stalwart MTA-hook adapter (experimental)

For an isolated evaluation, send Stalwart's SMTP DATA hook to `POST /api/v1/adapters/stalwart/mta-hook` over HTTPS. The request uses Bearer authentication with OpenSigWeave's `STALWART_HOOK_TOKEN`. The route accepts unauthenticated SMTP mail unchanged and uses the SASL login and envelope sender for authenticated mail. Stalwart remains responsible for authorizing the envelope sender, including aliases and delegated send-as.

The hook calls the shared signature engine in-process and updates rotation state when its response contains a body replacement. The 20 MiB request limit applies to the JSON hook payload. The adapter receives and returns the MIME body as a string, so tests using JSON fixtures can establish decoded attachment fidelity for those fixtures. The SMTP-to-hook round trip for raw 8-bit and binary content still needs verification on Stalwart itself. [MTA hook protocol](https://stalw.art/docs/mta/filter/mtahooks/)

When a rewrite succeeds, the hook returns `replaceContents` and any required header changes, including cleanup of OpenSigWeave control headers. Client-supplied processing markers cannot suppress signature insertion. Messages skipped because of protected MIME, unsupported encoding or signature selection return an empty accept response.

### Stalwart Community Edition compatibility

OpenSigWeave has yet to validate a Stalwart server version end to end. The first proposed acceptance target is v1.3.0 in an isolated Docker environment. Native Linux deployment requires a separate lifecycle check. [Stalwart v1.3.0 release](https://github.com/stalwartlabs/stalwart/releases/tag/v1.3.0)

| Stalwart version | OpenSigWeave status |
| --- | --- |
| v1.3.0 | Candidate for version-pinned acceptance. The documented `MtaHook` configuration is managed through JMAP. [Stalwart management interface](https://stalw.art/docs/management/) |
| Other 1.x versions | Compatibility pending. Record the exact build and repeat the hook and delivery checks for versions included in the support matrix. |
| 0.16 and earlier | Outside the initial validation scope. The 0.16 to 1.0 transition has its own upstream migration procedure. [Stalwart upgrade paths](https://stalw.art/docs/install/upgrade/) |

### Current coverage and acceptance gaps

| Area | Evidence on `dev` | Remaining acceptance work |
| --- | --- | --- |
| MIME and signatures | The Python fixtures cover plain text, HTML, multipart alternatives, decoded attachment bytes, existing inline images, reply placement and preservation of protected MIME. The route supports managed CID assets via `STALWART_INLINE_IMAGES=cid`. [Adapter tests](../tests/test_stalwart_adapter.py) · [MIME safety tests](../tests/test_stalwart_mime_safety.py) | Compare delivered attachment bytes, CID relationships and protected messages across the real JSON hook round trip. Verify final-recipient DKIM. |
| Message paths | The route accepts SMTP DATA requests and skips sessions without a SASL login. | Test SMTP submission, aliases, delegated send-as, inbound mail and the JMAP and Sieve paths in [#58](https://github.com/VeiglbergTech/OpenSigWeave/issues/58). Record which paths reach the hook and which require separate enforcement. |
| Filter ordering | A no-op response contains no modifications. A rewrite can supersede an earlier Milter's body changes because Stalwart applies hooks after Milters. [MTA hook modifications](https://stalw.art/docs/mta/filter/mtahooks/#modifications) | Verify coexistence with each supported filter chain on the pinned version, including delivery with both an earlier Milter and the hook. |
| Outages and lifecycle | The endpoint uses a configured hook secret and the existing connection activity status. Stalwart's `tempFailOnError` controls failures at hook level. [MTA hook failure behavior](https://stalw.art/docs/mta/filter/mtahooks/#configuration) | Verify install, update and removal on the supported deployment layouts. Demonstrate that required domains receive a retryable failure and optional domains can proceed during a complete hook outage. Per-domain outage handling remains a release blocker. |

Body-marker selection, device-signature cleanup and whitespace trimming are also pending for Stalwart. The [full integration issue](https://github.com/VeiglbergTech/OpenSigWeave/issues/58) tracks feature parity and release acceptance.

## Release-2 capabilities and certification status

The adapter-neutral interface and capabilities remain **internal**, not a public stability guarantee. Mailcow uses authenticated Submission → Postfix → Rspamd → OpenSigWeave Lua → Engine API. Separate Postfix Milter/Submission Gate and Stalwart are experimental and cannot be advertised as general production adapters without their own isolated end-to-end proofs. Native portal HTTPS terminates the **web UI** only and is not Mailcow Milter enforcement or an adapter mTLS identity. For current tested versus pending evidence see [RELEASE_2_DOCUMENTATION_STATUS.md](RELEASE_2_DOCUMENTATION_STATUS.md).
