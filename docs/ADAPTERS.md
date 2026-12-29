# OpenSigWeave adapter architecture

> **PR #57 staging:** [Engine-owned Mailcow shell lifecycle](MAILCOW_SHELL_LIFECYCLE.md) replaces the independent signed-package manager and timer for the new integration. Historical release documentation is retained by immutable reference for migration. Regular verified beta builds are eligible for testing; production remains blocked until live acceptance before beta → main.

> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


**Status:** Shared adapter contract; Rspamd integration plus experimental Postfix Milter and Stalwart MTA-hook adapters. Automated adapter coverage exists, but no adapter is production-certified.  
**Scope:** Mail-server integration boundary; this document does not claim that planned adapters are implemented. The versioned Engine HTTP endpoint and typed Python contract are **internal to OpenSigWeave for Release 2**. A version prefix supports current integrations and migration work; it does not imply a public, stable SDK, third-party compatibility promise or guaranteed maintenance window.

## Design rule

Initial mail-client compatibility targets and their automated format-level fixtures are tracked in [CLIENT_COMPATIBILITY.md](CLIENT_COMPATIBILITY.md). Client compatibility is separate from transport-adapter support.

OpenSigWeave core owns signature catalog, identity resolution, policy/rules, group selection, sanitization and HTML rendering. Adapters own mail-server-specific event handling, authenticated sender attribution, MIME parsing/mutation, duplicate prevention, retry/failure policy and placement before DKIM signing.

No adapter may duplicate signature-selection or template-rendering logic. No adapter may bypass sender authorization performed by the mail platform.

## Repository layout

Integration-specific code and assets live in `adapters/<integration>/`. The
Mailcow/Rspamd Lua modules and lifecycle implementation are under
`adapters/mailcow/`, the Postfix Milter is under `adapters/postfix/`, and
Stalwart MIME-hook logic is under `adapters/stalwart/`. Shared adapter
contracts and engine services remain under `core/`; the FastAPI route remains
in `src/main.py` and calls the Stalwart helper through its package API.

The supported Mailcow host command is still `osw-adapter.sh`. Its canonical
repository implementation is `adapters/mailcow/osw-adapter.sh`; the existing
`scripts/osw-adapter.sh` entry point remains a wrapper. Source manifests and
signed release inventories name the canonical adapter paths, while installed
Rspamd paths, host runtime filenames, and lifecycle state identifiers stay
compatible with existing installations.

For a new integration, add its implementation under `adapters/<integration>/`,
wire it to the shared contract or service, and add any HTTP route in the
central application router. Update signed inventories, integrity checks,
container and release packaging, path-filtered CI, tests, and operator docs in
the same refactor. Keep shared contracts, services, and route handling in
their existing central modules.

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

The Mailcow/Rspamd integration registers a dedicated credential for each adapter through a short-lived, single-use token. The Engine stores a salted credential hash, scopes requests to that adapter identity and target root, and supports status, replacement and revocation without returning secret values. The host stores the credential atomically in root-only protected storage; install and ordinary repair reuse a saved credential, while explicit replacement redeems a new token and revokes the old credential when activation succeeds. The legacy `ENGINE_API_KEY` path remains only for existing installations during migration. Do not put adapter secrets into source code or tracked Lua/config examples. Any additional adapter or multi-tenant use requires its own threat model and acceptance.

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
that sends no mail may appear Unverified. Mailcow uses a dedicated,
revocable per-adapter credential obtained through the one-time registration
flow; the global Engine API key stays on the Engine.

The same setup works when OpenSigWeave and a mailserver share a host, use
different Docker networks, or run on separate hosts: configure a reachable
HTTPS Engine URL and trusted TLS certificate, then complete the one-time
adapter registration from the authenticated administrator portal. No additional Compose service, published Rspamd controller port, Docker
socket or monitoring plugin is required. OpenSigWeave's Admin → System screen
offers copyable commands from the immutable Engine manifest; the shell verifies
individual files and pins them to the exact tested source. The controller
refreshes policy without installing new software. Production eligibility
requires separate live acceptance and maintainer approval. Reconfiguring the mail adapter or engine URL requires a fresh
authenticated request; enabling advanced monitoring does not reset verification.

## Release gates

An adapter is releasable only after unit/contract tests, static analysis, supported-version documentation and an isolated SMTP end-to-end test covering plain text, HTML, multipart/alternative, attachments, inline Content-IDs, transfer encodings, replies, retries, duplicate prevention, sender spoofing rejection and final DKIM validation. Unsupported MIME cases must be skipped safely, not corrupted.

## Postfix Milter adapter (experimental)

`adapters/postfix/milter.py` implements the SMTP Milter sidecar using PyMilter 1.0.6. It obtains the envelope sender from the Postfix transaction, requires a non-empty SASL identity, passes the optional mode/signature selectors to the versioned engine endpoint over HTTPS, and leaves sender/alias authorization to Postfix (`smtpd_sender_login_maps` plus `reject_authenticated_sender_login_mismatch`). It performs bounded MIME rewriting, preserves binary attachment payloads in tests, skips signed/encrypted messages, honors reply placement, removes client-supplied OpenSigWeave control headers and adds a processing marker after successful injection. Neither the processing header nor an HTML body comment is trusted as an idempotency signal on input, because either can be forged by the SMTP sender. The isolated CI integration starts the real adapter callback class in PyMilter, connects a disposable Postfix SMTP server, and verifies final delivered MIME for authenticated and unauthenticated messages. The engine is stubbed in that test: real API credentials/TLS trust, DKIM ordering and a production Postfix deployment are not yet certified. See [POSTFIX_MILTER_DESIGN.md](POSTFIX_MILTER_DESIGN.md).

## Stalwart MTA-hook adapter (experimental)

OpenSigWeave exposes `POST /api/v1/adapters/stalwart/mta-hook`. Configure the Stalwart hook for the `data` stage only and use Bearer authentication with the `STALWART_HOOK_TOKEN` secret. The endpoint requires an authenticated SASL session; unauthenticated inbound mail is accepted unchanged. Stalwart must independently enforce envelope-sender authorization, including aliases and delegated send-as permissions.

The adapter obtains the sender from the SMTP envelope, invokes the shared framework-independent engine service in-process (rather than making a loopback HTTP request or calling the FastAPI handler), and translates the rendered signature into Stalwart `replaceContents` / header modifications. It defers rotation commits until the final MIME rewrite is accepted; if the message is signed, malformed or otherwise unchanged, pending rotation state is rolled back. It does not use the HTTP engine credential; its Bearer token authenticates the hook request. This is an implementation optimization, not a separate engine contract; the handler and the external versioned HTTP endpoint share the same implementation. It supports text/plain, text/html and multipart MIME trees using Python's email parser. Attachment and inline-image parts are not modified and are preserved when the message is serialized; signed or encrypted structures and malformed outer MIME trees are left unchanged. The hook request body is limited to 20 MiB. It defers removal of OpenSigWeave control headers (including the processing marker) until a body rewrite is actually emitted, and adds a processing header after successful insertion. Client-supplied processing headers and HTML body comments are never trusted to suppress signature injection. Messages with no selected signature or any other no-op condition return an empty accept response rather than header-only modifications; this avoids superseding body changes made by an earlier Stalwart Milter.

**Important limitations:** this is an experimental first implementation, not yet a production-certified mail adapter. It does not yet implement the Rspamd adapter's body-marker selection, device-signature cleanup or whitespace trimming. It has no live Stalwart SMTP/DKIM end-to-end test yet. Configure Stalwart's `tempFailOnError` deliberately and keep its HTTP timeout bounded. Stalwart executes MTA hooks after milters. Its hook contract states that a non-empty list of modifications returned by a hook replaces body changes requested by milters. This applies even to hook responses that only modify headers. OpenSigWeave sends modifications only when it rewrites the body. Each hook is evaluated against the original message state, so hook ordering must not be treated as a way to compose independent body edits. For production deployments, make OpenSigWeave the only body-mutating stage in the Stalwart filter chain, or validate the exact Stalwart version and complete Milter/hook combination with end-to-end SMTP tests. The current adapter has no live test proving safe composition with prior Milter body mutations.

### Stalwart Community Edition compatibility

The Stalwart hook has not been validated against a live server. The first proposed acceptance target is v1.3.2 in an isolated Docker environment. Stalwart withdrew v1.3.0 and recommends upgrading to v1.3.2. Native Linux deployment needs a separate lifecycle check. The documented `MtaHook` configuration is managed through JMAP. [Stalwart v1.3.2](https://github.com/stalwartlabs/stalwart/releases/tag/v1.3.2) · [v1.3.0 withdrawal](https://github.com/stalwartlabs/stalwart/releases/tag/v1.3.0) · [Management interface](https://stalw.art/docs/management/)

| Stalwart version | OpenSigWeave status |
| --- | --- |
| v1.3.2 | Candidate for version-pinned acceptance. Certification is pending. |
| Other 1.x versions | Compatibility pending. Record the exact build and repeat hook and delivery checks for versions included in the support matrix. |
| 0.16 and earlier | Outside the initial validation scope. The 0.16 to 1.0 transition has its own upstream migration procedure. [Stalwart upgrade paths](https://stalw.art/docs/install/upgrade/) |

### Coverage and acceptance gaps

| Area | Existing evidence | Remaining acceptance work |
| --- | --- | --- |
| MIME and signatures | Python fixtures cover plain text, HTML, multipart alternatives, attachments, inline images, transfer encodings, reply placement and protected MIME. | Verify raw 8-bit and binary fidelity across a real Stalwart hook round trip, CID relationships and final-recipient DKIM. |
| Message paths | The route handles SMTP DATA requests and leaves unauthenticated mail unchanged. | Test SMTP submission, aliases, delegated send-as, inbound mail, JMAP and Sieve paths. Document any path that does not reach the hook. |
| Filter ordering | Stalwart runs MTA hooks after Milters; a non-empty hook modification can supersede earlier Milter body changes. | Verify the pinned server version and complete supported filter chain with delivered-message tests. |
| Outages and lifecycle | The endpoint uses a hook secret; Stalwart exposes `tempFailOnError` for hook failures. | Verify install, update and removal on supported layouts, plus mandatory and optional outage behavior. Per-domain outage handling remains a release blocker. |

## Release-2 capabilities and certification status

The adapter-neutral interface and capabilities remain **internal**, not a public stability guarantee. Mailcow uses authenticated Submission → Postfix → Rspamd → OpenSigWeave Lua → Engine API. Separate Postfix Milter/Submission Gate and Stalwart are experimental and cannot be advertised as general production adapters without their own isolated end-to-end proofs. Native portal HTTPS terminates the **web UI** only and is not Mailcow Milter enforcement or an adapter mTLS identity. For current tested versus pending evidence see [RELEASE_2_DOCUMENTATION_STATUS.md](RELEASE_2_DOCUMENTATION_STATUS.md).
