# OpenSigWeave 2026.12-beta — reported Mailcow/SOGo large-message live test record

**Date:** 2026-12-13 (Europe/Berlin)  
**Environment:** operator-reported WAL-TEST-01, test VM with Mailcow, OpenSigWeave and Authentik  
**Repository source:** beta and dev both observed at `96a868e0c38a252b1ceec18855f4a8bdfef85919` before this documentation change. Adapter files on host/container were hash-matched with each other, but this record does **not** independently verify that the running worker loaded that commit.  
**Evidence classification:** operator-reported live observations and excerpts of Rspamd log, not a fully captured or independently audited SMTP test artifact. No customer message content or API keys recorded.

## Config and observed resource use

- Adapter debug log confirmed `input_limit=99614720` (95 MiB) and `output_limit=104857600` (100 MiB). These are **explicit test values**, not default values; Postfix `message_size_limit=104857600` remained unchanged.
- VM `free -h` before testing: 3.7 GiB total, 1.5 GiB available, 1.6 GiB swap already occupied. This does not establish active swap-in/out during tests.
- Operator observed Rspamd container memory ~200 MB idle, ~500–600 MB while processing one large message, ~1.2 GB while testing two messages in parallel. Reported CPU during one large-message signing ~70–85%, with no rigorous CPU-time/baseline profile. Rspamd container memory includes more than OpenSigWeave; these are sampled observations, not adapter-specific peak RSS.
- On 2026-12-13 operator reported one full Rspamd container recreate/restart before consistently successful larger-message tests, suggesting an earlier stale worker/version is possible, **not proven**.

## Log-grounded size behavior and operator-observed delivery

| Input bytes from `task:get_size()` | MiB (approx) | Result and evidence |
| ---: | ---: | --- |
| 43,109,807 | 41.11 | Diagnostic logged; prior operator reported successful 3 x 10 MB attachment delivery. |
| 50,294,729 | 47.96 | Log `OPENSIGWEAVE_INJECT`, `HAS_ATTACHMENT`, `no action` and logged message length 52,059,226 bytes; operator reported all 3 x 10 MB + 1 x 5 MB PDFs present/readable. |
| 71,848,142 | 68.52 | Below 95 MiB; operator reported successful single 50 MB file test. |
| 86,217,732 | 82.22 | Below 95 MiB; operator reported 50 + 10 MB success. |
| 93,402,642 | 89.08 | Below 95 MiB; operator reported 50 + 10 + 5 MB success. |
| 96,276,738 | 91.82 | Below 95 MiB; operator reported 50 + 10 + 5 + 2 MB success. |
| 100,587,289 | 95.93 | Above 95 MiB; `MIME_PREFLIGHT_UNSAFE` / `MIME_MESSAGE_SIZE_EXCEEDED` logged, expected rejection, 50 + 10 + 10 MB attempted. |
| 100,587,334 | 95.93 | Above 95 MiB; same expected preflight rejection. |

Other tiny messages (`task_size=786`, `795`) occurred in logs and are not counted as large-message benchmarks.

### Attachment integrity and DKIM

- Operator reported **four** PowerShell `Get-FileHash -Algorithm SHA256` comparisons as `OK` for original vs received PDFs. Original filenames/digests were not shared and therefore cannot be independently rechecked; do not extend the claim to all files in every test.
- Recipient-side Rspamd result showed `DKIM_TRACE [dev.veiglbergtech.com:+]`, `R_DKIM_ALLOW [dev.veiglbergtech.com:s=dkim]`, and `R_DKIM_ALIGNED [strict]` for an inspected delivered message. This demonstrates positive DKIM on that message, not every delivery.
- A separate metadata exporter reported HTTP 413 in one large-message run; the corresponding Rspamd mail action was `no action`. Investigate that integration independently; its exporter failure must not be silently treated as a successful export.
- `CLAM_VIRUS_FAIL` was seen on some earlier deliveries; it does not explain the size preflight rejections and is an outstanding security-scanning concern.

### Parallel sending

Operator reported **two simultaneous messages**, each carrying 50 + 10 + 5 MB PDFs (six PDFs total); observed Rspamd peak container memory about 1.2 GB. Operator explicitly confirmed all seven checks:
1. Both SMTP messages accepted and delivered.
2. Actual Rspamd processing overlapped (operator-confirmed, timestamps not archived).
3. All six expected PDFs received.
4. SHA-256 comparisons matched for all attachments in the parallel test (operator-reported).
5. Each message had one correctly placed signature.
6. Both deliveries passed receiver-side DKIM.
7. No unexpected SMTP errors or Rspamd out-of-memory incidents.

The two-message test **passes for the specific VM, test messages and operator-reported evidence**. It does not certify 5/10-way 100-MiB concurrency, memory ceilings, long-term reliability or production sizing.

## Remaining beta acceptance and cleanup

- Remove temporary local `OpenSigWeave size diagnostic` logger from WAL-TEST-01 after saving sanitized evidence; file edits on a managed installation must use the official integrity-aware update path. Confirm exact adapter bytes match the pinned beta SHA and fully recreate the Rspamd container after a tested replacement. Do not equate `rspamadm configtest` alone with SMTP success.
- **SOGo follow-up regression:** operator reported all five requested scenarios successful on 2026-12-13; see the addendum below. Independent sanitized per-message logs/hash/DKIM results were not archived, so this is an operator-reported beta test pass rather than a universal or production certification.
- Run an explicit unsupported/malformed/protected MIME and failure-policy negative test if the beta acceptance matrix requires it; no weakening of fail-closed enforcement.
- Keep the 50/50-MiB defaults for normal installations; 95/100 MiB is the operator's staging setting with Postfix's unchanged 100-MiB ceiling. Observe SOGo/client upload limits and downstream message-size expansion.
- Parallel 100-MiB tests and production capacity certification remain blocked until a suitably sized isolated environment supplies reproducible evidence. **This record supports limited beta test acceptance, not blanket production clearance.**

## Suggested reproducible SOGo sign-off checklist

For each of (new HTML mail, reply with quoted history, forward with quoted history), test:
- SOGo draft has exactly the intended attachment list before submission.
- SMTP accepted / Rspamd `OPENSIGWEAVE_INJECT` without `failure_id`.
- Receiver has the same attachment count, names and SHA-256 hashes.
- Exactly one OpenSigWeave signature appears between authored text and quoted history.
- Recipient verifies DKIM (and optionally SPF/DMARC separately).
- No Rspamd crash, exporter 413 investigated separately, no content in debug logs.

Record scenario, SHA, mailclient version, MIME size, results, recipient DKIM verdict and sanitized failure codes; keep raw EML private.

## Addendum — SOGo regression completion (2026-12-13)

After the performance and parallelism checks, the operator reported **all five final SOGo regression tests passed** on WAL-TEST-01, using the optimized Rspamd adapter:

| Scenario | Operator-reported outcome |
| --- | --- |
| New HTML message with 10-MB PDF | PASS |
| Reply to the original message with new authored text and quoted history | PASS |
| Forward the original message with an additional 5-MB PDF | PASS |
| New message with managed CID signature image and 10-MB PDF | PASS |
| Reply again to the forwarded message; check nested history/idempotency | PASS |

The operator confirmed the complete requested test set passed, including expected signature placement, no unintended duplication, expected attachment availability and DKIM checks. Individual EML specimens, SHA-256 values and recipient authentication results for **each** scenario were not supplied in this exchange and should be retained privately if an independently reproducible release audit is required.

**Scope of acceptance:** Performance and MIME attachment correctness, input-size enforcement, a two-message concurrent workload and these SOGo cases are **operator-accepted for the tested beta environment**. The tests do not establish universal 100-MiB input/output safety, 5-/10-way concurrency, negative failure-policy cases, stable/production readiness or long-term reliability. The independent metadata exporter HTTP 413 and occasional ClamAV scan failures remain separately open.

**Operator cleanup still needs confirmation:** Remove the temporary size diagnostic from the manually modified staging adapter, run `rspamadm configtest`, recreate the Rspamd container and verify the live loaded adapter against the pinned source. No claim is made that this host cleanup was performed by the repository change.

## Domain-policy synchronisation: beta promotion checkpoint (2026-12-14)

WAL-TEST-01 is currently a **manually installed** Mailcow adapter, with the five source adapter files verified byte-for-byte against beta commit `96a868e0c38a252b1ceec18855f4a8bdfef85919`. The mailserver-local v2 domain policy still has the December 6 snapshot with `dev.veiglbergtech.com: true`, whereas the operator reports the OpenSigWeave UI currently has **Signature required: Off**. No managed Mailcow policy systemd timer or cron synchronization was found. The local policy file remains readable by Rspamd after the operator corrected its owner to root.

The dev installer has been extended to **validate and preserve an existing v2 policy snapshot on explicit unmanaged adoption** and include it in the legacy recovery archive, rather than deleting it or bypassing verification. The existing policy is still authoritative until an authenticated API sync has been confirmed. This is a staged implementation change, **not an assertion that adoption has run on WAL-TEST-01**.

**Release gate:** Run exact-SHA CI checks and use only the repository's existing non-force fast-forward `dev -> beta` promotion. After promotion, perform explicit staged `prepare` / `activate` acceptance, verify that the host timer synchronizes the UI's policy to mailserver-local `false`, and retest optional delivery and required-domain fail-closed behavior. Do not treat source CI alone as Mailcow production acceptance. The pending S/MIME/OpenPGP per-domain policy extension is explicitly deferred until these acceptance tests are complete.

## Follow-up adoption gate: existing domain policy option (2026-12-14)

The manual Mailcow installation includes a canonical `domain_policy_file = "/etc/rspamd/local.d/opensigweave-policy/policy.json"` setting in its unmanaged Rspamd OpenSigWeave block. The managed installer now recognizes **only** that exact canonical policy path during explicit legacy adoption, while rejecting foreign paths. Two source-level regression tests cover acceptance of the canonical path and rejection of an untrusted alternate path. All exact-SHA dev push checks for source commit `7190842e7ea39c2664e428620c2a80f79035084b` passed. This documentation commit requests the regular CI-gated fast-forward promotion; **no staging host changes or manual beta ref writes have been performed**.

## Follow-up release checkpoint: matching existing Engine key (2026-12-14)

WAL-TEST-01 reported `/etc/opensigweave-mailcow/engine.key` owned by UID 0, mode `0600`, and exactly matching the already-active unmanaged Rspamd engine key (operator-confirmed without exposing secrets). The managed Mailcow installer had refused adoption merely because this preexisting trusted key was present. A dev-only fix now accepts **only** a matching, protected existing key while preserving it through error rollback, with negative tests for mismatched keys and weak permissions. The standard release process must first validate the entire current dev state, including recent CI workflow changes, before any fast-forward to beta. No managed installation has yet been activated on WAL-TEST-01.
