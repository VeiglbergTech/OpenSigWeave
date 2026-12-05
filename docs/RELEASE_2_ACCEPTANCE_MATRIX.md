# Release 2 — acceptance matrix and evidence register

> Status: **NOT RELEASE APPROVED**. This document is a test plan, not proof of test execution. Freeze the exact candidate SHA and artifact digest before acceptance. Historical 2026.11-alpha operator observations are not transferable to Release 2.

## Evidence states

- **Implemented:** confirmed against source at a recorded SHA; no live claim.
- **CI-tested:** successful automated tests at the same recorded SHA, with job URLs and assertions.
- **Isolated Mailcow tested:** executed on a disposable actual Mailcow with version, time, redacted SMTP transcript, queue ID, received redacted `.eml`, attachment SHA-256 and independent DKIM result as applicable.
- **Production approved:** explicit release sign-off after all P1 gates; no current case has this status.

## Release-2 architecture and safety

Native Mailcow flow: authenticated Submission → Postfix → Rspamd → OpenSigWeave Lua → Engine API. No mandatory independent Submission Gate, second Milter, host PyMilter or additional mailflow service. Postfix/Milter and Stalwart adapters remain experimental; the adapter interface is internal, not a public compatibility contract. Mailcow inbound port 25 must not acquire outbound-signature failure behavior.

Global Failure Policy **Enabled** requests temporary SMTP 4xx on technical processing failures for domains with **Signature required On**; a trusted local **Off** policy can allow unsigned mail. **Disabled** permits unsigned delivery for OpenSigWeave-specific failures, subject to independent Postfix/Rspamd policy. Deliberate skips are not technical failures. **Known residual risk:** if both OpenSigWeave Rspamd enforcement modules are absent or bypassed while Rspamd continues to operate, unsigned mail can be accepted even with Enabled/required; a read-only health check cannot enforce SMTP rejection. This is documented risk, not a passing security test.

## Numbered acceptance cases\n\nRelease-2 native HTTPS adds case R2-26; it is not covered by historical alpha evidence.

All cases are **PENDING NEW RELEASE-2 LIVE EVIDENCE** unless a separate immutable candidate-specific evidence record proves otherwise. CI evidence is supplemental, never substituted for actual SMTP behavior. Use disposable identities and domains, not production users.

| ID | Goal / initial state | Method and expected outcome | Risk | Required evidence | Decision |
|---|---|---|---|---|---|
| R2-01 | Clean Mailcow install, no managed OpenSigWeave files | Pin release and hashes; prepare, inspect diff, activate; valid config and one managed module set | P1 | install log redacted, manifest SHA, configtest, state | Pending |
| R2-02 | Existing managed Mailcow and previous revision | Re-run installer and perform in-place upgrade; preserve policy, keys, unrelated config; reject drift | P1 | before/after hashes, diff, checkpoint, redacted state | Pending |
| R2-03 | Legacy unmanaged integration | Dry-run and explicit adoption only; reject unknown blocks; rollback restores original | P1 | redacted preflight, backup and rollback diff | Pending |
| R2-04 | Fresh target and encrypted backup | Restore DB, signatures, assets, configuration with keys handled separately; verify integrity and login | P1 | backup manifest, restore transcript, hashes | Pending |
| R2-05 | Rollback after update failure | Trigger controlled failure in disposable setup; rollback previous verified state, no half-active config | P1 | failure logs, before/after hashes, health | Pending |
| R2-06 | SOGo authenticated new plain and HTML messages | Exactly one correct signature; MIME parseable, text/HTML policy respected | P1 | redacted .eml, SMTP code, queue ID | Pending |
| R2-07 | Thunderbird authenticated new messages | Same outcomes, no client-specific corruption | P1 | client version, .eml, queue ID | Pending |
| R2-08 | Outlook authenticated new messages | Same outcomes, including colors and HTML rendering | P1 | client version, screenshots, .eml | Pending |
| R2-09 | Replies, forwards, nested quotations | New signature in correct position; no unintended duplicate on resend | P1 | original/reply/forward .eml and MIME comparison | Pending |
| R2-10 | Inline CID images, PDF/JPEG/ZIP attachments | CID references resolve; attachment bytes unchanged | P1 | .eml, CID map, source/received SHA-256 | Pending |
| R2-11 | Protected S/MIME, signed or encrypted and message/rfc822 content | Documented safe skip; no mutation or signature corruption | P1 | original/received MIME tree and hashes | Pending |
| R2-12 | Two domains, aliases, authorized sender and spoofing attempt | Correct domain and identity; unauthorized send-as rejected by MTA | P1 | SMTP transcript, policy snapshot, .eml | Pending |
| R2-13 | Enabled + Signature required On, Engine/API unavailable | SMTP temporary 4xx, no accepted unsigned delivery; recover cleanly | P1 | queue IDs, SMTP response, redacted logs, recovery | Pending |
| R2-14 | Enabled + verified Signature required Off | Allowed unsigned delivery only for trusted Off policy; On/unknown fails closed | P1 | policy version/ACK, transcript, .eml | Pending |
| R2-15 | Disabled, Engine unavailable | OpenSigWeave failure permits unsigned, subject to independent MTA behavior | P1 | SMTP transcript, policy, .eml | Pending |
| R2-16 | Rspamd unavailable, each authenticated submission listener | Verify actual Postfix Milter behavior and temporary 4xx where required; inbound port 25 unaffected | P1 | effective postconf per listener, transcript, logs | Pending |
| R2-17 | Both injector and guard absent but Rspamd running | Demonstrate and document known unsigned bypass; check monitoring reports failure, not enforcement | P1 residual | controlled transcript, health exit code, risk sign-off | Pending |
| R2-18 | Engine TLS, token, timeout, malformed response, MIME limits, DB outage | No corrupted accepted message; policy-appropriate 4xx or safe skip; recovery | P1 | negative-case logs, SMTP responses, MIME hashes | Pending |
| R2-19 | System-generated mail classes | Authorized service-mailbox opt-in signs eligible classes; bypass/exclusions remain unsigned; no spoofable From trust | P1 | class/source matrix, authenticated trace, .eml | Pending |
| R2-20 | Final outbound DKIM after signature mutation | Independently validate DKIM at external recipient, not merely local intermediate message | P1 | final .eml, verifier output, DNS selector | Pending |
| R2-21 | LDAP/AD, OIDC, local emergency admin | Role mapping, attribute fallback, session lifecycle, denied unauthorized access | P1 | redacted audit trail, negative tests | Pending |
| R2-22 | UI editor, signatures, rotation, schedules | Persist changes, preview correctly, domain isolation, no immediate repeat as specified | P2 | browser tests, DB assertions, screenshots | Pending |
| R2-23 | Realistic single-instance sustained load | Capture latency, error rate, CPU/RAM, backlog and recovery; publish measured limits | P1 | test profile, raw metrics, thresholds, SHA | Pending |
| R2-24 | Branch protection, same-SHA CI, beta promotion | All required jobs pass for exact SHA; no manual beta or main changes | P1 | GitHub job links, SHA, ruleset evidence | Pending final candidate |
| R2-25 | Published immutable GHCR image | Trivy HIGH/CRITICAL, CycloneDX SBOM and provenance verified against **registry manifest digest**; triage unfixed CVEs | P1 | digest, SBOM, Trivy JSON, reviewed exceptions | Pending #36 |

| R2-26 | Native HTTPS, port selection, self-signed or provided certificate, legacy proxy isolation | New install uses verified 80/443 or confirmed fallback; no unencrypted login handling; persistent TLS key/fingerprint; strict redirect and trusted TLS; existing proxy unaffected | P1 | same-SHA unit tests, real Docker TLS and restart logs, redacted port/IP matrix, fingerprint, browser trust and negative tests | Pending final candidate |

Independent IMAP Sent Items synchronization (#33) is **not assumed** to be a Release-2 gate without explicit approved scope.

| R2-26 | Native HTTPS, port selection, self-signed or provided certificate, legacy proxy isolation | New install uses verified 80/443 or confirmed fallback; no unencrypted login handling; persistent TLS key/fingerprint; strict redirect and trusted TLS; existing proxy unaffected | P1 | same-SHA unit tests, real Docker TLS and restart logs, redacted port/IP matrix, fingerprint, browser trust and negative tests | Pending final candidate |\n\n## Safe operator sequence (later, only after separate authorization)

1. Record candidate source SHA, CI run IDs, promoted beta SHA and immutable image digest; verify provenance. Stop on mismatch.
2. Run read-only Mailcow preflight: OS, Compose/Rspamd versions, effective Postfix listener/Milter configuration, existing Lua files, domain-policy snapshot, keys **by presence/permissions only**, managed state, disk/RAM and unrelated customizations. Never print secrets.
3. Create and verify independent, encrypted snapshots/backups; verify restore destination and abort criteria before changes.
4. Use only a reproducibly pinned **staging/disposable** release installation. Inspect hashes and dry-run diff; explicitly approve activation separately.
5. Execute the numbered tests with disposable accounts and external controlled recipients; redact addresses/tokens, archive MIME and hashes, correlate SMTP codes and queue IDs.
6. Restore/recover and verify no queue corruption. Any unexpected accepted unsigned required message, mutated protected content, unverified restore, changed inbound port 25, or untriaged P1 finding is **NO-GO**.
7. Complete #14 real Mailcow acceptance, #34 enforced branch rules and #36 exact published digest gate before any explicit production release approval.

Do not copy example secrets into shell history, URLs, logs or issue comments. Do not execute legacy full-stack Gate/Milter scripts merely because they exist in historical documentation. Review `README.md`, `docs/MAILCOW_RSPAMD_INTEGRATION.md`, `docs/MAILCOW_SYSTEM_MAILS.md`, `docs/MAILCOW_FAILURE_POLICIES.md`, `docs/MAIL_USAGE_ACCEPTANCE_MATRIX.md` and the release process for exact current commands; commands must be checked against the pinned source before use.

## Decision record

Release 2: **NO-GO for production** pending actual isolated acceptance and security/branch gates. No live test or production release is authorized by this document.
