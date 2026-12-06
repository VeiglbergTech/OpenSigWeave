# Release 2 — acceptance matrix and evidence register

> Status: **NOT RELEASE APPROVED**. This document is a test plan, not proof of test execution. Freeze the exact candidate SHA and artifact digest before acceptance. Historical 2026.11-alpha operator observations are not transferable to Release 2.

## Evidence states

- **Implemented:** confirmed against source at a recorded SHA; no live claim.
- **CI-tested:** successful automated tests at the same recorded SHA, with job URLs and assertions.
- **Isolated Mailcow tested:** executed on a disposable actual Mailcow with version, time, redacted SMTP transcript, queue ID, received redacted `.eml`, attachment SHA-256 and independent DKIM result as applicable.
- **Production approved:** explicit release sign-off after all P1 gates; no current case has this status.

## Release-2 architecture and safety

Native Mailcow flow: authenticated Submission → Postfix → Rspamd → OpenSigWeave Lua → Engine API. No mandatory independent Submission Gate, second Milter, host PyMilter or additional mailflow service. Postfix/Milter and Stalwart adapters remain experimental; the adapter interface is internal, not a public compatibility contract. Mailcow inbound port 25 must not acquire outbound-signature failure behavior.

Effective Failure Policy is **Enabled if Global Enabled OR Domain Signature required On**. An eligible technical error requests temporary SMTP 4xx whenever either switch is On. Only **Global Disabled AND verified Domain Off** permits unchanged delivery; untrusted or unknown snapshots cannot prove Off. Independent Postfix/Rspamd policy still applies. Deliberate skips are not technical failures. **Known residual risk:** if both OpenSigWeave Rspamd enforcement modules are absent or bypassed while Rspamd continues to operate, unsigned mail can be accepted even with Enabled/required; a read-only health check cannot enforce SMTP rejection. This is documented risk, not a passing security test.

## Numbered acceptance cases

**Status: NO-GO / all final Release-2 live acceptance pending.** Source CI evidence in [RELEASE_2_DOCUMENTATION_STATUS.md](RELEASE_2_DOCUMENTATION_STATUS.md) is tied to the earlier exact SHA; no historical alpha observation or disposable simulation constitutes a final real Mailcow acceptance.

| ID | Test goal / initial state | Method | Expected observable SMTP/MIME/UI/DB result | Risk | Required proof artifact | Decision |
|---|---|---|---|---|---|---|
| R2-01 | Clean Mailcow install, no managed OpenSigWeave files | Fresh isolated Mailcow: pin revision; prepare and activate only after approval | Configtest and DB/engine readiness; no unrelated MTA changes | P1 | install log redacted, manifest SHA, configtest, state | **NO-GO / live pending** |
| R2-02 | Existing managed Mailcow and previous revision | Managed previous adapter version: staged in-place update with drift check | Protected policy/keys retained, deployment healthy; drift rejected | P1 | before/after hashes, diff, checkpoint, redacted state | **NO-GO / live pending** |
| R2-03 | Legacy unmanaged integration | Unmanaged legacy adapter: adoption dry-run and rollback | Unknown legacy blocks refused; verified previous state restored | P1 | redacted preflight, backup and rollback diff | **NO-GO / live pending** |
| R2-04 | Fresh target and encrypted backup | Encrypted full backup to independently fresh disposable restore target | Verified age decryption and DB/signatures/IDP restore; local admin works | P1 | backup manifest, restore transcript, hashes | **NO-GO / live pending** |
| R2-05 | Rollback after update failure | Inject controlled update failure in disposable setup then roll back | Previous revision recoverable, no half-active mail path | P1 | failure logs, before/after hashes, health | **NO-GO / live pending** |
| R2-06 | SOGo authenticated new plain and HTML messages | SOGo authenticated plain/HTML new mail | Authenticated accepted mail has correct single plain/HTML signature | P1 | redacted .eml, SMTP code, queue ID | **NO-GO / live pending** |
| R2-07 | Thunderbird authenticated new messages | Thunderbird authenticated plain/HTML new mail | Delivered Thunderbird MIME valid with correct single signature | P1 | client version, .eml, queue ID | **NO-GO / live pending** |
| R2-08 | Outlook authenticated new messages | Outlook authenticated plain/HTML new mail | Outlook HTML/colors and inline reply placement acceptable | P1 | client version, screenshots, .eml | **NO-GO / live pending** |
| R2-09 | Replies, forwards, nested quotations | SOGo/Thunderbird/Outlook reply/forward with quotation markers | Reply/forward quotes preserved; one correct new signature | P1 | original/reply/forward .eml and MIME comparison | **NO-GO / live pending** |
| R2-10 | Inline CID images, PDF/JPEG/ZIP attachments | CID multipart with PDF/JPEG/ZIP + recipient MIME parse | CID references resolve; original PDF/JPEG/ZIP bytes unchanged | P1 | .eml, CID map, source/received SHA-256 | **NO-GO / live pending** |
| R2-11 | Protected S/MIME, signed or encrypted and message/rfc822 content | Signed/encrypted MIME and message/rfc822 negative cases | S/MIME/PGP protected bytes unchanged, safe skip, no false signature | P1 | original/received MIME tree and hashes | **NO-GO / live pending** |
| R2-12 | Two domains, aliases, authorized sender and spoofing attempt | Multi-domain aliases, authorization and spoofing attempts | Authorized aliases sign; spoofed sender rejected by Postfix | P1 | SMTP transcript, policy snapshot, .eml | **NO-GO / live pending** |
| R2-13 | Enabled + Signature required On, Engine/API unavailable | Enabled+Signature required On: stop engine during authenticated DATA/EOM | Enabled+required outage gives DATA/EOM temporary 4xx, no unsigned 250 | P1 | queue IDs, SMTP response, redacted logs, recovery | **NO-GO / live pending** |
| R2-14 | Effective OR Failure Policy and verified Off | Four global/domain combinations, trusted Off vs unknown/On/invalid snapshots | Global Enabled or required On fails closed; only global Disabled plus verified Off passes unchanged | P1 | policy version/ACK, transcript, .eml | **NO-GO / live pending** |
| R2-15 | Global Disabled with verified Domain Off, Engine unavailable | Disabled with trusted Off snapshot; separately verify Domain On and unknown | Verified Off may pass unchanged; On/unknown must request 4xx, no false success | P1 | SMTP transcript, policy, .eml | **NO-GO / live pending** |
| R2-16 | Rspamd unavailable, each authenticated submission listener | Remove Rspamd availability in disposable authenticated listeners; inspect port 25 | Submission listener Milter error gives 4xx; unauthenticated port 25 unchanged | P1 | effective postconf per listener, transcript, logs | **NO-GO / live pending** |
| R2-17 | Both injector and guard absent but Rspamd running | Remove both injector and guard while Rspamd remains healthy | Both modules missing demonstrates residual unsigned pass risk, not proof | P1 residual | controlled transcript, health exit code, risk sign-off | **NO-GO / live pending** |
| R2-18 | Engine TLS, token, timeout, malformed response, MIME limits, DB outage | TLS, timeout, 401/422/503, malformed MIME and DB outage injections | TLS/token/MIME/DB faults yield policy-appropriate result and recovery | P1 | negative-case logs, SMTP responses, MIME hashes | **NO-GO / live pending** |
| R2-19 | System-generated mail classes | Approved authenticated service sender versus excluded classes | Only verified authenticated service mail signed; DSN/bounce/unknown excluded | P1 | class/source matrix, authenticated trace, .eml | **NO-GO / live pending** |
| R2-20 | Final outbound DKIM after signature mutation | Delivered signed email to independently controlled recipient/verifier | Independently verify final recipient DKIM PASS after mutation | P1 | final .eml, verifier output, DNS selector | **NO-GO / live pending** |
| R2-21 | LDAP/AD, OIDC, local emergency admin | OIDC/LDAP/cert and local recovery admin with negative/role cases | Role/CSRF boundaries hold; IdP outage/LDAPS failures deny unsafe access | P1 | redacted audit trail, negative tests | **NO-GO / live pending** |
| R2-22 | UI editor, signatures, rotation, schedules | Browser preview/save/reopen, multi-domain RBAC and DB inspection | Editor/rotation/schedule persisted to DB, forbidden UI actions denied | P2 | browser tests, DB assertions, screenshots | **NO-GO / live pending** |
| R2-23 | Realistic single-instance sustained load | Sustained/burst pinned single-instance benchmark with metrics | Measured error/latency/CPU/RAM/backlog with bounded single-instance limits | P1 | test profile, raw metrics, thresholds, SHA | **NO-GO / live pending** |
| R2-24 | Branch protection, same-SHA CI, beta promotion | Branch/ruleset read-only verification, exact-SHA workflows and beta SHA | Exact-SHA CI green, nonforced automatic beta promotion, rules verified | P1 | GitHub job links, SHA, ruleset evidence | **NO-GO / live pending** |
| R2-25 | Published immutable GHCR image | Final immutable published GHCR artifact scan and attestations | Final published GHCR manifest digest checked against Trivy/SBOM/provenance | P1 | digest, SBOM, Trivy JSON, reviewed exceptions | **NO-GO / live pending** |
| R2-26 | Native HTTPS, port selection, self-signed or provided certificate, legacy proxy isolation | Interactive native/proxy new install, binding conflicts, cert + restart | HTTPS TLS validated; fixed-path redirect and secure cookies; key persists; proxy unchanged | P1 | same-SHA unit tests, real Docker TLS and restart logs, redacted port/IP matrix, fingerprint, browser trust and negative tests | **NO-GO / live pending** |

**Automated versus live:** R2-26 already has a passing disposable TLS Docker test at baseline SHA, but no approved real-host interactive installation acceptance. R2-22 is P2 yet still needs manual UI review. Independent Sent Items IMAP sync [#33](https://github.com/VeiglbergTech/OpenSigWeave/issues/33) is not automatically a Release-2 gate.

## Safe operator sequence (later, only after separate authorization)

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
