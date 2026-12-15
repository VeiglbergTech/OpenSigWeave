# Mailcow/Rspamd: durable offline domain signature requirements

> **Release-2 source/CI versus real evidence (Prompt 21, 2026-12-05):** [consolidated verified status and unresolved P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered acceptance matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). Historical alpha observations, unit tests and disposable Docker do **not** certify complete Release-2 Mailcow operation or production use.


**Scope:** Authenticated outbound submissions when OpenSigWeave is unavailable but **Mailcow/Rspamd and the Milter remain healthy**. This feature does not handle complete Rspamd failures. It needs no new permanent daemon or Docker container.

**Operational acceptance:** A protected local snapshot version/ACK proves only that an offline policy was stored, **not** that a real mail was signed or SMTP-rejected. With Enabled, a missing/invalid/unknown rule cannot be silently interpreted as an explicit Off exemption. Live sync, listener and EOM evidence remain pending in R2-13–R2-18.

## Domain behavior

| Failure Policy | Domain: Signature required | Engine healthy | Engine unavailable / invalid API response |
| --- | --- | --- | --- |
| **Enabled** | **On** | Normal signatures | SMTP 4xx temporary rejection |
| **Enabled** | **Off** | Normal signatures | SMTP 4xx temporary rejection |
| **Disabled** | **On** | Normal signatures | SMTP 4xx temporary rejection |
| **Disabled** | **Off** | Normal signatures | Accept unchanged only with trusted Off snapshot |

**Final OR rule:** a technical failure requests temporary SMTP rejection if
Global Failure Policy is Enabled **or** the sender domain requires a signature.
Only Global Disabled plus a verified local Off entry may accept unchanged mail.
Unknown domains and missing/corrupt/expired snapshots cannot prove Off; they
fail closed. Local emergency On overrides also apply with Global Disabled.

The setting is domain-wide. The lookup uses only the authenticated SMTP envelope-sender domain; a spoofable message From header is not consulted. Domain matching is exact and case-insensitive; a parent domain does not exempt subdomains. Mailcow sender authorization, aliases and delegated send-as remain independently enforced. Unauthenticated inbound traffic is unaffected.

An intentionally empty signature, a disabled reply signature or a deliberate MIME skip is not a technical outage. During API failure, the adapter must leave message bodies, original selector markers, headers and MIME unchanged.

## V2 snapshot: durable last known good

The authenticated HTTPS endpoint **GET /api/v1/mail/domain-policy** now exports this schema:

~~~json
{
  "format": "opensigweave-domain-policy-v2",
  "generated_at": 1000000000,
  "policy_version": "<64 lowercase hex characters>",
  "domains": {"example.test": false, "required.test": true}
}
~~~

The version is SHA-256 of the canonical ASCII JSON domain map (sorted keys, compact separators, ASCII escapes); unlike generation time, this fingerprint remains stable between polls unless a domain decision changes. **The digest is an identifier, not a digital signature or independent proof of server authenticity.**

The administrative shell downloads through authenticated HTTPS, validates the canonical digest and atomically installs a root-owned read-only snapshot. The primary Rspamd controller uses the existing worker with asynchronous verified HTTPS, bounded responses and a dedicated worker-owned writable cache; invalid or missing evidence cannot establish an Off exemption. The cache and administrative snapshot are separate so a poll does not apply or race administrative settings. Preserve the existing trust boundary and do not expose credentials.

A securely installed **v2 policy has no rolling 24-hour expiry**. A previously verified Off entry remains usable after days of API downtime and Rspamd restarts, but **only with Global Disabled**. On failure Rspamd evaluates the protected local snapshot without asking OpenSigWeave again. Global Enabled always rejects technical faults. With Global Disabled, a verified On entry, emergency required override, invalid structure, unknown domain, or missing/untrusted data requests temporary rejection.

Old v1 snapshots remain readable only during their original bounded lifetime and can expire after 24 hours. Before relying on long outages, use the reviewed shell lifecycle and verify a v2 snapshot. A failed upgrade/sync must not replace the last known good.

## Installation and reliable synchronization

Use the [shell lifecycle](MAILCOW_SHELL_LIFECYCLE.md). The default 30-second
controller interval is configurable centrally (30–3600 seconds); changes to
this and other adapter settings need an explicit sync, install or update.
No external timer, cron or global manager is installed. On the Mailcow host:

```bash
sudo ./osw-adapter.sh status
sudo ./osw-adapter.sh sync
sudo ./osw-adapter.sh verify
````

Compare the desired digest to the actual runtime cache and authenticated host
report in System Status / Advanced Diagnostics. Shell status shows the admin
snapshot. An Off → On change is pending until acknowledged by the host. A
valid durable v2 Off exemption cannot be remotely revoked during a partition.
If urgent stricter behavior is required, use a separately reviewed local
operator intervention (or hold affected mail); do not edit managed UCL behind
the script's integrity checks. Existing manual emergency overrides retain
their historical semantics, but the managed UI does not invent an unsupported
setting. Global Enabled always requests temporary rejection on a technical
failure; Global Disabled may accept only a verified exact Off exemption.

## Troubleshooting, rollback and mandatory SMTP evidence

If optional mail suddenly defers, verify the v2 file, root directory and file permissions, matching envelope sender domain, optional strict overrides, loaded Rspamd modules and the actual host-side ACK. A 401/403 suggests API key/permissions issues; 500/503 or timeout suggests backend/network issues. Failed downloads, malformed JSON and version mismatch do not replace the last-known-good snapshot. Correct a bad toggle in OpenSigWeave, synchronize and acknowledge on each mailserver. Remove separately reviewed emergency overrides only after confirming the new policy. A rollback to global-only mode changes delivery guarantees and needs an explicit administrative decision, not a silent fallback.

On a **disposable Mailcow only**, verify actual authenticated SMTP acceptance for Off and temporary rejection for On on engine outages; assert no required-domain mail is accepted or queued. Repeat with API 401/403/500/503, timeouts, malformed JSON, unknown/corrupt policies, exact subdomains, >24h outage, Rspamd restart, local strict overrides and both toggle directions with version ACK. After recovery validate signature rules and exactly one signature, original attachments and MIME, sender authorization, inbound isolation, and externally **valid DKIM**. Do not induce outages on production. Lua mocks and green CI are **not** full Mailcow/Milter acceptance evidence.

See [global failure policy](MAILCOW_FAILURE_POLICIES.md) and [Rspamd integration](MAILCOW_RSPAMD_INTEGRATION.md).
