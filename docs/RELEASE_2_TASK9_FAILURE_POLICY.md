# Release 2 — Prompt 09: Rspamd Failure Policy and Mailcow error matrix

**Scope:** native Mailcow Rspamd adapter, Issue #14; offline source and CI
verification only. This document is **not** a Mailcow SMTP acceptance record.
No second required Submission Gate, Milter, PyMilter host service, or new
container is introduced. Existing experimental Milter code is unrelated to
this supported Mailcow path.

## Fixed policy semantics

The UI has only **Enabled** and **Disabled**. Historical adapter configuration
aliases are accepted internally for migration, not offered as extra UI modes.
Postfix authenticates and authorizes the SMTP envelope sender; the adapter
does not trust an RFC 5322 From header as proof of identity.

| Condition | Failure Policy Enabled + Signature required On or unknown domain | Enabled + verified Signature required Off | Disabled |
| --- | --- | --- | --- |
| Valid eligible mail, Engine healthy | Insert expected signature | Insert expected signature | Insert expected signature |
| Engine HTTP 401 / 403 / 422 / 500 / 503 | Request temporary SMTP rejection | Pass **unchanged** without signature | Pass **unchanged** without signature |
| DNS / TCP / timeout / TLS / Engine unreachable | Request temporary SMTP rejection | Pass unchanged | Pass unchanged |
| Invalid Engine JSON/UCL, wrong field types or malformed response | Request temporary SMTP rejection | Pass unchanged | Pass unchanged |
| Failed HTTP scheduling, synchronous Lua error or callback exception | Request temporary SMTP rejection | Pass unchanged | Pass unchanged |
| Unsupported *technical* MIME preflight: oversized message, too many parts, header limit | Request temporary SMTP rejection, no Engine request | Pass unchanged, no Engine request | Pass unchanged, no Engine request |
| Unsafe MIME rewrite, CID wrapping or flat-text decoding | Request temporary SMTP rejection | Pass unchanged **before** mutation | Pass unchanged **before** mutation |
| Failed `task:set_message()` or header/Milter mutation **after attempt** | Request temporary SMTP rejection | Request temporary SMTP rejection | Request temporary SMTP rejection |
| Engine returns legitimate empty/no signature, rule NONE, reply injection disabled | Intentional unchanged policy result | Intentional unchanged policy result | Intentional unchanged policy result |
| Signed/encrypted S/MIME, PGP, attached message/rfc822 | Protected: never rewrite, intentional skip | Same | Same |
| Unauthenticated inbound mail, DSN, unallowed auto-system mail | Excluded from outbound adapter, unchanged | Same | Same |
| Missing/corrupt offline snapshot while Engine fails | Request temporary SMTP rejection | No valid Off exemption: reject | Pass unchanged |
| Verified local **v2** Off snapshot retained during prolonged Engine or sync outage | Off exemption applies until authenticated update | Pass unchanged | Pass unchanged |
| Expired legacy **v1** snapshot / hash mismatch / unknown domain | No verified Off exemption: reject | No verified Off exemption: reject | Pass unchanged |
| Milter/Rspamd entirely unavailable on Submission | Postfix must have effective `milter_default_action=tempfail`; Rspamd code cannot enforce this itself | Postfix settings govern | Postfix settings govern |
| All OpenSigWeave Rspamd enforcement modules removed while Rspamd itself stays healthy | **Known residual bypass: may accept unsigned** | Same | Same |

An already attempted message mutation can leave non-atomic intermediate state
if another Rspamd operation fails. The adapter therefore requests a temporary
rejection **even in Disabled**, rather than risk delivering a damaged message.
A `processing_success` log is emitted only after the required MIME and Milter
header changes succeed. An Engine lookup, module-health check, or processing
log is **not** proof of SMTP queue acceptance, actual delivery, or final DKIM.

**Limitations:** A successfully authenticated request still requires domain
authorization and an eligible policy result. An Off exception is trusted only
when installed in the root-managed, validated offline snapshot. For v2
snapshots, an Off→On change cannot be enforced while a mailserver continues
using a previously valid Off version because synchronization is unavailable.
The host `--expect-version` comparison must be checked before announcing
a stricter policy active. The signed/PGP skip is deliberate, not an engine
outage. The fully missing-modules bypass cannot be detected by the normal
Mailcow adapter; the optional guard detects only the missing injector while
the guard is itself active.

## Deterministic automated evidence

Run from the repository root in an isolated CI/container checkout:

```bash
lua5.1 tests/rspamd_domain_policy_test.lua
mkdir -p /tmp/osw-prompt09-fixtures
lua5.1 tests/rspamd_injection_test.lua /tmp/osw-prompt09-fixtures
python3 tests/verify_rspamd_injection.py /tmp/osw-prompt09-fixtures
python3 -m unittest discover -s tests -p test_release2_failure_policy.py -v
python3 -m unittest discover -s tests -p test_domain_policy_sync.py -v
python3 -m unittest discover -s tests -p test_mailcow_fail_closed_gate.py -v
python3 -m unittest discover -s tests -p test_rspamd_contract.py -v
```

Lua mock fixtures validate policy state, errors and no mutation;
Python tests validate read-only effective-listener audit, local snapshot
validation and retention on fetch failure. The CI `Tests` and `Security
scan` workflows remain authoritative for complete tests, security and
Docker coverage. None simulate live Mailcow's final SMTP/Milter/DKIM state.

## Read-only Postfix listener audit — later isolated staging only

Do not change production, WAL-TEST-01, or inbound port 25 as part of this
task. At a separate approved disposable Mailcow test installation, run
from its own Docker Compose root:

```bash
python3 /path/to/OpenSigWeave/scripts/audit_mailcow_submission.py \
  --postconf-command 'docker compose exec -T postfix-mailcow postconf'
```

It reads `postconf -n`, `-M` and `-P`. It validates each *present*
authenticated submission service among `submission`, `submissions`,
`smtps`, `588`, `10465`, `10587` for the expected Rspamd Milter and
effective `milter_default_action=tempfail`; it intentionally ignores the
quarantine/BCC/watchdog internal reinjection listeners 590, 591, 589.
A WARN on port 25 is a manual review of an existing inbound setting:
**never automatically alter port 25** to make the audit green. If listeners
are renamed or customized, independently inspect their effective
configuration rather than treating an unknown port as audited.

This audit proves **configuration only**. It does not show that an Rspamd
module is loaded, that a request reached the Engine, that a 451 reached
the sending client, or that a message was never queued.

## Planned live 4xx and recovery acceptance — not executed

**Only after separate authorization** on a disposable Mailcow installation
with synthetic domain/mailboxes. Never deliberately stop production Rspamd,
DNS, Postfix, TLS, Engine or PostgreSQL. Record the Mailcow revision,
OpenSigWeave commit/release, effective submission listener, envelope sender,
authenticated username (redacted), selected policy version, mail queue ID,
bounded OpenSigWeave failure ID, client-observed final SMTP code, and
redacted server logs. Never store actual credentials, signed mail contents,
secrets or raw Engine error bodies in issues.

1. Establish healthy baseline with exactly one signature, preserved
   attachment/CID, SOGo/Thunderbird/Outlook, verified final DKIM.
2. Check each actual authenticated Submission listener using the read-only
   audit and Postfix/SOGo configuration. Explicitly record port 588 and
   any HAProxy 10465/10587 listeners actually in use, without changing port 25.
3. For eligible **Signature required On** domain and Failure Policy Enabled,
   simulate Engine HTTP 401/422/503, DNS/TLS/timeout, malformed Engine
   response, and controlled database outage in the isolated lab. Every
   test must result in SMTP 4xx (typically 451), with **no** `250 queued`
   or accepted message at that transaction. Use correlated Postfix queue
   and Milter logs, not just the mail client's error text.
4. Repeat on a verified **Off** domain and global Disabled: pre-mutation
   failures permit unchanged unsigned mail as configured. Simulate
   post-mutation failures to verify they **do not** accept damaged mail.
5. Exercise invalid/missing local policy snapshot, an unknown domain,
   expired v1 snapshot, long-lived v2 Off exemption, emergency strict
   override, and unsuccessful policy synchronization. Verify the last
   trusted local file is retained, and compare the desired policy hash
   with the installed `--expect-version` ACK (missing ACK is **pending**).
6. In isolated outage tests, separately remove Rspamd connectivity and
   disable **only** the injector while the optional guard runs. Verify
   the actual Postfix Milter outage action per Submission listener. The
   simultaneous removal of **all** Rspamd enforcement modules remains a
   documented residual risk, **not** a test to run against live mail.
7. Restore the original Engine, database, Rspamd and policy configuration.
   Recheck exact effective settings and send a fresh controlled message.
   Verify one signature, no duplicate, valid final DKIM and intact MIME.
   Archive redacted logs and explicit PASS/FAIL per case. Until then
   #14 and the Release 2 SMTP acceptance remain open.

For a **single controlled** real SMTP 587/465 acceptance test, the
pre-existing `scripts/probe_mailcow_submission.py` helper supports
`--expect temporary-reject` or `--expect accepted` and **requires**
`--confirm-isolated-test`. It prompts for the SMTP password; do not
paste passwords in commands or logs. It does not support 588 directly:
validate SOGo's port-588 flow using the isolated SOGo client and Postfix logs.

Related: [Mailcow integration](MAILCOW_RSPAMD_INTEGRATION.md),
[domain policy](MAILCOW_DOMAIN_FAILURE_POLICIES.md),
[accepted Mailcow usage matrix](MAIL_USAGE_ACCEPTANCE_MATRIX.md).
