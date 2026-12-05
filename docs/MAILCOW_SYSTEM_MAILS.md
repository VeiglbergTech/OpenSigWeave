# Release 2 — Mailcow system-mail source and signing policy (Prompt 08)

> **Release-2 source/CI versus real evidence (Prompt 21, 2026-12-05):** [consolidated verified status and unresolved P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered acceptance matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). Historical alpha observations, unit tests and disposable Docker do **not** certify complete Release-2 Mailcow operation or production use.


**Status:** source audit plus synthetic adapter fixtures. **Not a live Mailcow acceptance.**
The service-mail decision precedes the Engine request and MIME mutation. A class
that bypasses authenticated Rspamd processing is never reported as signed.

## Source and architectural evidence (2026-12-04)

Mailcow upstream repository, inspected commit
[`4721f2e7060e2bec35f1d8c2d32683d49ea78760`](https://github.com/mailcow/mailcow-dockerized/tree/4721f2e7060e2bec35f1d8c2d32683d49ea78760):
[Postfix main.cf](https://github.com/mailcow/mailcow-dockerized/blob/4721f2e7060e2bec35f1d8c2d32683d49ea78760/data/conf/postfix/main.cf),
[Postfix master.cf](https://github.com/mailcow/mailcow-dockerized/blob/4721f2e7060e2bec35f1d8c2d32683d49ea78760/data/conf/postfix/master.cf),
[SOGo SMTP bootstrap](https://github.com/mailcow/mailcow-dockerized/blob/4721f2e7060e2bec35f1d8c2d32683d49ea78760/data/Dockerfiles/sogo/bootstrap-sogo.sh).
The [official Mailcow watchdog documentation](https://docs.mailcow.email/post_installation/firststeps-authorize_watchdog_and_bounces/)
confirms direct-to-recipient-MX notification delivery during infrastructure outages.

Mailcow's main.cf sets both `smtpd_milters` and `non_smtpd_milters` to
Rspamd. **Passing a Milter is not evidence of an authenticated sender**:
OpenSigWeave requires an actual nonempty Rspamd `task:get_user()` and SMTP
envelope `task:get_from(1)`. The message's `From`, `Sender`,
`Return-Path`, `Auto-Submitted`, local IP and other RFC 5322 headers are
not authentication evidence. SMTP sender ownership belongs to Postfix.

Mailcow master.cf: authenticated-client Submission normally enters on
587/465 (also proxy listeners 10587/10465); SOGo uses port 588 with its
own sender restrictions; incoming port 25 disables SMTP AUTH; quarantine
590, BCC reinjection 591 and watchdog check 589 explicitly disable Milters.
The sender identity exported on a particular SOGo or internal-service
transaction remains subject to **live validation**, not assumption.

**Explicit release boundary:** system mail is eligible only when provenance and authenticated service mailbox plus permitted envelope sender have actually been established. A visible `From`, `Auto-Submitted`, loopback source or presence in Rspamd does not by itself authorize a signature. Quarantine, BCC reinjection, DSN, local pickup, inbound and unverified Mailcow UI notifications are not automatically signed. Supported status is source implementation/synthetic fixtures; real authenticated SOGo invitation and Mailcow system routes remain unverified.

## Policy and security invariant

1. **Ordinary user SMTP AUTH:** eligible only when Postfix authorizes the
   envelope, `get_user` and nonempty `get_from(1)` are present, Engine
   returns an eligible signature and MIME preflight passes. SOGo calendar
   invitations may be eligible in this route; only `text/plain` and
   `text/html` parts are rewritten, never `text/calendar` iCalendar parts.
2. **Auto-generated service mail:** `Auto-Submitted: auto-generated` is
   eligible **only** with an exact lowercase address in root-managed
   `system_mail_senders` AND equal authenticated SMTP username and envelope
   sender. Aliases/delegation are *not* automatically trusted; Mailcow
   must independently authorize the sender and the domain's Engine policy
   must select a signature. The allowlist is disabled by default.
3. **Autoreplies and unknown automatic types:** `auto-replied` and any
   unknown non-`no` Auto-Submitted token are intentionally left unchanged.
   Other auto-generated mail without the exact allowlist is also unchanged.
4. **DSN/bounce/MDN:** null/empty envelope senders, top-level
   `multipart/report`, `message/delivery-status`, or
   `message/disposition-notification` are never mutated. Preflight
   continues to skip S/MIME, PGP and encapsulated messages. Already
   DKIM/ARC-signed messages are not rewritten.
5. **Unauthenticated/local/inbound:** skip regardless of displayed From
   or network origin. Do not apply a blanket port-25, `permit_mynetworks`,
   Milter, local-delivery or forwarded-mail signing exception.
6. **Failure Policy:** Enabled + per-domain Signature required applies to
   **eligible authenticated** requests and their technical errors where
   supported by Rspamd/Postfix. Excluded mail is an *intentional skip*, not
   an Engine failure; it is neither signed nor success telemetry.
   If a Milter or enforcement module is bypassed entirely, no signature
   enforcement or positive verification can be claimed.
7. **SPF/DKIM/DMARC and anti-loop:** no forged third-party author identity,
   no re-signing already authenticated bytes, no rewriting DSNs, vacation
   replies or quarantine/BCC copies. Test final DKIM after Mailcow's actual
   message modifications. SPF/DMARC for direct-to-MX watchdog notices is
   independent of OpenSigWeave.

**Important limitation:** `Auto-Submitted` is user-controlled message
metadata and can be forged by an authenticated client. It is an opt-out
classifier, **not** a tamper-proof guarantee that required signatures cannot
be evaded. Sender authorization is based on SMTP AUTH/envelope, never this
header. A strict mandatory-signature contract would need a separate trusted
message classification attestation; do not claim that Release 2 provides it.

## Source/path matrix

| Message class | Origin -> path | Rspamd/SMTP AUTH reachability | Policy | Evidence state |
| --- | --- | --- | --- | --- |
| SOGo ordinary user email | SOGo -> Postfix :588 -> SMTP Milter | Possible; authenticated principal must be verified | Eligible normal user signature | Synthetic; live pending |
| SOGo iCalendar invites/replies | SOGo -> Postfix :588 when it uses SMTP | Conditional; calendar object alone is not SMTP AUTH evidence | Sign eligible text, preserve ICS | Synthetic MIME expectation; live pending |
| Other client user mail | SMTP AUTH :587/:465 or proxied listeners | Yes when actually authenticated and authorized | Eligible; no duplicate signature | Existing fixtures; live pending |
| Service-generated notification via auth Submission | Configured service -> SMTP AUTH -> Postfix/Rspamd | Yes only with exact login/envelope and root allowlist | Eligible when Auto-Submitted auto-generated | New synthetic fixture; live pending |
| Mailcow web/UI notice | PHP/internal system transport, version-dependent | **Not established** by its From or host | Excluded unless explicitly routed through verified service SMTP AUTH | Unsupported pending trace |
| Postfix-local submitted message | pickup/cleanup -> non_smtpd_milters | May reach Rspamd but normally no SMTP AUTH | Never auto-sign | No-auth bypass |
| DSN/bounce | Postfix bounce/defer, usually null MAIL FROM | May hit non-SMTP Milter without user | Never mutate or block as signer | Excluded |
| Automatic reply/vacation | SOGo/Dovecot or other service-specific path | Source-dependent | Auto-replied -> never sign | Excluded |
| Quarantine reinjection | Postfix :590 | Milter explicitly disabled | Never sign | Intentional bypass |
| BCC reinjection | Postfix :591 | Milter explicitly disabled | Never sign | Intentional bypass |
| Watchdog outage notice | Watchdog container directly to external MX | Rspamd bypassed entirely | No signature; preserve emergency path | Technically unreachable |
| Watchdog self-test | Postfix :589 | Milter explicitly disabled | Never sign | Intentional bypass |
| Internet inbound | MX :25 / 10025 -> Rspamd | No SMTP AUTH principal | Never outbound-sign | Excluded |
| PGP/S/MIME, already DKIM/ARC signed | Any message in a supported path | Irrelevant | Never rewrite protected bytes | Synthetic policy guard |
| Other/custom system notification | Unknown source/route | **Not verified** | Excluded until exact source and auth confirmed | Unsupported |

No row above represents a verified live signing result. A signed delivery
requires a trace correlated with its queue ID and received raw MIME; a
successful Engine HTTP request or Rspamd module health check is insufficient.

## Managed opt-in (no new container, daemon or Milter)

Use a dedicated **real Mailcow service mailbox** and configure its producing
service to submit via authenticated SMTP, with Postfix sender-ownership
restrictions preserved. In the first release-pinned, SHA-256-verified host
`prepare` command, append one or more options:

```text
--allow-system-sender service@example.org
```

The option is an email address, not a credential. The installer validates
lowercase addresses, duplicates and total count (maximum 64), stores them
inside its root-controlled adapter settings, and preserves them on subsequent
`prepare` runs. Supply an explicit replacement list to update the allowlist.
To clear all entries, run the reviewed prepare operation with
`--clear-system-senders`. Its normal absence means no automatic system
sender is newly enabled. Never hand-edit the managed Rspamd block and expect
undetected changes to survive the integrity checks.

This does **not** authorize a forged envelope, transform no-auth mail into
SMTP AUTH, change a Mailcow listener, expose an Rspamd port, or guarantee that
the producer actually uses Submission. Local system mail that bypasses it
must remain unsupported until a safely authenticated source integration is
demonstrated.

## Isolated live acceptance catalogue — not executed

For each case: use an isolated disposable Mailcow, test-domain accounts only;
record Mailcow Git revision, Postfix `postconf -n` / `postconf -P` as
applicable, actual listener, queue ID, envelope and authenticated user
(redacted), Rspamd symbol result, Engine decision, recipient's complete raw
`.eml`, body/attachment hashes and final DKIM verification. Never store
secrets, live mail or credentials. WAL-TEST-01 is outside this prompt.

| ID | Isolated test | Expected result |
| --- | --- | --- |
| SM01 | SOGo user HTML/plain | One valid signature; real AUTH and envelope proven |
| SM02 | SOGo iCalendar REQUEST/REPLY; MIME alternative+calendar | Editable text signed only when eligible; ICS unchanged byte-for-byte |
| SM03 | Auto-generated authenticated service sender in allowlist | Exactly one expected signature; no other sender matched |
| SM04 | Auto-generated without allowlist, differing user/envelope or spoofed From | No rewrite, no fake signature or unrelated user signature |
| SM05 | Actual Mailcow UI message and quarantine/reinjection | Log exact transport and bypass; never claim signed |
| SM06 | DSN with null MAIL FROM, multipart/report and MDN | Identical protected body and correct delivery |
| SM07 | Vacation/automatic reply with auto-replied | No rewrite or loop |
| SM08 | Watchdog direct-MX notice and port 589 check (isolated outage drill only) | No OpenSigWeave dependency, verify independent SPF/DMARC |
| SM09 | Existing S/MIME, PGP and DKIM/ARC signed messages | Signature validity retained; no mutation |
| SM10 | Incoming port 25 versus 587/465/588/HAProxy Submission | Inbound no injection; each auth path verified |
| SM11 | Technical API/TLS/DB outage with Required On/Off for eligible service sender | Correct Enabled/Disabled behavior; 4xx only where applicable |
| SM12 | Module disappearance/recovery (isolated lab only) | Module checks and recovery, documented both-modules-bypass limitation |

**All SM01–SM12 live acceptance cases remain pending.** Lua/Python
fixtures are not a production-equivalent Mailcow SMTP/DKIM test.
