# Mailcow / Rspamd adapter integration (staging only)

> **PR #57 transition:** The new staging procedure is documented in [Mailcow shell adapter lifecycle](MAILCOW_SHELL_LIFECYCLE.md). The signed-package, global-manager and timer instructions below are historical migration references, not the new installation procedure. The draft remains non-installable pending live acceptance.

> **Release-2 source/CI versus real evidence (Prompt 21, 2026-12-05):** [consolidated verified status and unresolved P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered acceptance matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). Historical alpha observations, unit tests and disposable Docker do **not** certify complete Release-2 Mailcow operation or production use.


**Release-2 architecture (2 December 2026):** The supported normal path is
authenticated Submission -> Postfix -> Rspamd -> OpenSigWeave Lua -> Engine API.
No second required Submission Gate, proof Milter, PyMilter host package,
dedicated mail-processing systemd service or public Rspamd listener is needed.
A host-side policy-sync timer, if used, is configuration maintenance rather
than an independent SMTP enforcement layer. Eligible **outbound system-generated
mail** still needs a distinct, safely authenticated source/sender integration
and real acceptance. Never expand incoming unauthenticated port 25 or trust a
spoofable `From` header merely to enable systemmail signing.

**Status:** MIME rewrite regression tests run on `dev` with Lua fixtures parsed again by Python's real MIME parser (including nested sibling multipart, Unicode, long headers, inline CIDs and binary attachments). On 24 November 2026, an operator additionally reported successful CID delivery and correct SOGo 5.12.13 reply-signature placement on isolated Mailcow, plus an observed SMTP `4.7.1` temporary rejection on an OpenSigWeave injection failure. Those operator observations are **partial live acceptance only**: no sanitized raw-message evidence or post-injection external DKIM verification is archived here, and Outlook/Thunderbird, Milter outages, binary attachments and the complete usage matrix remain pending. Do **not** enable this on a production mail flow until the remaining acceptance checks succeed on a disposable Mailcow instance. Track cases in [mail usage acceptance matrix](MAIL_USAGE_ACCEPTANCE_MATRIX.md).

For the system-mail source matrix, explicit authenticated service-mailbox opt-in,
source bypasses and the pending isolated test catalogue, see
[Mailcow system-mail policy](MAILCOW_SYSTEM_MAILS.md). A bypassed or excluded
message is never reported as successfully signed.

The Release-2 [Failure Policy matrix and read-only Postfix listener audit](RELEASE_2_TASK9_FAILURE_POLICY.md) documents HTTP, DNS/TLS/timeout,
preflight, policy snapshot and mutation failure semantics, plus the later
isolated 4xx/recovery acceptance. It is not a live SMTP certificate.

OpenSigWeave runs in its own Compose stack. The adapter runs inside Mailcow's Rspamd. Do not merge or replace Mailcow's bundled `rspamd.local.lua`.

**Normal Release-2 path:** authenticated Submission → Postfix → Rspamd → OpenSigWeave Lua → Engine API. There is **no required second Submission Gate/Milter, host PyMilter installation, extra container or publicly exposed Rspamd port**. This document contains opt-in historical research; commands under legacy/manual/independent-guard headings must not be interpreted as default production instructions. In particular do not enable new mailflow interception, change inbound port 25, restart a live Mailcow instance or trust a spoofable `From` header without a separate approved host-specific change. With Enabled + Signature required, technical processing errors should produce a temporary SMTP 4xx where the existing Rspamd/Postfix path can enforce it; simultaneous absence of all OpenSigWeave Lua enforcement modules is a known unsigned-bypass risk. Actual DATA/EOM, failure and final recipient DKIM remain pending isolated acceptance.

## Normal release installation — one path for local and remote Mailcow (historical)

1. Deploy an **approved, published OpenSigWeave release image** with embedded
   release tag/revision metadata; development builds without that metadata
   deliberately provide no production adapter download commands. Log into
   **Admin → System → Mail Server**, select **Mailcow / Rspamd** and save an
   HTTPS engine endpoint reachable **from inside** the Mailcow Rspamd container.
   Choose the desired Failure Policy (Enabled or Disabled) before copying commands.
   The UI stores a desired value; the actual Mailcow policy changes only after
   explicitly running the host setup commands and verifying SMTP behavior.
   It can be an existing reverse proxy on the same host, another Docker
   network or another host. Use a valid, trusted TLS certificate.
2. On the Mailcow host, open a terminal **inside the existing Mailcow Compose
   checkout directory** (not necessarily /opt/mailcow-dockerized).
   Copy the **first** terminal block from the UI. It checks the published
   GitHub Release tag against the exact image revision, downloads **thirteen small
   files** only from that immutable revision and independently validates the
   SHA-256 digest of every file before running the installer. The bootstrap
   writes a private source manifest binding the thirteen files to that revision;
   `mailcow_setup.py prepare` and `diff` reject missing or changed manifests.
   A pre-prepare **hash-only diff** is printed without displaying the Engine
   key or the complete configuration. An interactive `PREPARE` confirmation
   is required before changes to the host. No Git clone, new daemon,
   container or Docker port is needed.
3. At the masked terminal prompt, enter the existing
   **ENGINE_API_KEY from the protected OpenSigWeave .env on the application
   host**. For separate hosts, transfer it using an administrator-controlled
   encrypted channel or a secure password manager; do not copy all of .env,
   paste the key into the UI, shell command, URL, chat, logs or issue tracker.
   First-time preparation stores the key under
   /etc/opensigweave-mailcow/engine.key (0600, root-owned).
4. Preparation **validates without installing** the domain policy from
   GET /api/v1/mail/domain-policy using verified HTTPS and the engine key.
   It uses the authenticated sync helper's `--dry-run` mode, so an update
   does not prematurely replace the running Mailcow policy snapshot.
   Explicit activation then performs the real authenticated policy sync.
   A missing, invalid, unauthenticated or stale policy **blocks
   activation**; a first-time prepared installation without a local policy
   reports the snapshot as **pending**, not operational. An unrelated,
   untracked policy snapshot on a first managed installation is refused
   rather than overwritten; already managed installations validate the
   current snapshot with the verified existing sync helper before updating.
   If a Mailcow restart changed the legacy policy owner, the old bytes are
   untrusted and remain untouched; migration requires a fresh authenticated
   snapshot in the new protected store before switching the runtime.
   It installs four Lua modules and manages only a delimited section of the
   existing Mailcow rspamd.conf.local, leaving unrelated sections unchanged.
   For an existing **unmanaged** OpenSigWeave section, the installer refuses
   implicit takeover. A separate, explicit `--adopt-unmanaged` option on
   the **prepare** action supports a narrowly validated legacy UCL block:
   it checks the exact HTTPS Engine URL, reuses the already configured Engine
   key without displaying it, preserves Enabled/Disabled plus supported
   timeout/image/response-size settings, and creates a 0600 root-only
   `/etc/opensigweave-mailcow/legacy-backup.json` containing the old config
   and adapter files before any live configuration replacement. Unknown
   options, duplicate blocks, existing managed state, or an unexpected local
   policy/synchronizer are refused. The local administrator must deliberately
   enable this option after inspecting the pinned release and taking an
   independent backup. The old files are recoverable with the managed
   `rollback` command, which restores legacy configurations instead of
   deleting them. Keep the backup securely: it contains the Engine API key.
   A successful prepare is not activation: inspect the diff, run the usual
   `activate` action, and test actual SMTP before enabling production
   traffic. Neither this adoption nor normal activation installs the
   an independent Postfix proof Milter. That extra Milter is **not required**
   by Issue #14 under the revised Mailcow architecture.
   It checks rspamadm configtest before returning success.
5. Copy the **second** terminal block. It repeats validation, fetches the
   authenticated policy into the external store, installs the managed override,
   recreates only rspamd-mailcow if activation changes, verifies the actual
   read-only bind and worker access, and enables the root-owned systemd timer
   to sync policy every five minutes. It prints an explicit **SMTP still
   untested** notice. Repeated intact activation needs no recreation.
   A host without systemd needs an equivalent root cron job and does not
   silently report activation successful. No public controller port is needed.

**Managed Rspamd files:**
data/conf/rspamd/plugins.d/opensigweave.lua,
data/conf/rspamd/lua/opensigweave_mime.lua,
data/conf/rspamd/lua/opensigweave_cid.lua and
data/conf/rspamd/lua/opensigweave_domain_policy.lua.
The policy snapshot is now stored under
`/var/lib/opensigweave-adapter/policy/policy.json` (root-owned directory 0755,
file 0644). The OSW-owned `docker-compose.override.yml` binds the entire
directory read-only at `/etc/opensigweave-policy/`. Ordinary Compose config
must include this mount; the installer refuses foreign/ambiguous overrides
rather than overwriting them. The historical Mailcow-local policy is retained
during migration, never chowned or copied into the trusted new store.
The installation also creates a protected engine-key file, root-managed
installation state, host-side Python synchronization/mount helpers and timer.
It does **not** overwrite rspamd.local.lua, Mailcow's original Docker Compose,
Postfix, networks, port mappings or unrelated Rspamd filters.

The standard setup intentionally retains inline_images = "external", as CID
signature-image rewriting remains an **experimental opt-in**. Enable CID only
after actual Mailcow SMTP, attachment and final DKIM acceptance; installing
the CID support module alone does not change MIME output.

The managed block uses the administrator-selected global Failure Policy
(`enabled` or `disabled`) with `domain_policy_file` set; the historical
managed default was `enabled`. Only with Enabled, Signature required **Off**
uses an authenticated local exemption to send unsigned. **On**, unknown or
invalid/missing local policy requests a temporary SMTP 4xx rejection.
With Disabled, all domains send unsigned if OpenSigWeave is unavailable. A stale local Off exemption cannot be revoked while the
sync path is offline. Inspect changes with the policy status command below
and compare to Admin → Domains' desired policy_version before relying on
any changed requirement.

The installer also installs a root-owned global /usr/local/bin/osw-adapter
launcher and its management runtime. The published stable/beta channel is
recorded explicitly; old installations without channel metadata require an
explicit channel for installation/update. Use sudo osw-adapter status --json
or sudo osw-adapter doctor --json for sanitized local diagnostics. The old
commands remain supported for compatibility.

From the same Mailcow directory, inspect with:

~~~bash
sudo python3 /usr/local/lib/opensigweave-mailcow/mailcow_setup.py status --mailcow-root "$PWD"
sudo python3 /usr/local/lib/opensigweave-mailcow/mailcow_setup.py sync --mailcow-root "$PWD"
systemctl status opensigweave-mailcow-policy.timer
~~~

Stop future synchronization with
sudo systemctl disable --now opensigweave-mailcow-policy.timer.
For an **existing managed installation**, each changed preparation retains
one root-owned, 0600 previous-revision checkpoint at
`/etc/opensigweave-mailcow/previous-managed.json`. To return to the
immediately previous managed adapter revision (and retain the current
ENGINE_API_KEY and last-known-good domain policy), explicitly run:

~~~bash
sudo python3 /usr/local/lib/opensigweave-mailcow/mailcow_setup.py rollback-update --mailcow-root "$PWD"
~~~

The return-to-previous operation verifies managed file hashes and the
checkpoint, refuses a changed unrelated Rspamd section, runs
`rspamadm configtest`, recreates **only** `rspamd-mailcow` when the external
layout is involved and reloads the managed systemd timer. Cross-layout rollback
requires the same Engine and a trusted equivalent legacy policy before and
after recreation; otherwise it stops or retains the recovery journal. The
mount-aware management runtime remains installed on a cross-layout rollback.
Activation records
SHA-256 digests of the managed systemd service and timer; subsequent status,
activation and update checks refuse silently overwriting locally modified
units. The adapter's `activation_status=configured-unverified` is never
claimed as successful SMTP delivery. To uninstall
the managed adapter completely or restore the original deliberately adopted
legacy files, use the separate `rollback` command:

~~~bash
sudo python3 /usr/local/lib/opensigweave-mailcow/mailcow_setup.py rollback --mailcow-root "$PWD"
~~~

It first checks managed file hashes and refuses administrator edits.
The protected engine secret and historical backups are retained. The explicit
successful external-layout uninstall removes the OSW mount and its active
snapshot, preserving the old Mailcow-local policy. Restoring an adopted manual
policy requires a trusted equivalent snapshot; a failed uninstall preserves
the recovery journal and the last valid external snapshot.

**Crash recovery:** Each prepare/activate/rollback-update and external-layout
uninstall writes a root-only
`transaction-pending.json` before changing managed files. A process
interruption leaves the journal in place; `status`, `prepare`, `sync` and
`activate` refuse to present the installation as healthy. Inspect the
environment and explicitly run
`sudo python3 /usr/local/lib/opensigweave-mailcow/mailcow_setup.py recover --mailcow-root "$PWD"`
to restore the pre-transaction files. The mount-aware runtime journal also
records recreation intent and previous timer state; recovery reconciles the
container, checks the effective/live mount and restores the timer. Old
pre-mount journals restore disk files only; validate and restart separately
if needed. Independently repeat the approved authenticated SMTP/DKIM tests.
Recovery does not falsely mark an installation as SMTP-accepted. Do not recover an actively running transaction
or delete a journal just to silence an error. Serialize administrator
operations; do not invoke competing installation commands.

After the first real API-key-authenticated adapter request OpenSigWeave
persists setup completion and collapses the configuration behind
**Reconfigure Mail Server**. Active / Active Xm / Active Xh / Unverified are
activity timestamps, not verified signature insertion. Optional advanced
module checks may report Error when a required symbol is affirmatively absent;
they require an existing private controller path, never a public endpoint.
Real SMTP acceptance and final received HTML, plain text, MIME and DKIM
verification remain separate release gates.

The admin API never returns ENGINE_API_KEY.
Do not infer SMTP delivery, inline CID rendering, valid DKIM or safety of
production rollout from a successful HTTP request, mocked test or
rspamadm configtest.


## Explicit legacy-adapter adoption (isolated/staging Mailcow)

The normal UI-generated bootstrap protects verified release files and does
**not** automatically add the `--adopt-unmanaged` option. On a test host with
a **verified, immutable release revision** already staged by that bootstrap,
an administrator can opt in by adding the flag to the pinned
`mailcow_setup.py prepare` command. Do not fetch unsigned/unverified files
from an arbitrary branch to run as root. The full command still requires
`--source`, `--revision`, `--engine-url` and `--mailcow-root`.
No secrets belong in CLI parameters or ticket output.

The adoption parser is intentionally conservative: it accepts a **single,
standalone** `opensigweave { ... }` block with JSON/UCL string or number
values for `api_url`, `engine_api_key`, `failure_policy`, `timeout`,
`max_response_size` and `inline_images`. Unsupported layouts/options are
**stopped** for explicit migration review, not silently discarded. A requested
failure policy may not contradict the existing one. The prior independent
host-side .tar.gz backup should be retained separately. The installer stores
an additional private backup at
`/etc/opensigweave-mailcow/legacy-backup.json` (mode 0600), which includes
sensitive configuration; never upload or disclose it.

A configuration or policy-sync error during adoption triggers restoration of
the original Rspamd files and local managed-install secrets. The managed
`rollback` restores the saved manual block and modules after a successful
adoption. If the restored Rspamd configuration fails validation, the rollback
reinstates the managed files rather than leaving a mixed state. Automatic
upgrades never repeat an unmanaged takeover. Existing independent
`opensigweave_guard.lua` remains administrator-owned; it is **not**
silently replaced or brought under installer state management.

**Do not install the historical independent proof Gate/Milter in normal
Mailcow deployments.** Its source remains archived research for a future
standalone Postfix adapter. Both OpenSigWeave Lua enforcement modules being
absent while Rspamd is healthy is a deliberately **documented residual risk**,
not an unsatisfied second-Milter Release-2 prerequisite. See
[canonical adapter architecture](MAIL_ADAPTER_ARCHITECTURE.md).

## Independent missing-plugin guard (experimental, opt-in; isolated Mailcow only)

**Reproduced fail-closed gap, 24 November 2026:** with `rspamd-mailcow` running but `plugins.d/opensigweave.lua` disabled, Postfix SOGo submission accepted an email **without a signature**. The previous `milter_default_action=tempfail` did not protect this case because the Milter itself remained reachable. Issue #14 remains open.

A separate Rspamd postfilter in `rspamd/opensigweave_guard.lua` can reject **authenticated** messages if `OPENSIGWEAVE_INJECT` is not registered (or symbol registration cannot be inspected). This deliberately checks **plugin presence**, not successful delivery or all possible plugin malfunction. A legitimate `NONE` rule and signed/encrypted skip are unaffected when the injector itself is registered. Unauthenticated inbound SMTP is excluded.

In an **isolated environment**, install and enable the guard independently of the signature-injection module:

```bash
cd /opt/mailcow-dockerized
install -m 0644 /opt/OpenSigWeave/rspamd/opensigweave_guard.lua \
  data/conf/rspamd/plugins.d/opensigweave_guard.lua
```

Add once to the existing `data/conf/rspamd/rspamd.conf.local`:

```ucl
opensigweave_guard {
    enabled = true;
}
```

Validate before restart:

```bash
docker compose exec -T rspamd-mailcow rspamadm configtest
docker compose restart rspamd-mailcow
docker compose logs --tail=80 rspamd-mailcow
```

**Live acceptance:** (1) check normal authenticated SOGo delivery with a signature, (2) disable *only* `opensigweave.lua`, restart Rspamd, and verify SOGo's SMTP DATA returns a 4xx with `SIGNATURE_PLUGIN_NOT_LOADED` and **no accepted/queued message**, (3) verify unauthenticated inbound remains unchanged, (4) restore the module and retest a successful signed message. If the guard fails to load or is disabled too, this protection disappears: Postfix cannot detect a successfully responding but semantically incomplete Rspamd Milter. This is **not a production-certified independent Postfix enforcement gate**. Real fail-closed against arbitrary missing Rspamd checks requires a separate, fail-closed mechanism at the submission boundary.

## Legacy manual integration (advanced, not the normal release installer)

For manual installation when the tested OpenSigWeave checkout is already available on the Mailcow host, run from the Mailcow checkout directory; substitute `/path/to/OpenSigWeave` for the checkout of the *same tested OpenSigWeave commit*.

```bash
cd /opt/mailcow-dockerized
install -d -m 0755 data/conf/rspamd/plugins.d data/conf/rspamd/lua
install -m 0644 /path/to/OpenSigWeave/rspamd/opensigweave.lua data/conf/rspamd/plugins.d/opensigweave.lua
install -m 0644 /path/to/OpenSigWeave/rspamd/opensigweave_mime.lua data/conf/rspamd/lua/opensigweave_mime.lua
install -m 0644 /path/to/OpenSigWeave/rspamd/opensigweave_cid.lua data/conf/rspamd/lua/opensigweave_cid.lua
```

Add **one** `opensigweave` section to `data/conf/rspamd/rspamd.conf.local` (edit an existing section rather than duplicating it):

```ucl
opensigweave {
    api_url = "https://signature.example.org/api/v1/engine/signatures/";
    engine_api_key = "REPLACE_WITH_DISTINCT_RANDOM_ENGINE_KEY_AT_LEAST_32_CHARS";
    timeout = 5.0;
    max_response_size = 65536;
}
```

The key must match OpenSigWeave's `ENGINE_API_KEY`. Keep the real key out of Git. Ensure Rspamd trusts the OpenSigWeave HTTPS certificate; do not disable verification. The adapter uses the SMTP envelope sender and requires an authenticated submission, but Mailcow/Postfix **must independently authorize** that sender, including aliases and delegated send-as addresses.

Before enabling, verify the module and configuration in your disposable environment:

```bash
docker compose exec rspamd-mailcow rspamadm configtest
docker compose restart rspamd-mailcow
docker compose logs --tail=100 rspamd-mailcow
```

If Rspamd reports a missing `opensigweave_mime` module, confirm that `data/conf/rspamd/lua/opensigweave_mime.lua` exists and is readable inside the container at `/etc/rspamd/lua/opensigweave_mime.lua`. Do not proceed with a startup error.

## Supported MIME scope

For supported outgoing SMTP submissions, the adapter uses Rspamd's parsed MIME parts rather than regular expressions over encoded message bodies. It rewrites `text/plain` and `text/html` leaves of `multipart/alternative`, `multipart/related` and `multipart/mixed` messages (including nested combinations); non-text parts, binary attachments and inline image/CID parts are carried through unchanged. Text is decoded through Rspamd and re-encoded as UTF-8 quoted-printable. Standalone `text/plain` is currently converted to `multipart/alternative`; this is intentional existing behavior, and the HTML-only path remains HTML-only. Validate the converted output explicitly with the sending mail clients. Recognized reply boundaries use the existing SOGo, Outlook and Thunderbird placement logic. Messages over 20 MiB, multipart messages with over 256 MIME parts and messages with over 256 KiB of headers are skipped before the engine call to bound memory/CPU exposure.

MIME signed/encrypted parts and `message/rfc822` attachments cause an intentional **whole-message skip**. Missing boundaries, size/part-count limits and undecodable text are **technical processing failures**, which request SMTP 4xx for required domains under Enabled; no partially rewritten message is accepted. Malformed selection-marker cleanup is deliberately skipped on multipart API failures instead of risking raw-body corruption. A green CI test proves the fixture passes, not that a specific Mailcow/Rspamd release is certified.

## Required end-to-end acceptance

1. Ensure Mailcow's own **domain-wide footer** is disabled for the test domain to avoid two independent body rewriters.
2. Verify authenticated sender ownership and alias/send-as policy with positive and negative tests. An arbitrary authenticated user must not be able to sign as another mailbox.
3. Send a new HTML message from SOGo containing `multipart/alternative` plus a binary attachment and an inline image. Inspect the delivered raw message and check *both* text alternatives, Content-ID references and attachment hashes.
4. Reply and forward from SOGo, Outlook and Thunderbird. The new signature must appear after the new text and **before** quoted history. Confirm there is no second signature upon reprocessing.
5. Send base64- and quoted-printable-encoded bodies; verify their decoded rendered content. Repeat with nested `multipart/mixed` / `multipart/related`.
6. Send test S/MIME/PGP signed and encrypted messages. They must not be modified.
7. Inspect the effective Rspamd plugin order and DKIM signing order. The **final received message must pass DKIM** and must not be changed after signing.
8. Test engine errors, timeout, TLS failure and restart. Decide explicitly whether messages must be delivered without a signature or temporarily rejected; do not silently lose or corrupt mail.

For the managed installer use its hash-checked rollback action above. For manually created, unmanaged configurations only, remove exactly the own plugin/configuration section, validate with rspamadm configtest and restart Rspamd. Preserve unrelated filters and verify DKIM and inbound mail.

Official references: [Mailcow custom Rspamd modules](https://docs.mailcow.email/manual-guides/Rspamd/u-e-rspamd-add-additional-modules/), [Rspamd MIME API](https://docs.rspamd.com/lua/lua_mime/) and [Rspamd DKIM signing](https://docs.rspamd.com/modules/dkim_signing/).


## Release-2 beta: bounded MIME rewrite diagnostics

On a technical MIME failure, the Rspamd injector now logs the original
`failure_id` together with a **fixed** `mime_code`, for example
`reason=MULTIPART_REWRITE_FAILED policy=disabled mime_code=MIME_PART_HEADER_FIELD_INVALID`.
The SMTP temporary rejection retains only the original failure ID; it never
exposes MIME headers, message content or parser exceptions. Unknown reasons
are always logged as `MIME_REASON_UNKNOWN`. A Lua exception is identified by
`MIME_REWRITE_EXCEPTION`, never by its exception text. The fixed-code table
lives in `rspamd/opensigweave_mime.lua`.

`MIME_PART_CONTENT_TYPE_REQUIRED` concerns a MIME part without a required
Content-Type. Ordinary **text/plain** leaves may legitimately omit this
header under RFC 2045; Rspamd's parsed text/plain default is accepted and
new explicit UTF-8/quoted-printable metadata is emitted when rewritten.
Unrecognized containers, wrong explicit headers, unexpected leading `--`
lines, invalid folds and inconsistent boundaries still fail closed according
to the established failure policy. Do not remove the validation to work
around a failed forward.

The Lua unit/integration fixtures and Python MIME strict-parser checks do
not replace a live Rspamd 4.2.3 Mailcow submission. To investigate a
failure, correlate the SMTP `Error ID` with the same `failure_id` in
Rspamd logs and record only the `reason`, `mime_code`, policy and test type.
Do not upload user messages, credentials, or raw exception strings to issue
trackers. An application-only beta update does **not** necessarily update
the separately installed Mailcow Rspamd Lua modules.

## Technical audit — v1.0 Mailcow beta gate (2026-11-20)

The repository validates the Rspamd adapter's **Lua logic and MIME output**, but does not run a real Mailcow Rspamd instance in CI. The separate Postfix-Milter compatibility job is a different adapter and must **not** be taken as proof of this Rspamd integration.

| Mail type / case | Automated coverage | Mandatory Mailcow beta verification |
| --- | --- | --- |
| Standalone plain text and HTML | Source contract, decoding/placement logic; **no live MIME SMTP** | Send 7bit, quoted-printable and base64, including non-UTF-8 charsets; verify decoded body and MIME headers |
| multipart/alternative | Lua fixture + Python MIME parser | Both alternatives display one corresponding signature |
| Attachments, binary/non-text leaves | Lua fixture + decoded hash/value checks | Compare SHA-256 of sent/received attachments, file names and dispositions |
| Inline CID images, multipart/related | Nested fixture + parser checks | CID references render, no missing inline resources |
| Multiple nested multipart siblings | New Lua/Python regression matrix | Forward multipart mail and inspect structure/attachments |
| Replies and forwards | Reply-boundary regression fixtures | Validate SOGo, Outlook and Thunderbird rendered position, including quoted history |
| Already-inserted OpenSigWeave signature | Same-selected-signature content check | Resubmit the same message; test rotated/changed signatures separately |
| S/MIME/PGP signed/encrypted or message/rfc822 | Whole-message skip regression | Ensure raw message/signature is unchanged |
| Unicode / long folded headers | Lua/Python nested fixture | Check Subject, Received, Message-ID, encoded display names and complex folding |
| Oversized and malformed MIME | Explicit bounds and fail-closed test cases | Confirm no crash, loops, attachments changed or excessive CPU |
| DKIM / Mailcow processing | **Not covered by the unit/fixture tests** | Validate DKIM at a recipient outside Mailcow; inspect processing order |

**Important idempotency limit:** The adapter avoids another insertion if the **exact currently selected** signature is already present in the newly authored portion of the text representation. It does not offer an exactly-once guarantee across separate SMTP submissions, updated/rotating signatures or different independent body rewriters. Sender-controlled processing headers must never be treated as trusted proof of prior processing. A stronger exactly-once guarantee would need a trusted queue-side processing record.

**Signed mail / DKIM:** S/MIME/PGP content and attached `message/rfc822` structures are skipped. The adapter must run before DKIM signing and any downstream body mutation must be disabled or ordered appropriately. **Do not assume** that registering a `prefilter` alone proves the final DKIM signature is valid. Inspect the delivered message and authentication results on an external mailbox. Official Rspamd DKIM guidance: https://docs.rspamd.com/modules/dkim_signing/

**Failure behavior:** On engine errors or timeouts, multipart bodies are not rewritten; signature insertion is not guaranteed. Decide whether your beta should fail open (deliver unsigned-by-policy) or fail closed (temporary SMTP rejection). Manual/unmanaged Rspamd integrations default to `disabled`; managed Mailcow
installs historically default to `enabled`. Only `Enabled` and `Disabled` are
selectable in the interface; legacy `tempfail` remains a compatibility alias.
The selected policy covers Lua-side error paths only; it does not guarantee fail-closed when Rspamd is offline. Test API 401/503, timeouts, TLS failures and key mismatch with a disposable mailbox. The outbound engine timeout is bounded to 0.5–15 seconds; response size is bounded to 1 KiB–1 MiB by default, with up to 8 MiB exclusively in opt-in CID mode.

### Manual acceptance checklist (Mailcow beta)

1. Send **plain text only** from SOGo, Thunderbird and Outlook; verify readability and any text-to-multipart conversion.
2. Send **HTML only**, then **multipart/alternative** (plain+HTML), and verify no duplicated signature across representations.
3. Send UTF-8 **umlauts, emoji and accented names** with long, folded Subject/From headers.
4. Send text/plain/HTML using **quoted-printable and base64**; inspect the saved raw message.
5. Attach a **PDF, JPEG and ZIP**; compare SHA-256 before/after and inspect filenames and disposition.
6. Insert an **inline logo/image**, send it, inspect `Content-ID` and display at the recipient.
7. Send and receive a **nested multipart mixed → alternative → related** structure with an inline image and an attachment.
8. **Reply and forward** from SOGo, Outlook and Thunderbird; verify the new signature comes before quoted history.
9. Reprocess a message that already has a signature; test also **rotation to a different signature** and document any limitation.
10. Send **S/MIME/PGP signed and encrypted** mail and an attached `message/rfc822`; verify that OpenSigWeave does not modify them.
11. Cause **engine downtime, wrong API key, bad TLS** and restart Rspamd; verify delivery/retry policy and no mail loops.
12. Send to an **external DKIM-checking mailbox**; inspect delivered `DKIM-Signature`, authentication results, and whether other Mailcow footers are disabled.
13. Submit **oversized or unusually nested test mail** and monitor Rspamd CPU, memory, processing duration, logs and queue health.

Do not promote this adapter from beta to production until this list passes. Use the exact, recorded `dev` commit in the disposable environment; never silently copy untested files from a different branch.


## Failure policies: disabled and enabled (issue #14)

Set `failure_policy = "disabled"` or `failure_policy = "enabled"` in the
Rspamd `opensigweave` section. `standard` and `tempfail` remain
compatibility aliases for `enabled`; `fail_open` aliases `disabled`.

Mailcow's supported OpenSigWeave path is the existing Rspamd adapter. A second
host-side OpenSigWeave Milter, Submission Gate, PyMilter package or dedicated
mail-processing systemd service is **not required**.

With Enabled, technical failures detected by the Rspamd adapter (for example
engine HTTP/TLS/database failures, invalid responses and unsafe MIME mutation
failures) request a temporary SMTP rejection for mail that requires a
signature. Intentional unsigned outcomes remain policy decisions rather than
system errors.

A complete Rspamd Milter outage is handled by Mailcow/Postfix itself. Inspect
the effective authenticated Submission listeners and verify that the existing
Rspamd Milter is present and that the desired `milter_default_action` is in
effect:

```bash
python3 /path/to/OpenSigWeave/scripts/audit_mailcow_submission.py \
  --postconf-command "docker compose exec -T postfix-mailcow postconf" \
  --expected-milter rspamd
```

Do not blindly change inbound port 25. The audit validates configuration only;
it does not prove signature insertion or the exact SMTP response observed by a
client.

The optional `opensigweave_guard.lua` can detect a missing injector while
Rspamd is otherwise running. It is defense in depth, not an independent
security boundary.

The accepted residual risk is documented: if Rspamd itself is healthy while
all OpenSigWeave enforcement modules are simultaneously absent or disabled,
the Mailcow adapter cannot guarantee detection without a second independent
filter. OpenSigWeave intentionally does not make that second filter mandatory
for Mailcow.

### Required live failure acceptance

On an isolated test mailbox/domain, verify at least:

1. successful signed submission;
2. engine HTTP/TLS/database outage with Enabled;
3. Rspamd unavailable with the existing Postfix Milter path;
4. optional-domain behavior;
5. recovery and a subsequent single successful signature insertion;
6. SOGo, Outlook and Thunderbird client behavior;
7. intact attachments/MIME and valid final DKIM.

Capture the SMTP result for failure cases: a required-domain technical failure
must not be treated as a successful queued message when the selected platform
policy is expected to tempfail.

Monitoring and support alerts are operational features, not part of the SMTP
enforcement chain. Mail delivery never depends on successful alert delivery.

See [mail adapter architecture](MAIL_ADAPTER_ARCHITECTURE.md) for the product
boundary and future standalone Postfix/Milter direction.


## Opt-in CID signature images (issue #8, experimental)

The Rspamd adapter supports two modes:
- `inline_images = "external"` (default): existing externally linked images, no change to message serialization.
- `inline_images = "cid"`: API uses the authenticated `X-OpenSigWeave-Inline-Images: cid` request header and sends locally stored, validated signature images as bounded base64 payloads. The adapter embeds these directly as `Content-Disposition: inline` MIME parts, assigns each a stable content-addressed `Content-ID`, rewrites the signature HTML to use `cid:` references, and wraps the existing message into `multipart/related` without changing original MIME leaves. It does not download unknown remote URLs at sending time.

For a **disposable test domain**, configure:

```ucl
opensigweave {
    api_url = "https://signature.example.org/api/v1/engine/signatures/";
    engine_api_key = "REPLACE_WITH_DISTINCT_RANDOM_ENGINE_KEY_AT_LEAST_32_CHARS";
    timeout = 5.0;
    inline_images = "cid";
    max_response_size = 6291456;
    failure_policy = "enabled";
}
```

Install `opensigweave_cid.lua` alongside `opensigweave_mime.lua`. Only images already in the managed local asset store are allowed. Upload files from the editor or choose **Load from URL**, which performs one pinned-DNS, verified HTTPS import with SSRF protections and no redirects; subsequent sending is independent of the image source server. The backend limits each image to 2 MiB, at most six distinct images and 4 MiB combined. The adapter enforces its own size/MIME limits. Unknown external signature images are rejected by the inline-image API rather than quietly left as external links.

**Compatibility gate:** Test flat HTML and text, nested `multipart/alternative` / `multipart/related` / `multipart/mixed`, replies, forwards, image collisions, current attachments and original inline images in actual Mailcow/Rspamd. Verify that `Content-Type` and `Content-Transfer-Encoding` reflect the wrapped message in the delivered raw EML, that DKIM still validates, that S/MIME/PGP exclusions remain unchanged, and that SOGo/Outlook/Thunderbird all render the CID attachments without needing the OpenSigWeave public URL. Offline Lua/Python MIME fixture tests alone are not proof of those live requirements. The experimental Postfix Milter can enable `OPENSIGWEAVE_INLINE_IMAGES=cid` and
Stalwart's in-process hook can enable `STALWART_INLINE_IMAGES=cid`.
Both validate the CID payload and preserve plain-only messages without orphan attachments.
Issue #8 remains open until live SMTP/DKIM and recipient-client acceptance passes.


### CID and SOGo reply regression checks (24 November 2026)

The repository's Rspamd configuration example enables CID and sets
`max_response_size = 6291456`. **Existing Rspamd deployments retain their own
configuration**: an omitted `inline_images` option still means `external`.
To use CID in Mailcow, explicitly configure `inline_images = "cid"`, install
`opensigweave_cid.lua` next to the adapter and reload/restart Rspamd.
Merely selecting or uploading an image in the web UI does not enable CID.
Verify the *received raw email*: its outer MIME type should be
`multipart/related`, the new HTML image reference must start with `cid:`,
and the corresponding MIME part needs matching `Content-ID` and
`Content-Disposition: inline`. The public asset URL may remain in old quoted
messages and is not evidence that the *new* signature failed to use CID.

SOGo may send a flat text reply that OpenSigWeave upgrades to
`multipart/alternative`, or an existing alternative with an attribution after
HTML `<br>` elements. In both representations the new signature is inserted
before the first `Am … schrieb` attribution, leaving older quoted signatures
in their original context. The fixture uses a nested German SOGo conversation.
Check a live SOGo submission as well: CI's MIME parser cannot validate Mailcow's
Milter application or the recipient's actual rendering.


### Release-2 operational evidence (Prompt 17)

Administrator status makes clear that the locally desired policy fingerprint
is **not** a Mailcow installation acknowledgment. On the Mailcow host run the
protected offline synchronizer with `--status --json --expect-version` to
compare actual installed policy content with the expected version. The reported
`snapshot_age_seconds` is the policy creation age, **not** a last-successful
sync timestamp. Use the existing systemd policy-sync service/timer status to
review recent execution. No public controller port or SMTP dependency is added.
See [Operational diagnostics](OPERATIONS_DIAGNOSTICS.md).

## Signed adapter bootstrap in Configure Mailserver (historical)

The new Configure Mailserver panel saves the desired Mailcow directory,
Engine HTTPS endpoint, failure policy, release channel, independent adapter
SemVer, publicly approved bootstrap and publisher SHA-256 fingerprints,
and the explicitly selected host action. Pins must be obtained from an
independent trusted publisher approval and confirmed before saving a
changed release identity. They are public, not credentials. The Engine
version alone does not authorize an adapter package. Unconfigured or
invalid release identity provides no install command and no old raw-source
fallback. See [Independent adapter release procedure](ADAPTER_RELEASE_PROCESS.md).

Copy the single verified install/update command after saving the settings.
The host verifies the bootstrap before running it, checks the signed
adapter release and local compatibility, and requests approval. The page
cannot run a shell, provision a host, change Mailcow or attest SMTP/DKIM.
No API key is present in the copied command; the host uses its existing
protected key or asks for masked input. Local repair and recovery remain
explicit CLI operations. Settings are persisted in the existing system
setup row and do not imply activation. Use a real isolated acceptance test
before production deployment.


## Mailcow-local adapter control storage (development checkpoint)

Fresh signed bootstrap installations use the canonical Mailcow directory's
`data/conf/osw-adapter/` for the manager configuration, runtime, Engine key,
transaction state, trust and anti-rollback history, staged releases, backups,
policy store and host identity. Existing global installations retain their
current layout; never silently initialize a second trust store. In the new
layout the launcher, Compose override and systemd unit paths are exact
symlinks into the central store. Rspamd module bytes are stored in the
central public rspamd directory, with relative references from its usual
Mailcow plugin and Lua directories; only that public directory and policy
directory are separately bound read-only into Rspamd. The shared existing
rspamd.conf.local retains only its previously managed configuration block.
The root-owned private directories are not mounted into containers. A
root-owned local .gitignore is installed before trust or secrets are written;
never force-add the directory to Git. Protect/encrypt any Mailcow backups that
include this directory. The host-wide lock and bootstrap staging are ephemeral under /run. Transaction
snapshots v6 include the exact Rspamd reference inventory. Legacy relocation
with historical rollback conversion is not yet implemented.

`sudo osw-adapter uninstall --all` requires explicit destructive approval
(`UNINSTALL --ALL`, or deliberately supplied `--yes`). For a verified active
external layout, remove and verify the Mailcow integration first; a previously
removed bound installation can also be cleaned. Only known root-owned files
in dedicated OSW storage and the byte-verified launcher are deleted. Unknown
files, symlinks, hardlinks, mounted filesystems, interrupted transactions and
adopted manual installations block full removal pending review. Mailcow
named volumes are never deleted. Full removal irreversibly discards local
backup and anti-rollback state; independently revoke the Engine credential
at the Engine if necessary. No live acceptance has been performed.
