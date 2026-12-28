# Mailcow / Rspamd adapter integration (acceptance only)

**Current PR #57 procedure:** follow the [Engine-owned shell lifecycle](MAILCOW_SHELL_LIFECYCLE.md) and [OSW-TEST-01 runbook](MAILCOW_SETUP_ACCEPTANCE.md). Normal verified beta builds are eligible for testing without a special build flag. Stable remains blocked; live acceptance is mandatory before beta → main. The [former independent signed-package, timer and global-manager documentation](https://github.com/VeiglbergTech/OpenSigWeave/blob/d3815496b4c669097fbf81bb1d25930d5c769bd3/docs/MAILCOW_RSPAMD_INTEGRATION.md) is archived for historical migration and prior evidence only; do not execute it for this adapter.

The Engine publishes the immutable six-file inventory: one shell and five Lua modules. The existing Mailcow Rspamd service owns signature insertion, periodic authenticated policy refresh and host heartbeats. No extra permanent service or container is required. The root script manages verified source, settings, mounts and recovery under the Mailcow directory. Manual administrative changes use the copyable commands; policy updates do not apply administrative settings or fetch software.

## Managed Lua mounts

The adapter mounts its verified helper modules as one root-owned, read-only
directory at `/etc/osw-adapter/lua`. It keeps a second read-only alias at
`/etc/opensigweave-runtime` so the previously signed active generation can
load its modules during rollback. The plugin entrypoint remains at its existing
Rspamd target. The adapter does not add individual helper-file mounts under
`/etc/rspamd/lua`, because Mailcow may bind that directory read-only and the
container runtime cannot create missing nested mountpoints there.

The layout change is part of the adapter transaction. Existing exact legacy
mount blocks are recognized and replaced during install, update, repair,
synchronization, or rollback. Failed transactions restore the prior verified
generation while retaining the safe directory mount layout and the Compose
override's existing mode, ownership, and access ACL. The Lua source directory
is root-owned, contains only manifest-verified code, and is readable by the
Rspamd worker through its read-only container bind.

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

For the managed integration use osw-adapter.sh rollback. Unknown manual configurations require separate review; never remove foreign filters or mount references. Preserve inbound mail and verify DKIM.

Official references: [Mailcow custom Rspamd modules](https://docs.mailcow.email/manual-guides/Rspamd/u-e-rspamd-add-additional-modules/), [Rspamd MIME API](https://docs.rspamd.com/lua/lua_mime/) and [Rspamd DKIM signing](https://docs.rspamd.com/modules/dkim_signing/).


## Release-2 beta: bounded MIME rewrite diagnostics

On a technical MIME failure, the Rspamd injector now logs the original
`failure_id` together with a **fixed** `mime_code`, for example
`reason=MULTIPART_REWRITE_FAILED policy=disabled mime_code=MIME_PART_HEADER_FIELD_INVALID`.
The SMTP temporary rejection retains only the original failure ID; it never
exposes MIME headers, message content or parser exceptions. Unknown reasons
are always logged as `MIME_REASON_UNKNOWN`. A Lua exception is identified by
`MIME_REWRITE_EXCEPTION`, never by its exception text. The fixed-code table
lives in `adapters/mailcow/rspamd/opensigweave_mime.lua`.

`MIME_PART_CONTENT_TYPE_REQUIRED` concerns a MIME part without a required
Content-Type. Ordinary **text/plain** leaves may legitimately omit this
header under RFC 2045; Rspamd's parsed text/plain default is accepted and
new explicit UTF-8/quoted-printable metadata is emitted when rewritten.
Unrecognized containers, wrong explicit headers, unexpected leading `--`
lines, invalid folds and inconsistent boundaries still fail closed according
to the established failure policy. Do not remove the validation to work
around a failed forward.

The Lua unit/integration fixtures and Python MIME strict-parser checks do
not replace a live submission through the exact Mailcow Rspamd image under
test. Rspamd 4.2.3 is the source-reviewed baseline; later and development
versions need successful runtime capability checks and live acceptance before
release. To investigate a
failure, correlate the SMTP `Error ID` with the same `failure_id` in
Rspamd logs and record only the `reason`, `mime_code`, policy and test type.
Do not upload user messages, credentials, or raw exception strings to issue
trackers. An application-only beta update does **not** necessarily update
the separately installed Mailcow Rspamd Lua modules.


## Existing security boundaries

The optional missing-plugin guard and separate experimental submission Milter are not required or installed by this lifecycle. The all-module failure/bypass gap remains an accepted residual risk requiring explicit maintainer review, not proof of enforcement. The historical guide documents the guard experiment and prior MIME results. See [failure policies](MAILCOW_FAILURE_POLICIES.md), [domain policies](MAILCOW_DOMAIN_FAILURE_POLICIES.md), and [system mail](MAILCOW_SYSTEM_MAILS.md). Only authenticated, authorized outbound submissions are eligible. No live OSW-TEST-01 result is claimed by this document.
