# Mail client compatibility

> **Release-2 source/CI versus real evidence (Prompt 21, 2026-12-05):** [consolidated verified status and unresolved P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered acceptance matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). Historical alpha observations, unit tests and disposable Docker do **not** certify complete Release-2 Mailcow operation or production use.


**Status:** Automated format-level regression tests; real-client acceptance tests remain open.

OpenSigWeave is a server-side signature injector. SOGo, Outlook and Thunderbird are
mail clients/webmail composers, not transport adapters. Their generated MIME and
reply markup are therefore tested at the adapter placement boundary; mail-server
integration remains a separate concern.

## Initial compatibility targets

| Client | Plain-text reply format | HTML reply format | Automated coverage |
|---|---|---|---|
| SOGo | Quoted lines prefixed with `>` | Structural `blockquote` quote | Stalwart multipart/alternative fixture with SOGo User-Agent and OpenGroupware MIME boundary |
| Microsoft Outlook | German `Von/Gesendet/An` and English `From/Sent/To` headers | `#divRplyFwdMsg` | Placement and Stalwart MIME tests |
| Mozilla Thunderbird | `On … wrote:` and quoted lines | `.moz-cite-prefix` / `blockquote type="cite"` | Placement tests |

The SOGo fixture verifies both MIME alternatives in one multipart message. It
does not claim that every SOGo release or every user-configured quoting mode
emits identical markup. Likewise, Outlook and Thunderbird have multiple
versions, settings and message-format paths.

## Required behavior

1. Place the signature after the user's newly written text and before recognised
   quoted history.
2. Apply the same placement contract to `text/plain` and `text/html`.
3. Preserve multipart/alternative structure and unrelated MIME parts.
4. Do not modify signed or encrypted message structures.
5. Do not inject twice when the OpenSigWeave idempotency marker is present.
6. When no known quote boundary is detected, use the documented safe end-of-body
   fallback instead of guessing.

## Release-2 MIME and HTML safety refinements (Prompt 07)

- Postfix now preflights **every** editable text MIME representation, its charset,
  transfer encoding and selected signature's encodability before mutating any
  part. A malformed alternative triggers the sidecar's temporary SMTP failure
  rather than silently accepting a mismatched multipart/alternative. Unrelated
  binary attachment bytes must remain unchanged.
- Stalwart's experimental hook now strictly decodes UTF-8/legacy charset
  and base64 text alternatives before editing. If it encounters undecodable
  content it preserves the original message rather than silently replacing
  invalid bytes with the Unicode replacement character. This remains a
  **skip**, not a certified SMTP fail-closed policy for mandatory signatures.
- The shared HTML quote detector uses real parsed elements (including SOGo
  blockquotes, Thunderbird cite containers and Outlook reply IDs). A copied
  <blockquote> in an HTML comment, an attribute, or an unrelated decorative
  <hr> cannot move an injected signature into newly authored content.
  Heuristics remain limited to recognized quote patterns.
- CID attachment validation parses actual <img src="cid:…"> references rather
  than accepting a mere CID substring in text/comments/metadata. WebP must
  have RIFF + WEBP form type; the SHA-256 content address and asset size limits
  are still checked before MIME mutation.
- Synthetic UTF-8 mail-client samples in
  \`tests/test_release2_mailclient_mime.py\` exercise both the Postfix rewrite
  helper and experimental Stalwart adapter for Outlook, Thunderbird and SOGo
  reply styles, verifying the two text alternatives and SHA-256 of a binary
  attachment after regeneration. These samples represent message *shapes*,
  not proof of compatibility with any particular installed client version.

## Limitations relevant to real acceptance

- S/MIME, PGP, DKIM and received MIME cryptographic signatures cannot be
  rewritten without potentially invalidating signatures. Protected content
  is skipped according to each adapter's policy; **DKIM signing must occur
  after** permitted OpenSigWeave mutations in the actual SMTP pipeline.
- The image sanitization allowlist intentionally removes Microsoft
  conditional comments/VML and unsupported styling. Exact classic Outlook
  pixel parity is not guaranteed by passing these HTML fixtures.
- Some character sets cannot represent selected Unicode signature text.
  Postfix must temporarily fail rather than corrupt the mail or send one
  altered alternative while leaving the other unchanged.
- The experimental Stalwart hook and the Rspamd Mailcow path have different
  mutation/commit boundaries; passing standalone parser tests does not prove
  accepted SMTP delivery or exactly-once injection under retry.
- A real isolated Mailcow + SOGo, Thunderbird and Outlook test matrix remains
  required, with before/after raw MIME, headers, attachments, CID resolution,
  reply/forward placement and DKIM verification. Do **not** make this claim
  from CI-only results.

**Release-2 limitation:** parser fixtures are not claims of client-version compatibility. The real acceptance must capture delivered MIME from SOGo, Thunderbird and Outlook for plaintext/HTML/replies/forwards/CID, verify original attachment SHA-256 and independent DKIM after the mutation, and report any Outlook color/VML differences. Do not describe every client as fully supported until those cases are recorded for the specific candidate.

## Acceptance status

CI tests use representative message fixtures. They are not substitutes for
manual end-to-end acceptance with real SOGo, Outlook and Thunderbird clients.
Before declaring a client version production-certified, capture a real reply and
forward from that version, add the sanitized MIME fixture to the regression
suite, and verify the delivered message and DKIM result through an isolated
mail-server test.
