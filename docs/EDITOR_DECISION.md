# Rich-text editor decision

> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


**Decision:** Use the self-hosted CKEditor 5 GPL build for the portal's rich-text editing surfaces.

## Unified integration (dev)

All active rich-text surfaces (personal signature, administrator override, versioned
signature catalog) use `OpenSigWeaveEditor.create` from `static/js/rich-editor.js`.
The wrapper owns one shared plugin list, toolbar layout, font command policy,
font family list, CKEditor-native font dropdowns, theme styles and HTML support configuration.
The font family dropdown and combined font-size dropdown are CKEditor component-factory
views in the editor toolbar, not an additional DOM toolbar. Font sizes offer
8/9/10/11/12/14/16/18/20/24/28/32/36 pt presets plus a validated entry for
6–96 pt (or explicit legacy px) including decimal values such as 17,5 pt.
Unmodified legacy px and arbitrary supported inline sizes are preserved; newly
selected sizes serialize to inline CSS in pt. Both dropdowns track the selection.
`portal.js` only binds each editor to its authorized source textarea and workflow;
it must not assemble independent CKEditor configurations.

All authorized editors expose the same image controls. Catalog and administrator
override editing use the administrator asset endpoints. Personal overrides use matching
personal asset endpoints, which enforce the same active-domain, allow-overrides and
disabled-override checks as saving the personal signature. Both endpoint pairs reuse
the same storage, MIME and size validation, SSRF-safe HTTPS URL importer and CSRF
middleware. The former domain-master editor is retired.

**Source fidelity:** `getData()` returns the exact source provided at initialization
or `setData()` until a real CKEditor model edit changes its normalized content.
Programmatic loading does not invoke `onChange` or replace the raw textarea.
After visual edits, CKEditor's serialization becomes the editable source.
**Source** uses the self-hosted GPL SourceEditing plugin. The adapter displays
the exact HTML in its textarea, publishes input to validation and save while
source mode is open, and keeps the plugin's formatted baseline for no-op
switches. When conversion drops markup such as Outlook comments or VML,
the visual view locks. **Raw HTML** opens the same source surface for recovery.
Historical versions remain read-only in both views. If the bundle fails,
the HTML-only editor and retry action remain available. Rendering and mail output still pass through the server sanitizer,
which intentionally strips unsupported Outlook/VML content. The design does
not promise byte-for-byte HTML preservation *after* editing visually, nor that
raw Outlook VML survives sanitization into delivered email.

HTML import is a file upload for `.html` and `.htm` files in the personal,
catalog and administrator override editors. The former paste dialog is gone;
code edits happen in CKEditor SourceEditing. Uploads enter the shared editor as
source text, so unsupported markup remains available for exact source review;
CKEditor's data processor handles visual conversion without attaching imported
markup to the live page. The 64 KiB limit matches signature storage, and the
backend sanitizer and validation remain authoritative for saved, previewed,
exported and delivered HTML.

Each editor has one icon-only theme button using locally vendored Tabler
outline icons: contrast (Follow OSW theme, the default), sun (Light mode), and
moon (Dark mode). It cycles through those states and back to Follow OSW theme,
displaying only the current state's icon. The accessible label describes the
current state and the next state; theme controls have no visible tooltip or
native `title`. The editor preference is stored in browser localStorage and
shared by all three editing surfaces; the preview keeps its own independent
preference. Changes apply and persist immediately. These settings never enter
signature HTML. The three SVG assets and their upstream MIT license and
copyright notice are recorded in `static/vendor/THIRD_PARTY_NOTICES.md`.

The application pins CKEditor 5 to **49.3.2**. The Dockerfile builds the browser bundle in a Node 22 Alpine stage with esbuild and copies the generated JavaScript, CSS and license into the application image. CKEditor is served locally from `/static/vendor/ckeditor5/49.3.2/`; there is no runtime dependency on a CKEditor CDN or cloud service.

The shared `OpenSigWeaveEditor` adapter is used by:
- The user's personal signature editor.
- The administrator's signature template editor.
- Administrator user-override editors. The retired domain master-template editor is no longer available in the portal.

The toolbar includes headings, font family/size/color, bold/italic/underline, links, lists, alignment, tables, block quotes and horizontal rules. SourceEditing follows the final regular toolbar item after a standard divider; the icon-only editor theme cycle sits at the right after a flexible spacer. The toolbar wraps at narrow widths. The GPL-compatible CKEditor image-resize plugin provides drag handles and image toolbar width presets plus custom sizing. General HTML Support is configured for the email-oriented elements and attributes used by signatures. The backend sanitizer remains authoritative.

Signature image handling:
- All authorized editors support PNG, JPEG and WebP through file drag & drop, clipboard image paste and the CKEditor upload-image control. Existing GIF upload compatibility remains supported.
- All editor upload paths use the same authenticated, CSRF-protected OpenSigWeave upload endpoint. The server validates the declared MIME type against the file signature and stores the image under a SHA-256 content-addressed immutable filename.
- CKEditor persists an absolute OpenSigWeave `/signature-assets/` URL in signature HTML. The public asset route intentionally requires no portal session so mail clients can retrieve the image, and serves immutable cache headers.
- Signature image files are independent from individual HTML versions and signatures. Removing an `<img>` reference does not delete the underlying shared asset, so older versions and other signatures keep working.
- Persisted signature HTML must not contain Base64 `data:` images or temporary `blob:` URLs.

Compatibility safeguards:
- Existing advanced/table-based layouts in the personal and domain override editors are visually locked to avoid accidental data loss.
- Outlook conditional comments and VML are detected and warned about; users must retain and review the raw HTML source for Outlook-specific markup.
- The editor must never be treated as a sanitizer or security boundary.
- Signature group tokens can be inserted at the current editor selection.
- Browser smoke tests verify self-hosted asset loading, formatting, synchronization to source HTML and personal/domain/administrator/signature-catalog editing under the current report-only Content Security Policy. They also exercise real CKEditor image drag & drop, clipboard paste, the upload-image control, save/reopen persistence, anonymous asset retrieval, shared references and historical versions. The same Docker/Chromium flow also exercises Scheduling and Branding administration.

The distribution is licensed under GPL 2+ and is compatible with OpenSigWeave's GPLv3 distribution. Keep the exact CKEditor license file in the image and repository notices.

Future editor changes must preserve offline operation, email-compatible HTML, source round trips, sanitizer behavior, Outlook warnings and all supported editor surfaces. Any CKEditor upgrade must be version-pinned and pass the full CI and real-browser acceptance suite before beta deployment.

## Release-2 editor acceptance boundary

The existing self-hosted CKEditor and Alpine.js integration is the Release-2 implementation, not a mandated rewrite. Unit/Playwright tests cover formatting/source, safe HTML behavior and persistence. R2-22 requires separate manual browser verification; Outlook-specific conditional comments, VML and actual delivered client colors need R2-08/09 recipient evidence. A successful editor preview is not proof of correct signed mail MIME or DKIM.
