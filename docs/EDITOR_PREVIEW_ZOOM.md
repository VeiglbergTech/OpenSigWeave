# Email canvas size and browser zoom

The HTML signature canvas is **full-width within the signature editor** and
the isolated preview dialog. Both surfaces use the same screen-only
`static/css/email-canvas.css` to align default fonts, padding, colors and
visual size. The canvas is no longer fixed at 720 CSS pixels.

Each editor and the preview follow the portal until you choose Light or
Dark in that toolbar or preview header. Select Follow portal (Portal in the
preview) to resume automatic changes. Overrides last for the mounted view.
Dark preview simulates a dark background and default text. Authored colors
are retained, and mail clients may apply their own transformations.

## Why 100% calibration is necessary

Desktop browser zoom scales every CSS pixel, including explicit `px` or
`pt` font sizes. `window.devicePixelRatio` typically varies with page
zoom, but also contains operating-system display scaling. The application
cannot reliably read the **browser's 100% zoom level** independently.

At **100% browser zoom**, click **Set 100% size reference** once in the
signature editor or preview. OpenSigWeave saves the reference DPR in browser
localStorage and applies a reciprocal CSS `zoom` **only to rendered signature
content** in both surfaces. Menus, dialogs and buttons continue to follow
normal browser zoom, and the canvas still uses all available container width.
The reference is browser-local, not an account/server setting; recalibrate
after moving to a monitor with different display scaling.

Without calibration the initial zoom in that browser session is treated as
neutral; pixel-accurate sizing relative to the browser's real 100% zoom is
**not** promised. If the device/browser ignores changes in DPR at page zoom,
compensation is best-effort, not guaranteed. Browser pinch zoom and native
Outlook/Thunderbird rendering are separate mechanisms.

The preview remains `sandbox=""` with an opaque origin. Its stylesheet is
fetched as a trusted same-origin asset by the parent app, then embedded as
static CSS in `srcdoc`, because an opaque sandbox cannot fetch a
same-origin CORP-protected CSS resource directly.

The zoom compensation, `osw-email-canvas` classes and CSS are strictly
presentation-only and are **never** added to stored signature HTML, exported
HTML or SMTP output. This preserves existing absolute font sizes, image
dimensions and server rendering.

## Acceptance checks

- At wide desktop widths, the editor canvas fills the HTML-template panel and
  the preview uses the same content width. The floating editor and preview
  dialogs use a viewport-relative width (`96vw`) without a hard `rem` cap.
  The editor dialog uses a viewport-relative height (`94dvh`) with safe
  viewport margins. This also applies to 50% or lower browser zoom, where
  the CSS viewport becomes very large. The editor body scrolls internally,
  while Save/Cancel remain within the screen.
- Resizing the browser narrows/widens the canvases but never changes the
  specified `font-size` or `line-height` of the signature's text.
- After calibration at 100%, page zoom from 50% to 100% or above is
  compensated only inside the email content, not the surrounding interface.
- Embedded images, CID previews, image uploads and the secure preview sandbox
  retain their previous behavior.
