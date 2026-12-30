"""Editor and preview share 1:1 typography with a fluid canvas.

The zoom helper is view-only: it never changes signature HTML or security
headers. A saved 100% reference is needed to distinguish browser zoom from
OS display scaling on desktop.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SHEET = "/static/css/email-canvas.css?v=independent-themes-v1"


class EmailCanvasContractTests(unittest.TestCase):
    def test_shared_styles_and_sandbox_preserved(self):
        template = (ROOT / "templates/index.html").read_text(encoding="utf-8")
        preview = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        editor = (ROOT / "static/js/rich-editor.js").read_text(encoding="utf-8")
        self.assertIn("/static/css/email-canvas.css?v={{ static_version() }}", template)
        self.assertIn(SHEET, preview)
        self.assertIn('writer.addClass("osw-email-canvas"', editor)
        self.assertIn('moveCaretToEnd: function ()', editor)
        self.assertIn('writer.setSelection(editor.model.document.getRoot(), "end")', editor)
        self.assertIn('body class="osw-email-canvas" style=', preview)
        self.assertIn('this.lastHtml = String(detail.html || "")', preview)
        self.assertIn("await setSignaturePreviewHtml(frame, this.lastHtml", preview)
        self.assertIn("const styles = await signatureCanvasStyles()", preview)
        self.assertIn("'<style>' + styles + '</style>'", preview)
        self.assertIn("if (!isCurrent()) return;", preview)
        self.assertIn('sandbox=""', template)
        self.assertNotIn('sandbox="allow-same-origin', template)

    def test_canvas_uses_all_available_width_without_css_scaling(self):
        css = (ROOT / "static/css/email-canvas.css").read_text(encoding="utf-8")
        portal_css = (ROOT / "static/css/portal.css").read_text(encoding="utf-8")
        self.assertIn("width: 100%", css)
        self.assertIn("min-width: 0", css)
        self.assertNotIn("720px", css)
        self.assertIn("zoom: var(--osw-email-content-zoom, 1)", css)
        self.assertIn("font-size: 16px", css)
        self.assertIn("font-family: Arial, Helvetica, sans-serif", css)
        self.assertIn("text-size-adjust: 100%", css)
        self.assertIn("overflow-x: auto", css)
        self.assertIn(".osw-email-preview-scrollport", portal_css)
        self.assertIn("width: 100%", portal_css)
        self.assertNotIn("width: 720px", portal_css)
        self.assertNotIn("transform: scale(", css)
        self.assertIn("osw-modal-width-email-preview", portal_css)
        self.assertIn("osw-modal-width-email-preview", (ROOT / "templates/index.html").read_text(encoding="utf-8"))
        # Low browser zoom expands the CSS viewport. A rem size cap would
        # leave most of the real monitor unused despite the fluid canvas.
        self.assertIn("--osw-dialog-width: 96vw; width: 96vw;", portal_css)
        self.assertEqual(portal_css.count("--osw-dialog-width: 96vw; width: 96vw;"), 2)
        self.assertIn("height: 94dvh;", portal_css)
        self.assertNotIn("width: min(96vw, 90rem)", portal_css)
        self.assertNotIn("height: min(94dvh, 68rem)", portal_css)
        self.assertIn("max-height: 48dvh;", portal_css)

    def test_browser_zoom_and_preview_theme_preferences_are_persistent(self):
        template = (ROOT / "templates/index.html").read_text(encoding="utf-8")
        zoom = (ROOT / "static/js/email-zoom.js").read_text(encoding="utf-8")
        preview = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        self.assertIn("/static/js/email-zoom.js?v={{ static_version() }}", template)
        self.assertEqual(template.count('data-osw-email-zoom-calibrate'), 2)
        self.assertIn("100% size reference", template)
        self.assertIn("opensigweave.email-canvas-reference-dpr.v1", zoom)
        self.assertIn("reference / dpr()", zoom)
        self.assertIn("window.localStorage.setItem(KEY", zoom)
        self.assertIn("osw-email-zoom-change", zoom)
        self.assertIn('style="--osw-email-content-zoom:', preview)
        self.assertIn("@osw-email-zoom-change.window=", template)
        self.assertIn('opensigweave.preview-theme.v1', preview)
        self.assertIn('window.localStorage.setItem(PREVIEW_THEME_STORAGE_KEY', preview)
        self.assertIn('themePreference: savedPreviewTheme()', preview)
        self.assertIn('cycleThemePreference()', preview)
        self.assertEqual(template.count('id="preview-theme-cycle"'), 1)
        self.assertIn(':aria-label="themeControlLabel"', template)
        preview_control = template.split('id="preview-theme-cycle"', 1)[1].split('</button>', 1)[0]
        self.assertNotIn("title=", preview_control)
        self.assertIn('class="osw-preview-theme-glyph" :data-theme-icon="themePreference"', template)
        self.assertIn('@click="cycleThemePreference()"', template)
        self.assertNotIn('<select aria-label="Preview theme"', template)
        self.assertNotIn('id="preview-save"', template)
        self.assertIn("this.themePreference", preview)
        self.assertIn("window.OpenSigWeaveEmailZoom?.factor()", preview)

    def test_resize_and_calibration_have_browser_regression(self):
        browser = (ROOT / "tests/browser_smoke.cjs").read_text(encoding="utf-8")
        self.assertIn("editor and preview must use exactly the same computed font metrics", browser)
        self.assertIn("fluid email canvas must expand and contract with the dialog", browser)
        self.assertIn("the signature must compensate for an increased browser DPR", browser)
        self.assertIn("signature dialog must use the wide viewport instead of a fixed rem width cap", browser)
        self.assertIn("signature dialog must use the tall viewport instead of a fixed rem height cap", browser)
        self.assertIn("signature preview must match the wide editor dialog instead of a rem cap", browser)


if __name__ == "__main__":
    unittest.main()
