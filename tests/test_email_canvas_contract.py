"""Keep the shared signature preview/editor at a real, fixed CSS-pixel size."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
REFERENCE_WIDTH = "720px"
SHEET = "/static/css/email-canvas.css?v=reference-20261129"


class EmailCanvasContractTests(unittest.TestCase):
    def test_same_reference_stylesheet_for_editor_and_preview(self):
        template = (ROOT / "templates/index.html").read_text(encoding="utf-8")
        preview = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        editor = (ROOT / "static/js/rich-editor.js").read_text(encoding="utf-8")
        self.assertIn(SHEET, template)
        self.assertIn(SHEET, preview)
        self.assertIn('writer.addClass("osw-email-canvas"', editor)
        self.assertIn('moveCaretToEnd: function ()', editor)
        self.assertIn('writer.setSelection(editor.model.document.getRoot(), "end")', editor)
        self.assertIn('body class="osw-email-canvas"', preview)
        self.assertIn("await setSignaturePreviewHtml(frame, detail.html", preview)
        self.assertIn("await setSignaturePreviewHtml(frame, data.html", preview)
        self.assertIn("frame.srcdoc = prefix + String(html || \"\")", preview)
        self.assertIn("const styles = await signatureCanvasStyles()", preview)
        self.assertIn("'<style>' + styles + '</style>'", preview)
        self.assertIn("if (!isCurrent()) return;", preview)
        self.assertNotIn("sandbox=\"allow-same-origin", preview)
        self.assertIn('sandbox=""', template)

    def test_fixed_css_pixels_without_any_zoom_or_resizing(self):
        css = (ROOT / "static/css/email-canvas.css").read_text(encoding="utf-8")
        modal = (ROOT / "static/css/portal.css").read_text(encoding="utf-8")
        self.assertGreaterEqual(css.count(f"width: {REFERENCE_WIDTH}"), 4)
        self.assertIn("font-size: 16px", css)
        self.assertIn("font-family: Arial, Helvetica, sans-serif", css)
        self.assertIn("text-size-adjust: 100%", css)
        self.assertIn("overflow-x: auto", css)
        self.assertIn(".osw-email-preview-scrollport", modal)
        self.assertIn("width: 720px", modal)
        self.assertNotIn("transform: scale(", css)
        self.assertNotIn("zoom:", css)

    def test_resize_regression_is_exercised_in_browser(self):
        browser = (ROOT / "tests/browser_smoke.cjs").read_text(encoding="utf-8")
        self.assertIn("shrinking the browser must not alter email typography", browser)
        self.assertIn("editor and preview must use exactly the same computed font metrics", browser)


if __name__ == "__main__":
    unittest.main()
