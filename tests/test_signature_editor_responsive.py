"""Static regressions for shared CKEditor layout and safe HTML editing."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "templates/index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static/css/portal.css").read_text(encoding="utf-8")
EDITOR = (ROOT / "static/js/rich-editor.js").read_text(encoding="utf-8")
PORTAL = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")


class SignatureEditorResponsiveTests(unittest.TestCase):
    def test_shared_adapter_and_permissions(self):
        for host, source in (
            ("user-rich-editor", "raw-html-editor"),
            ("admin-rich-editor", "admin-raw-html-editor"),
        ):
            self.assertIn(f"mountRichEditor('{host}', '{source}'", PORTAL)
            self.assertIn(f'id="{host}"', HTML)
        self.assertIn("OpenSigWeaveEditor.create(target", PORTAL)
        self.assertIn('readOnly: document.body.dataset.canEdit !== "true"', PORTAL)
        self.assertIn("imageUpload: !!options.imageUpload", PORTAL)
        self.assertIn('uploadUrl: "/api/signature-assets"', PORTAL)
        self.assertIn('uploadUrl: "/api/admin/signature-assets"', PORTAL)
        self.assertIn("overrideImageImporter", PORTAL)
        self.assertIn('Alpine.data("overrideImageImporter", overrideImageImporter)', PORTAL)
        self.assertIn("sourceHtml = editorConfig.initialData", EDITOR)
        self.assertIn("normalized === normalizedBaseline ? sourceHtml : normalized", EDITOR)

    def test_accessible_toolbar_wrapping_and_width(self):
        self.assertEqual(EDITOR.count("shouldNotGroupWhenFull: true"), 2)
        self.assertNotIn("shouldNotGroupWhenFull: false", EDITOR)
        rule = CSS.split(".osw-rich-editor .ck-toolbar__items {", 1)[1].split("}", 1)[0]
        self.assertIn("flex-wrap: wrap", rule)
        self.assertNotIn("nowrap", rule)
        self.assertIn(".osw-personal-layout { grid-template-columns: minmax(0, 1fr); }", CSS)
        self.assertIn(".osw-modal-width-editor { --osw-dialog-width: 96vw; width: 96vw; }", CSS)
        self.assertIn(".osw-modal-width-email-preview { --osw-dialog-width: 96vw; width: 96vw; }", CSS)
        self.assertIn("height: 94dvh;", CSS)
        self.assertIn("max-height: calc(100dvh - 2rem);", CSS)
        self.assertNotIn("--osw-dialog-width: 90rem", CSS)
        self.assertNotIn("height: min(94dvh, 68rem)", CSS)
        self.assertIn("osw-profile-row", CSS)
        self.assertIn('class="osw-personal-editor-column space-y-6"', HTML)
        self.assertIn("max-width: calc(100vw - 1rem)", CSS)
        self.assertIn("overflow-x: auto", CSS)

    def test_import_image_from_url_has_distinct_link_icon(self):
        # The adjacent upload control is already a plain picture glyph.
        # The URL import control must visually communicate a linked image.
        control = EDITOR.split("function installSignatureImageUrlButton(", 1)[1]
        control = control.split("async function create(", 1)[0]
        self.assertIn('button.setAttribute("aria-label", "Import Image from URL")', control)
        self.assertIn('label.textContent = "Import Image from URL"', control)
        self.assertIn('addShape("rect"', control)
        self.assertIn('addShape("circle"', control)
        self.assertGreaterEqual(control.count('addShape("path"'), 4)
        self.assertIn('m14.25 10.75 4-4', control)

    def test_regular_tables_are_not_locked_but_outlook_markup_is(self):
        lock = PORTAL.split("function toggleLock(", 1)[1].split("function checkOutlookMarkupWarnings", 1)[0]
        self.assertNotIn("includes('<table')", lock)
        self.assertIn("hasUnsupportedOutlookMarkup", lock)
        self.assertIn("mso", lock)
        self.assertIn("v:[a-z]", lock)
        self.assertIn("lockEl.classList.toggle('hidden', !hasUnsupportedOutlookMarkup)", lock)
        self.assertIn("Outlook-specific markup", HTML)

    def test_label_and_both_themes_remain_supported(self):
        self.assertIn('placeholder: "Font"', EDITOR)
        self.assertIn('label: "Font family"', EDITOR)
        self.assertIn('html[data-theme="light"] .ck', CSS)
        self.assertIn("--ck-color-base-background: var(--osw-panel)", CSS)
        self.assertIn("background: #fff !important; color: #111827 !important", CSS)


if __name__ == "__main__":
    unittest.main()
