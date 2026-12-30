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

    def test_source_fidelity_detection_uses_detached_inert_documents(self):
        source_check = EDITOR.split("function needsRawSource", 1)[1].split(
            "async function create", 1
        )[0]
        self.assertEqual(source_check.count('processor.toView('), 2)
        self.assertIn('processor.toView(html)', source_check)
        self.assertIn('processor.toView(normalized)', source_check)
        self.assertIn('needsRawSource(sourceHtml, normalizedBaseline, editor.data.processor)', EDITOR)
        self.assertNotIn("innerHTML", source_check)
        self.assertNotIn("document.body.append", source_check)

    def test_accessible_toolbar_wrapping_and_width(self):
        self.assertEqual(EDITOR.count("shouldNotGroupWhenFull: true"), 2)
        self.assertNotIn("shouldNotGroupWhenFull: false", EDITOR)
        self.assertIn('toolbar.push("|", "blockQuote", "horizontalLine", "|", "sourceEditing", "rawSource", "toolbarSpacer"', EDITOR)
        self.assertIn('"editorThemeCycle"', EDITOR)
        self.assertNotIn('"editorThemeFollow"', EDITOR)
        self.assertNotIn('"editorThemeLight"', EDITOR)
        self.assertNotIn('"editorThemeDark"', EDITOR)
        self.assertIn('tag: "span"', EDITOR)
        self.assertIn('class: ["ck-toolbar__spacer"]', EDITOR)
        self.assertIn('class: themeClass(preference)', EDITOR)
        self.assertIn('osw-editor-theme-cycle osw-editor-theme-cycle--', EDITOR)
        self.assertNotIn("isToggleable: true", EDITOR)
        self.assertIn(".ck-button.osw-editor-theme-cycle", CSS)
        self.assertIn(".ck-button.osw-editor-theme-cycle::before", CSS)
        self.assertIn("width: 1.125rem", CSS)
        self.assertIn("height: 1.125rem", CSS)
        self.assertIn("background-color: currentColor", CSS)
        for icon in ("contrast", "sun", "moon"):
            local_mask = f'url("../vendor/tabler-icons/{icon}.svg")'
            self.assertIn(f"\n    mask-image: {local_mask};", CSS)
            self.assertIn(f"\n    -webkit-mask-image: {local_mask};", CSS)
        self.assertNotIn("tabler-icons.com", CSS)
        self.assertIn(".osw-rich-editor .ck-toolbar__spacer", CSS)
        self.assertIn("flex: 1 1 1.5rem", CSS)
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

    def test_html_import_is_file_only_and_shared_across_editors(self):
        self.assertNotIn('x-data="sanitizerModal"', HTML)
        self.assertNotIn("open-sanitizer", HTML)
        self.assertNotIn("function sanitizerModal()", PORTAL)
        for target in ("personal", "catalog", "admin"):
            self.assertIn(f'data-osw-html-import="{target}"', HTML)
            self.assertIn(f'data-osw-html-import-input="{target}" accept=".html,.htm,text/html"', HTML)
        self.assertIn('file.text()', PORTAL)
        self.assertIn(r"/\.html?$/i.test(file.name)", PORTAL)
        self.assertIn('detail: { target, html: source }', PORTAL)
        self.assertNotIn("new DOMParser()", PORTAL)
        self.assertIn('raw.dispatchEvent(new Event("input", { bubbles: true }))', PORTAL)
        self.assertIn('notify("HTML file imported. Review it in Source Editing before saving.")', PORTAL)

    def test_import_image_from_url_has_distinct_link_icon(self):
        # The adjacent upload control is already a plain picture glyph.
        # The URL import control must visually communicate a linked image.
        control = EDITOR.split("function installSignatureImageUrlButton(", 1)[1]
        control = control.split("async function create(", 1)[0]
        self.assertIn('button.setAttribute("aria-label", "Import Image from URL")', control)
        self.assertIn('label.textContent = "Import Image from URL"', control)
        # CKEditor 5's official image-url.svg consists of three filled paths
        # and a 20×20 viewBox; keep its original design, not custom geometry.
        self.assertIn('viewBox: "0 0 20 20"', control)
        self.assertIn('fill: "currentColor"', control)
        self.assertIn("const ckeditorImageUrlPaths = [", control)
        self.assertIn("for (const d of ckeditorImageUrlPaths)", control)
        self.assertIn("ckeditor/ckeditor5/blob/master/packages/ckeditor5-icons/theme/icons/image-url.svg", control)
        self.assertIn("GPL-2.0-or-later", control)
        self.assertEqual(control.count("document.createElementNS("), 2)
        self.assertIn("M1.201 1C.538 1 0 1.47 0 2.1v14.363c0 .64.534 1.037 1.186 1.037h7.029a5.4 5.4 0 0 1 .615-4.338l.762-1.232-2.975-2.78a.696.696 0 0 0-.957-.033L1.5 13.6V2.5h15v6.023q.675.195 1.307.573l.058.033q.068.042.135.086V2.1c0-.63-.547-1.1-1.2-1.1zm11.713 2.803a2.15 2.15 0 0 0-1.611.834 2.1 2.1 0 0 0-.438 1.158 2.14 2.14 0 0 0 1.277 2.096 2.132 2.132 0 0 0 2.645-3.11 2.13 2.13 0 0 0-1.873-.978", control)
        self.assertIn("M16.63 10.294a3.003 3.003 0 0 0-4.142.887l-.117.177a.65.65 0 0 0-.096.492.66.66 0 0 0 .278.418.7.7 0 0 0 .944-.234 1.74 1.74 0 0 1 2.478-.463 1.87 1.87 0 0 1 .476 2.55.64.64 0 0 0-.071.5.65.65 0 0 0 .309.396.627.627 0 0 0 .869-.19l.027-.041a3.226 3.226 0 0 0-.956-4.492Zm-6.061 3.78-.044.066a3.23 3.23 0 0 0 .82 4.403 3.005 3.005 0 0 0 4.275-.798l.13-.197a.63.63 0 0 0 .092-.475.64.64 0 0 0-.268-.402.713.713 0 0 0-.99.26l-.018.029a1.74 1.74 0 0 1-2.477.461 1.87 1.87 0 0 1-.475-2.55l.029-.047a.65.65 0 0 0 .086-.485.66.66 0 0 0-.275-.408l-.04-.027a.61.61 0 0 0-.845.17", control)
        self.assertIn("M15.312 13.925c.24-.36.154-.838-.19-1.067-.346-.23-.82-.124-1.059.236l-1.268 1.907c-.239.36-.153.838.192 1.067.345.23.818.123 1.057-.236z", control)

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
        for mode in ("light", "dark"):
            self.assertIn(f'[data-editor-theme="{mode}"]', CSS)
        self.assertIn("editor.ui.view.body.bodyCollectionContainer.dataset.editorTheme", EDITOR)
        self.assertIn("menu.dataset.editorTheme", EDITOR)
        self.assertIn("--ck-color-base-background: var(--osw-panel)", CSS)
        self.assertIn("background: #fff !important; color: #111827 !important", CSS)
        for label in ("Follow OSW theme", "Light mode", "Dark mode"):
            self.assertIn(f'"{label}"', EDITOR)
            self.assertIn(f'"{label}"', PORTAL)
        self.assertIn('withText: false, tooltip: false', EDITOR)
        self.assertIn('themeButton.element.setAttribute("aria-label", label)', EDITOR)
        self.assertIn('id="preview-theme-cycle"', HTML)
        self.assertIn(':aria-label="themeControlLabel"', HTML)
        preview_control = HTML.split('id="preview-theme-cycle"', 1)[1].split('</button>', 1)[0]
        self.assertNotIn("title=", preview_control)
        self.assertIn('@click="cycleThemePreference()"', HTML)
        self.assertEqual(HTML.count('id="preview-theme-cycle"'), 1)
        self.assertIn('class="osw-preview-theme-glyph" :data-theme-icon="themePreference"', HTML)
        self.assertNotIn('title="Theme:', HTML)
        self.assertNotIn('<select aria-label="Preview theme"', HTML)

    def test_tabler_theme_icons_are_locally_vendored_with_the_upstream_license(self):
        vendor = ROOT / "static/vendor/tabler-icons"
        assets = {path.name for path in vendor.glob("*.svg")}
        self.assertEqual(assets, {"contrast.svg", "sun.svg", "moon.svg"})
        for name in assets:
            svg = (vendor / name).read_text(encoding="utf-8")
            self.assertIn('viewBox="0 0 24 24"', svg)
            self.assertIn('stroke="currentColor"', svg)
            self.assertIn('stroke-width="1.8"', svg)
            self.assertNotIn("https://", svg)
        license_text = (vendor / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", license_text)
        self.assertIn("Copyright (c) 2020-2026 Paweł Kuna", license_text)
        self.assertIn("Tabler Icons v3.64.0", (ROOT / "static/vendor/THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
