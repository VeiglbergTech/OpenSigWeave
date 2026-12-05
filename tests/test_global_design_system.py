"""Static Release 2 regressions for shared layout, badges and modal design."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
CSS = (ROOT / "static/css/portal.css").read_text(encoding="utf-8")
HTML = (ROOT / "templates/index.html").read_text(encoding="utf-8")


class GlobalDesignSystemTests(unittest.TestCase):
    def test_fluid_content_and_navigation(self):
        layout = CSS.split(".osw-app-content {", 1)[1].split("}", 1)[0]
        self.assertIn("max-width: none", layout)
        self.assertIn("padding-inline: clamp(", layout)
        self.assertNotIn("max-w-7xl", HTML.split('class="osw-app-content', 1)[1].split('"', 1)[0])
        self.assertIn(".osw-application-page > nav", CSS)
        self.assertIn(".osw-application-page > nav .osw-tabs", CSS)

    def test_backup_card_primitive_shared_with_idp(self):
        self.assertIn(".osw-card {", CSS)
        self.assertEqual(HTML.count('class="osw-idp-section osw-card"'), 2)
        self.assertGreaterEqual(HTML.count('class="osw-card space-y-4"'), 3)

    def test_status_semantics_and_accessible_toggles(self):
        for token in ("--osw-status-neutral-bg", "--osw-status-success-bg",
                      "--osw-status-warning-bg", "--osw-status-error-bg",
                      ".osw-admin-status, .osw-health-result"):
            self.assertIn(token, CSS)
        self.assertNotIn(".osw-admin-status:is(.text-gray-500, .text-red-300", CSS)
        self.assertIn('!provider.is_enabled', HTML)
        self.assertIn('class="osw-admin-status" :aria-pressed="item.enabled"', HTML)
        self.assertIn(':aria-pressed="signature.is_active"', HTML)
        self.assertIn('item.status === \'failed\' ? \'text-red-300\'', HTML)

    def test_initial_dialog_focus_never_steals_active_field(self):
        portal = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        coordinator = portal.split("function initOswDialogs()", 1)[1]
        self.assertIn("dialog.contains(document.activeElement) && visible(document.activeElement)", coordinator)
        self.assertIn("requestAnimationFrame(() => focus(dialog))", coordinator)
        self.assertIn("if (top()) focus(top())", coordinator)

    def test_dialog_backdrop_is_single_and_theme_aware(self):
        self.assertEqual(HTML.count('id="osw-modal-backdrop"'), 1)
        self.assertIn(':root[data-theme="light"] .osw-dialog-backdrop', CSS)
        self.assertIn('backdrop-filter: blur(3px)', CSS)
        self.assertIn("body:not(.osw-overlay-open) .osw-dialog-backdrop", CSS)
        self.assertIn("max-height: calc(100dvh - 2rem)", CSS)

    def test_stacked_dialog_blurs_only_covered_modals(self):
        portal = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        coordinator = portal.split("function initOswDialogs()", 1)[1]
        self.assertIn("dialog.classList.toggle('osw-modal-underlay', obscured)", coordinator)
        self.assertIn("dialog.inert = obscured", coordinator)
        self.assertIn("dialog.classList.remove('osw-modal-underlay')", coordinator)
        covered = CSS.split(".osw-modal-shell.osw-modal-underlay {", 1)[1].split("}", 1)[0]
        self.assertIn("filter: blur(3px)", covered)
        self.assertIn("pointer-events: none", covered)

    def test_table_alignment_and_link_visibility(self):
        self.assertIn("> table.osw-data-table > thead th {", CSS)
        self.assertIn("table-layout: auto;", CSS)
        self.assertIn(".osw-idp-actions {", CSS)
        self.assertIn("text-decoration: underline !important", CSS)
        self.assertNotIn("a, a:hover, a:focus-visible,", CSS)
        self.assertIn("osw-backup-rules-table", HTML)
        self.assertIn("osw-groups-table", HTML)

    def test_identity_provider_cards_have_independent_vertical_spacing(self):
        self.assertIn('<div class="osw-idp-sections">', HTML)
        rules = CSS.split(".osw-idp-sections {", 1)[1].split("}", 1)[0]
        self.assertIn("display: grid;", rules)
        self.assertRegex(rules, r"gap:\s*clamp\(")
        self.assertEqual(HTML.count('class="osw-idp-section osw-card"'), 2)

    def test_domain_status_reuses_accessible_shared_badge(self):
        domain_row = HTML.split('<template x-for="domain in domains"', 1)[1].split("</template>", 1)[0]
        self.assertIn('class="osw-admin-status cursor-pointer"', domain_row)
        self.assertIn(':aria-pressed="domain.is_active"', domain_row)
        self.assertIn(':aria-label="(domain.is_active ?', domain_row)
        self.assertNotIn('rounded-full cursor-pointer', domain_row)

    def test_actions_headers_left_aligned_across_tables(self):
        headers = re.findall(r'<th\b[^>]*>\s*Actions\s*</th>', HTML)
        self.assertGreaterEqual(len(headers), 9)
        self.assertTrue(all('text-right' not in header for header in headers))
        self.assertIn('table.osw-data-table > thead th {\n    text-align: left;', CSS)
        self.assertNotIn('> thead th.text-right,', CSS)


if __name__ == "__main__":
    unittest.main()
