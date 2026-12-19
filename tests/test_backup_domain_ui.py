"""Static and Node-based regression checks for Backup and Domain Management."""
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "templates/index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static/css/portal.css").read_text(encoding="utf-8")
JS = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")


class BackupDomainUIRegressionTests(unittest.TestCase):
    def test_backup_history_seven_per_page_navigation_and_filters(self):
        for token in ("historyPageSize: 7", "historyPageCount", "previousHistoryPage()",
                      "nextHistoryPage()", "refreshHistoryFirstPage()", "historyRequestId"):
            self.assertIn(token, JS)
        for token in ('@change="refreshHistoryFirstPage()"', 'x-text="historyTotal +',
                      'historyPage >= historyPageCount', 'historyPage <= 1',
                      'Sort backup history', 'x-for="item in filteredHistory"'):
            self.assertIn(token, HTML)
        self.assertNotIn('/history?limit=200', JS)

    def test_destination_breaks_only_at_separators_without_html_injection(self):
        self.assertIn('renderDestination($el, item)', HTML)
        self.assertIn(':title="locationDescription(item)"', HTML)
        self.assertIn("document.createTextNode(part)", JS)
        self.assertIn('document.createElement("wbr")', JS)
        self.assertNotIn('x-html="locationDescription(item)"', HTML)
        self.assertIn("word-break: normal", CSS)
        self.assertIn("overflow-wrap: normal", CSS)
        self.assertIn("osw-backup-destination-path", CSS)

    def test_domain_selection_input_width_and_native_dropdowns(self):
        self.assertIn('.osw-user-controls input:not([type="checkbox"]):not([type="radio"])', CSS)
        self.assertIn('.osw-user-controls input[type="checkbox"]', CSS)
        self.assertIn('flex: 0 0 1.125rem', CSS)
        self.assertIn('[x-data="domainSettingsModal"] select', CSS)
        self.assertIn("text-overflow: ellipsis", CSS)
        for token in ('x-model="userSource"', 'x-model="identityProviderId"',
                      'x-model="authenticationProviderId"', 'x-model="overrideQuery"',
                      'x-model="selectedOverrideIds"'):
            if token == 'x-model="selectedOverrideIds"':
                self.assertIn('selectedOverrideIds.includes(item.id)', HTML)
            else:
                self.assertIn(token, HTML)
        self.assertIn("osw-override-checkbox", HTML)
        self.assertIn('class="osw-switch" role="switch"', HTML)

    def test_backup_success_is_not_displayed_as_restored_system(self):
        # The API intentionally separates encrypted-archive checks from a
        # fresh-target restore and defers deletion until that proof exists.
        self.assertIn('Independent restore test:', HTML)
        self.assertIn('Archive verification:', HTML)
        self.assertIn('detailRestoreProof()', HTML)
        self.assertIn('detailVerification()', HTML)
        self.assertIn('full_restore_tested', JS)
        self.assertIn('verification_level', JS)
        self.assertIn('automatic deletion is deferred', HTML)
        self.assertIn('fresh-host restore was tested', HTML)
        self.assertNotIn('The newest successful backup is always retained.', HTML)
        self.assertNotIn('Content:</strong> Full encrypted backup', HTML)

    def test_adapter_save_copy_does_not_imply_mailcow_activation(self):
        self.assertIn('Apply changes using sync, install or update. SMTP signing is not yet verified.', JS)
        self.assertIn('Saved settings are applied on the host by sync, install or update.', HTML)
        self.assertIn('not independent SMTP delivery, signature insertion or DKIM proof', HTML)
        self.assertIn('await navigator.clipboard.writeText(data.command)', JS)
        self.assertIn('r.configuration_status === "synchronized"', JS)
        self.assertIn('const installed = fresh && r.installation_state === "installed"', JS)

    def test_theme_and_shared_responsive_layout_stay_intact(self):
        self.assertIn('html[data-theme="light"]', CSS)
        self.assertIn('--osw-border', CSS)
        self.assertIn('osw-data-table osw-backup-locations-table', HTML)
        self.assertIn('@media (max-width: 640px)', CSS)
        self.assertIn('role="dialog" aria-modal="true" aria-label="Domain management"', HTML)

    @unittest.skipUnless(shutil.which("node"), "Node.js not installed")
    def test_client_navigation_and_path_text_nodes(self):
        result = subprocess.run(
            ["node", str(ROOT / "tests/backup_domain_ui_smoke.cjs")],
            cwd=ROOT, capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
