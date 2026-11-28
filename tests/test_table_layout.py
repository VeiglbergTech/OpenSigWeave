"""Regressions for group and backup rule table structure and responsive styles."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "templates/index.html").read_text(encoding="utf-8")
CSS = (ROOT / "static/css/portal.css").read_text(encoding="utf-8")


class AdminTableLayoutTests(unittest.TestCase):
    def test_group_table_keeps_name_header_and_full_title(self):
        self.assertIn("<th>Name</th><th>Signatures and rotation</th>", HTML)
        self.assertIn('class="osw-group-title font-medium" x-text="group.name" :title="group.name"', HTML)
        self.assertIn("table.osw-groups-table > thead th:first-child", CSS)
        self.assertIn("white-space: nowrap;\n    overflow-wrap: normal;", CSS)
        self.assertIn("max-width: clamp(8ch, 14cqi, 14rem)", CSS)
        self.assertIn("container-name: osw-groups;", CSS)

    def test_group_member_order_and_actions_are_preserved(self):
        group = HTML.split('<div class="osw-group-member">', 1)[1].split("</div>", 1)[0]
        self.assertLess(group.index("osw-group-member-name"), group.index("osw-group-member-weight"))
        self.assertLess(group.index("osw-group-member-weight"), group.index("osw-group-member-enabled"))
        self.assertLess(group.index("osw-group-member-enabled"), group.index("osw-group-member-remove"))
        for token in ("saveMember(group, member)", "removeMember(group, member)",
                      "member.weight", "member.is_enabled", 'aria-label="Remove"'):
            self.assertIn(token, group)
        self.assertIn("margin-inline-start: auto;", CSS)
        self.assertNotIn("Domain scope", HTML.split('adminTab === \'signature-groups\'', 1)[1].split('adminTab === \'rules\'', 1)[0])

    def test_backup_actions_are_nonwrapping_and_remain_accessible(self):
        self.assertIn("osw-backup-rules-table", HTML)
        self.assertIn("osw-backup-table-container", HTML)
        self.assertNotIn('min-w-[60rem] text-left text-sm osw-data-table', HTML)
        actions = HTML.split('class="osw-backup-rule-actions"', 1)[1].split("</div>", 1)[0]
        for label in ("Run Backup", "Edit", "Delete"):
            self.assertIn(">" + label + "</button>", actions)
        self.assertLess(actions.index("Run Backup"), actions.index("Edit"))
        self.assertLess(actions.index("Edit"), actions.index("Delete"))
        self.assertIn("flex-wrap: nowrap;", CSS.split("/* Backup Rules: actions", 1)[1])
        self.assertIn("container-name: osw-backup-rules;", CSS)
        self.assertIn("@container osw-backup-rules (max-width: 70rem)", CSS)
        self.assertIn("@container osw-backup-rules (max-width: 33rem)", CSS)

    def test_backup_location_actions_use_a_single_horizontal_row(self):
        locations = HTML.split('osw-backup-locations-table', 1)[1].split('</table>', 1)[0]
        self.assertIn('class="osw-backup-location-actions"', locations)
        self.assertNotIn('class="flex flex-wrap gap-3 justify-end"', locations)
        rule = CSS.split('table.osw-backup-locations-table > tbody td > .osw-backup-location-actions {', 1)[1].split('}', 1)[0]
        self.assertIn('display: flex;', rule)
        self.assertIn('flex-wrap: nowrap;', rule)
        self.assertIn('width: max-content;', rule)
        self.assertIn('table.osw-backup-locations-table { table-layout: auto; }', CSS)
        self.assertIn('.osw-backup-location-actions > button {', CSS)

    def test_group_status_badge_does_not_wrap_or_clip(self):
        status_cell = CSS.split('table.osw-groups-table > tbody td[data-label="Status"] {', 1)[1].split("}", 1)[0]
        badge = CSS.split('.osw-groups-table td[data-label="Status"] .osw-admin-status {', 1)[1].split("}", 1)[0]
        self.assertIn("white-space: nowrap !important;", status_cell)
        self.assertIn("min-width: max-content;", status_cell)
        self.assertIn("max-width: none;", badge)
        self.assertIn("white-space: nowrap;", badge)
        self.assertIn("overflow-wrap: normal;", badge)


if __name__ == "__main__":
    unittest.main()
