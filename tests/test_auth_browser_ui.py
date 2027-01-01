"""Source contracts for provider-local group editors, RBAC and existing sessions."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AuthBrowserUITests(unittest.TestCase):
    def test_group_settings_live_inside_each_provider_editor(self):
        html = (ROOT / "templates/index.html").read_text(encoding="utf-8")
        js = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        for value in ("Web Interface – Group Map", "User Provisioning – Allowed Signature Groups",
                      "Remote Group", "Local Role", "Only members of the configured groups",
                      'x-model="mapping.group_value"', 'x-model="mapping.role"',
                      'x-model="group.group_value"', "deleteEditorMapping(index)",
                      "deleteEditorProvisioningGroup(index)", "Browser Session Settings", "Standard session duration",
                      "Remember me session duration", "providerRememberDurationOptions()"):
            self.assertIn(value, html)
        self.assertNotIn('id="osw-session-title"', html)
        self.assertNotIn('id="osw-session-duration"', html)
        self.assertNotIn('id="osw-session-remember"', html)
        self.assertNotIn('/api/admin/local-browser-session-settings', js)
        self.assertIn('x-show="form.browser_session_settings.offer_remember_me" x-cloak', html)
        self.assertIn(':disabled="!form.browser_session_settings.offer_remember_me || providerRememberUnavailable()"', html)
        self.assertNotIn('id="osw-mapping-provider"', html)
        self.assertNotIn('id="osw-provisioning-groups-title"', html)
        self.assertIn('x-data="identityProviderManager"', html)
        self.assertIn('portalTabData.register("identity-providers", this, "fetchAll")', js)
        for action in ("loadMappingRoles", "loadEditorGroups", "saveProvider",
                       "syncEditorGroups", "updateProviderRememberEnabled", "updateProviderStandardDuration",
                       "addEditorMapping", "addEditorProvisioningGroup",
                       "validateEditorGroups", "loadGroupSuggestions"):
            self.assertIn(action, js)
        self.assertIn("/api/admin/oidc-role-mappings", js)
        self.assertIn("/api/admin/idp-provisioning-groups", js)
        self.assertNotIn('role:"management_machine"', js)

    def test_readonly_authorization_is_server_rendered(self):
        html = (ROOT / "templates/index.html").read_text(encoding="utf-8")
        for permission in ("can_write_signatures", "can_write_groups", "can_write_rules"):
            self.assertIn("{% if " + permission + " %}", html)
        # Editor content cannot be unhidden by CSS for an auditor, because it
        # is omitted by the server, not just marked hidden in the DOM.
        self.assertIn("{% if can_write_signatures %}\n            <div class=\"osw-modal-root\">", html)
        self.assertIn("{% if can_write_groups %}\n            <div class=\"osw-modal-root\">", html)
        self.assertIn("{% if can_write_rules %}\n            <div class=\"osw-modal-root\">", html)

    def test_post_login_choice_is_separate_from_login_form(self):
        html = (ROOT / "templates/login.html").read_text(encoding="utf-8")
        chooser = (ROOT / "templates/stay_signed_in.html").read_text(encoding="utf-8")
        self.assertNotIn('name="remember_me"', html)
        self.assertNotIn('id="remember-me"', html)
        self.assertIn('data-oidc-login', html)
        self.assertNotIn('login-preferences.js', html)
        for text in ("Stay signed in?", "Only select Yes on a trusted device.",
                     "Yes, stay signed in", "No, continue normally",
                     'name="csrf_token"', 'name="selection"'):
            self.assertIn(text, chooser)

    def test_supported_server_routes_and_policy_are_present(self):
        main = (ROOT / "src/main.py").read_text(encoding="utf-8")
        for route in ("/api/admin/oidc-role-mappings/roles",
                      "/api/admin/oidc-group-suggestions",
                      "/api/admin/idp-provisioning-groups",
                      "/api/admin/browser-session-settings"):
            self.assertIn(route, main)
        self.assertIn("BrowserSessionMiddleware", main)
        self.assertIn("browser_session_record_valid", main)
        self.assertIn("revoke_browser_session", main)
        self.assertIn('"/api/admin/local-browser-session-settings"', main)
        self.assertIn('"/login/stay-signed-in", "/setup"', main)


if __name__ == "__main__":
    unittest.main()
