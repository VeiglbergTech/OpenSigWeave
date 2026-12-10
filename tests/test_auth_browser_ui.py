"""Source and UI contract checks for OIDC group mapping and session settings."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AuthBrowserUITests(unittest.TestCase):
    def test_existing_admin_panel_exposes_both_administration_sections(self):
        html = (ROOT / "templates/index.html").read_text(encoding="utf-8")
        js = (ROOT / "static/js/portal.js").read_text(encoding="utf-8")
        for value in ("Web role group mappings", "Session management", "osw-mapping-provider",
                      "osw-mapping-value", "osw-mapping-role", "osw-session-duration",
                      "osw-session-remember", "mappingForm.is_enabled", "mapping.is_enabled"):
            self.assertIn(value, html)
        self.assertIn('x-data="identityProviderManager"', html)
        self.assertIn('portalTabData.register("identity-providers", this, "fetchAll")', js)
        for action in ("loadMappingRoles", "loadMappings", "saveMapping", "toggleMapping",
                       "deleteMapping", "loadSessionSettings", "saveSessionSettings",
                       "loadGroupSuggestions"):
            self.assertIn(action, js)
        self.assertIn("mappingRoles=await response.json()", js)
        self.assertNotIn('role:"management_machine"', js)

    def test_login_checkbox_is_controlled_by_administration(self):
        html = (ROOT / "templates/login.html").read_text(encoding="utf-8")
        script = (ROOT / "static/js/login-preferences.js").read_text(encoding="utf-8")
        self.assertIn('{% if offer_remember_me %}', html)
        self.assertIn('name="remember_me"', html)
        self.assertIn('data-oidc-login', html)
        self.assertIn("remember_me", script)
        self.assertIn("change", script)

    def test_supported_server_routes_and_policy_are_present(self):
        main = (ROOT / "main.py").read_text(encoding="utf-8")
        for route in ("/api/admin/oidc-role-mappings/roles",
                      "/api/admin/oidc-group-suggestions",
                      "/api/admin/browser-session-settings"):
            self.assertIn(route, main)
        self.assertIn("BrowserSessionMiddleware", main)
        self.assertIn("browser_session_record_valid", main)
        self.assertIn("revoke_browser_session", main)


if __name__ == "__main__":
    unittest.main()
