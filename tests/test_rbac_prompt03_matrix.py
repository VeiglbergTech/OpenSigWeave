"""Prompt 03: executable 32-combination RBAC / HTTP denial matrix.

Disposable database and signed identity fixtures; never contacts a real IdP or
mail server. The matrix tests actual FastAPI routes, not only UI affordances.
"""
import base64
import itertools
import json
import os
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")
os.environ.setdefault("APP_ALLOWED_HOSTS", "signature-test.example.org,app.example.org")

from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import main
import rate_limiter
from core.access_control import Capability, Role, has_permission
from core.oidc_role_mapping import browser_role_groups_for_roles
from database import Base
from models import AdapterRegistrationTokenDB, DomainDB, IdentityProviderDB, OIDCGroupRoleMappingDB


ROLE_ORDER = (
    Role.ADMINISTRATOR, Role.SIGNATURE_ADMINISTRATOR, Role.AUDITOR,
    Role.SIGNATURE_USER, Role.BACKUP_ADMINISTRATOR,
)
READ_ROUTES = {
    "/api/admin/signatures": Capability.SIGNATURE_READ,
    "/api/admin/signature-groups": Capability.GROUP_READ,
    "/api/admin/rules": Capability.RULE_READ,
    "/api/admin/system-status": Capability.SYSTEM_STATUS,
    "/api/admin/mail-adapter-setup": Capability.ADMIN_READ,
    "/api/admin/backups/history": Capability.BACKUP,
    "/api/admin/identity-providers": Capability.PROVIDER_CONFIG,
    "/api/admin/oidc-redirect-default": Capability.PROVIDER_CONFIG,
    "/domains/": Capability.ADMIN_READ,
    "/api/my-signature": Capability.PERSONAL_READ,
}
WRITE_ROUTES = {
    "/api/admin/signatures/nonexistent": Capability.SIGNATURE_WRITE,
    "/api/admin/signature-groups/nonexistent": Capability.GROUP_WRITE,
    "/api/admin/rules/nonexistent": Capability.RULE_WRITE,
    "/api/my-signature": Capability.PERSONAL_WRITE,
}


class AllBrowserRoleCombinationsHTTPTests(unittest.TestCase):
    COOKIE = os.getenv("SESSION_COOKIE_NAME", "__Host-opensigweave-session")

    def setUp(self):
        self.engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.database_patch = patch.object(main, "SessionLocal", self.Session)
        self.limiter_patch = patch.object(rate_limiter, "engine", self.engine)
        self.database_patch.start()
        self.limiter_patch.start()
        self.previous_dependency = main.app.dependency_overrides.get(main.get_db)

        def get_db():
            with self.Session() as session:
                yield session

        main.app.dependency_overrides[main.get_db] = get_db
        self.client = TestClient(main.app, base_url="https://app.example.org")
        with self.Session.begin() as db:
            db.add(IdentityProviderDB(
                id="rbac-matrix", display_name="RBAC Matrix", provider_type="oidc",
                is_enabled=True))
            db.add(DomainDB(
                domain_name="example.org", authentication_provider_id="rbac-matrix",
                is_active=True, allow_overrides=True))
            for idx, role in enumerate(ROLE_ORDER, 1):
                db.add(OIDCGroupRoleMappingDB(
                    id=f"{idx:032x}", provider_id="rbac-matrix",
                    group_value=role.value, role=role.value, is_enabled=True))

    def tearDown(self):
        self.client.close()
        if self.previous_dependency is None:
            main.app.dependency_overrides.pop(main.get_db, None)
        else:
            main.app.dependency_overrides[main.get_db] = self.previous_dependency
        self.limiter_patch.stop()
        self.database_patch.stop()
        self.engine.dispose()

    def login(self, roles):
        self.client.cookies.clear()
        if not roles:
            # Signed, but unmapped roles must never grant any capability.
            user = {
                "email": "alice@example.org", "auth_source": "oidc",
                "auth_provider_id": "rbac-matrix", "oidc_groups": ["unmapped"],
                "idp_roles": [], "groups": [],
                "issued_at": int(time.time()),
                "auth_expires_at": int(time.time()) + 1800,
            }
        else:
            user = {
                "email": "alice@example.org", "auth_source": "oidc",
                "auth_provider_id": "rbac-matrix",
                "oidc_groups": sorted(role.value for role in roles),
                "idp_roles": sorted(role.value for role in roles),
                "groups": browser_role_groups_for_roles(roles),
                "issued_at": int(time.time()),
                "auth_expires_at": int(time.time()) + 1800,
            }
        unsigned = base64.b64encode(json.dumps(
            {"user": user, "csrf_token": "matrix-csrf"},
            separators=(",", ":")).encode())
        cookie = TimestampSigner(main.session_secret).sign(unsigned).decode()
        self.client.cookies.set(self.COOKIE, cookie)

    def test_all_32_combinations_enforce_http_read_and_write_capabilities(self):
        for bits in itertools.product((False, True), repeat=len(ROLE_ORDER)):
            roles = frozenset(role for role, enabled in zip(ROLE_ORDER, bits) if enabled)
            self.login(roles)
            for path, capability in READ_ROUTES.items():
                with self.subTest(roles=sorted(role.value for role in roles), path=path):
                    response = self.client.get(path)
                    if has_permission(roles, capability):
                        self.assertEqual(response.status_code, 200, response.text[:300])
                    else:
                        self.assertIn(response.status_code, {401, 403}, response.text[:300])

            for path, capability in WRITE_ROUTES.items():
                with self.subTest(roles=sorted(role.value for role in roles), path=path):
                    response = self.client.delete(
                        path, headers={"X-CSRF-Token": "matrix-csrf"})
                    if has_permission(roles, capability):
                        self.assertNotEqual(response.status_code, 403, response.text[:300])
                    else:
                        self.assertIn(response.status_code, {401, 403}, response.text[:300])

    def test_bootstrap_settings_require_full_admin_csrf_and_automatic_release_trust(self):
        path = "/api/admin/mail-adapter-setup"
        payload = {"mail_server": "mailcow_rspamd",
                   "engine_url": "https://engine.example.test/api/v1/engine/signatures/",
                   "bootstrap": {"root": "/opt/mailcow", "channel": "beta", "version": "0.1.0",
                                 "bootstrap_sha256": "a"*64, "publisher_key_id": "b"*64}}
        csrf = {"X-CSRF-Token": "matrix-csrf"}
        for role in ROLE_ORDER:
            if role == Role.ADMINISTRATOR:
                continue
            self.login({role})
            self.assertIn(self.client.put(path, json=payload, headers=csrf).status_code, {401, 403})
        self.login({Role.ADMINISTRATOR})
        self.assertEqual(self.client.put(path, json=payload).status_code, 403)
        self.assertEqual(self.client.put(path, json=payload, headers=csrf).status_code, 422)
        self.assertFalse(self.client.get(path).json()["management"]["available"]["install"])
        # Even explicit legacy confirmation cannot inject a publisher or version.
        self.assertEqual(self.client.put(path, json=dict(payload, bootstrap_pins_confirmed=True), headers=csrf).status_code, 422)
        from core.adapter_release_selection import ReleaseSelection
        selection = ReleaseSelection("manifest_ready", "2026.12-beta", "beta",
                                     "f"*40, "e"*64, True)
        resolver = patch.object(main, "resolve_release", return_value=selection)
        resolver.start()
        self.addCleanup(resolver.stop)
        approved = dict(payload, bootstrap={"root": "/opt/mailcow"})
        response = self.client.put(path, json=approved, headers=csrf)
        self.assertEqual(response.status_code, 200, response.text[:300])
        data = response.json()
        self.assertEqual(data["bootstrap"]["root"], "/opt/mailcow")
        self.assertFalse(data["management"]["available"]["install"])
        self.assertTrue(data["management"]["available"]["sync"])
        self.assertEqual(data["target"]["source_commit"], "f"*40)
        self.assertEqual(data["target"]["content_sha256"], "e"*64)
        self.assertEqual(data["target"]["channel"], "beta")
        self.assertTrue(data["target"]["manifest_verified"])
        self.assertFalse(data["target"]["installable"])
        self.assertNotIn("version", data["target"])
        self.assertNotIn("signature_verified", data["target"])
        self.assertNotIn("publisher_key_id", data["bootstrap"])
        self.assertFalse(data["smtp_verified"])
        self.assertFalse(data["setup_completed"])
        old_client = {"mail_server": "mailcow_rspamd", "engine_url": payload["engine_url"],
                      "failure_policy": "disabled"}
        saved = self.client.put(path, json=old_client, headers=csrf)
        self.assertEqual(saved.status_code, 200, saved.text[:300])
        self.assertEqual(saved.json()["bootstrap"], data["bootstrap"])
        self.assertEqual(saved.json()["failure_policy"], "disabled")
        changed = dict(payload, bootstrap=dict(payload["bootstrap"], channel="stable"))
        self.assertEqual(self.client.put(path, json=changed, headers=csrf).status_code, 422)
        self.assertEqual(self.client.get(path).json()["target"]["channel"], "beta")
        invalid = dict(approved, bootstrap={"root": "/opt/../foreign"})
        self.assertEqual(self.client.put(path, json=invalid, headers=csrf).status_code, 422)
        self.login({Role.AUDITOR})
        self.assertIn(self.client.get(path).status_code, {401, 403})
        status = self.client.get("/api/admin/system-status")
        self.assertEqual(status.status_code, 200)
        self.assertNotIn("bootstrap_sha256", status.text)
        self.assertNotIn("publisher_key_id", status.text)

    def test_host_status_authentication_persistence_and_no_smtp_claim(self):
        import secrets
        from core.adapter_status import root_digest
        admin_path = "/api/admin/mail-adapter-setup"
        status_path = "/api/v1/engine/adapter-status"
        csrf = {"X-CSRF-Token": "matrix-csrf"}
        settings = {"mail_server": "mailcow_rspamd",
                    "engine_url": "https://engine.example.test/api/v1/engine/signatures/",
                    "bootstrap": {"root": "/opt/mailcow"}}
        # Old hosts still report during migration, but their package evidence
        # must not authorize the new installation or claim fresh integrity.
        self.login({Role.ADMINISTRATOR})
        response = self.client.put(admin_path, json=settings, headers=csrf)
        self.assertEqual(response.status_code, 200, response.text[:300])
        now = int(time.time())
        payload = {"schema_version": 1, "adapter": "mailcow_rspamd", "installation_id": "a"*32,
                   "root_sha256": root_digest("/opt/mailcow"), "observed_at": now,
                   "manager_version": "0.1.0", "channel": "beta", "state": "managed",
                   "integrity": "verified", "activation": "configured-unverified",
                   "revision": "c"*40, "version": "0.1.0", "manifest_sha256": "d"*64,
                   "publisher_key_id": "b"*64, "policy_version": "e"*64,
                   "sync_result": "success"}
        self.assertEqual(self.client.post(status_path, json=payload, headers=csrf).status_code, 401)
        self.client.cookies.clear()
        key = secrets.token_hex(32)
        with patch.object(main, "ENGINE_API_KEY", key):
            headers = {"X-Engine-Key": key}
            bad = self.client.post(status_path, json=dict(payload, arbitrary=key), headers=headers)
            self.assertEqual(bad.status_code, 422)
            self.assertNotIn(key, bad.text)
            self.assertEqual(self.client.post(status_path, json=dict(payload, root_sha256="f"*64),
                                              headers=headers).status_code, 409)
            accepted = self.client.post(status_path, json=payload, headers=headers)
            self.assertEqual(accepted.status_code, 200, accepted.text[:300])
            self.assertFalse(accepted.json()["smtp_verified"])
            self.assertEqual(self.client.post(status_path, json=payload, headers=headers).status_code, 409)
            check = dict(payload, observed_at=now+1, sync_result="not_checked",
                         candidate={"result": "verified", "scope": "exact", "version": "0.2.0",
                                    "revision": "f"*40, "manifest_sha256": "f"*64, "expires_at": now+86400})
            verified = self.client.post(status_path, json=check, headers=headers)
            self.assertEqual(verified.status_code, 200, verified.text[:300])
            self.login({Role.ADMINISTRATOR})
            data = self.client.get(admin_path).json()
            self.assertFalse(data["setup_completed"])
            self.assertFalse(data["smtp_verified"])
            self.assertEqual(data["host_report"]["status"], "legacy_reported")
            self.assertEqual(data["host_report"]["installed_revision"], "c"*40)
            self.assertIsNone(data["host_report"]["update_available"])
            self.assertEqual(data["host_report"]["last_successful_sync_at"], now)
            self.assertEqual(data["host_report"]["compatibility"], "not_currently_verified")
            self.assertNotIn("installed_adapter_version", data["host_report"])
            self.assertNotIn("installation_id", data["host_report"])
            self.client.cookies.clear()
            conflict = self.client.post(status_path, json=dict(payload, observed_at=now+2,
                                                               installation_id="b"*32), headers=headers)
            self.assertEqual(conflict.status_code, 200)
            self.assertEqual(conflict.json()["status"], "host_conflict")
            self.login({Role.ADMINISTRATOR})
            self.assertEqual(self.client.get(admin_path).json()["host_report"]["status"], "host_conflict")
            self.login({Role.AUDITOR})
            self.assertEqual(self.client.put(admin_path, json=dict(settings, reset_adapter_status=True),
                                             headers=csrf).status_code, 403)
            self.login({Role.ADMINISTRATOR})
            cleared = self.client.put(admin_path, json=dict(settings, reset_adapter_status=True), headers=csrf)
            self.assertEqual(cleared.status_code, 200, cleared.text[:300])
            self.assertEqual(cleared.json()["host_report"]["status"], "not_reported")

    def test_engine_manifest_requires_engine_key_and_fails_closed(self):
        import secrets
        path = "/api/v1/engine/adapter-manifest"
        key = secrets.token_hex(32)
        manifest = {"schema_version": 1, "source_commit": "f"*40,
                    "installable": False}
        self.login({Role.ADMINISTRATOR})
        with patch.object(main, "ENGINE_API_KEY", key), \
             patch("core.adapter_build_manifest.load_build_manifest", return_value=manifest) as load:
            self.assertEqual(self.client.get(path).status_code, 401)
            self.assertEqual(self.client.get(path, headers={"X-Engine-Key": "wrong"}).status_code, 401)
            load.assert_not_called()
            headers = {"X-Engine-Key": key}
            result = self.client.get(path, headers=headers)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json(), manifest)
            self.assertIn("no-store", result.headers["Cache-Control"])
            load.side_effect = ValueError("private diagnostic")
            denied = self.client.get(path, headers=headers)
            self.assertEqual(denied.status_code, 503)
            self.assertNotIn("private diagnostic", denied.text)

    def test_runtime_config_and_status_are_separate_and_authenticated(self):
        import secrets
        from core.adapter_runtime import digest
        from core.adapter_release_selection import ReleaseSelection
        admin = "/api/admin/mail-adapter-setup"
        config_path = "/api/v1/engine/adapter-config"
        status_path = "/api/v1/engine/adapter-status"
        csrf = {"X-CSRF-Token": "matrix-csrf"}
        self.login({Role.ADMINISTRATOR})
        payload = {"mail_server": "mailcow_rspamd", "engine_url": "https://engine.example.test",
                   "bootstrap": {"root": "/opt/mailcow/", "policy_sync_interval_seconds": 60,
                                 "adapter_settings": {"inline_images": "cid", "timeout": 7.0,
                                                      "max_message_size_mib": 25, "max_output_size_mib": 40}}}
        target = ReleaseSelection("manifest_ready", "2026.12-beta", "beta", "f"*40, "e"*64, True)
        with patch.object(main, "resolve_release", return_value=target), patch.object(main, "ENGINE_API_KEY", secrets.token_hex(32)):
            headers = {"X-Engine-Key": main.ENGINE_API_KEY}
            self.assertEqual(self.client.get(config_path).status_code, 401)
            saved = self.client.put(admin, json=payload, headers=csrf)
            self.assertEqual(saved.status_code, 200, saved.text[:300])
            result = self.client.get(config_path, headers=headers)
            self.assertEqual(result.status_code, 200)
            config = result.json()
            self.assertEqual(config["settings"]["mailcow_root"], "/opt/mailcow")
            self.assertEqual(config["settings"]["policy_sync_interval_seconds"], 60)
            self.assertEqual(config["settings"]["adapter_settings"], {
                "inline_images": "cid", "timeout": 7.0, "max_response_size": 6291456,
                "max_message_size_mib": 100, "max_output_size_mib": 125, "system_mail_senders": []})
            self.assertNotIn(main.ENGINE_API_KEY, result.text)
            self.assertIn("no-store", result.headers["Cache-Control"])
            self.assertEqual(saved.json()["desired_config_revision"], config["config_revision"])
            now = int(time.time() * 1000)
            report = {"schema_version": 2, "adapter": "mailcow_rspamd", "installation_id": "a"*32,
                      "root_sha256": digest(b"/opt/mailcow"), "observed_at": now,
                      "installation_state": "installed", "source_commit": "f"*40, "content_sha256": "e"*64,
                      "engine_version": "2026.12-beta", "channel": "beta",
                      "applied_config_revision": config["config_revision"], "event": "heartbeat"}
            self.client.cookies.clear()
            self.assertEqual(self.client.post(status_path, json=report).status_code, 401)
            self.assertEqual(self.client.post(status_path, json=report, headers=headers).status_code, 200)
            self.assertEqual(self.client.post(status_path, json=report, headers=headers).status_code, 409)
            self.login({Role.ADMINISTRATOR})
            status = self.client.get(admin).json()["host_report"]
            self.assertEqual(status["configuration_status"], "synchronized")
            self.assertFalse(status["smtp_verified"])
            self.assertFalse(status["update_available"])
            changed = dict(payload, failure_policy="disabled", bootstrap={"root": "/opt/mailcow"})
            self.assertEqual(self.client.put(admin, json=changed, headers=csrf).status_code, 200)
            saved_settings = self.client.get(config_path, headers=headers).json()["settings"]
            self.assertEqual(saved_settings["policy_sync_interval_seconds"], 60)
            self.assertEqual(saved_settings["adapter_settings"], config["settings"]["adapter_settings"])
            self.assertEqual(self.client.get(admin).json()["host_report"]["configuration_status"], "out_of_sync")
            self.login({Role.AUDITOR})
            self.assertEqual(self.client.get(config_path).status_code, 401)
            self.assertIn(self.client.put(admin, json=payload, headers=csrf).status_code, (401, 403))

    def test_copy_commands_are_csrf_protected_and_secret_is_not_in_regular_api(self):
        import secrets
        import hashlib
        from core.adapter_release_selection import ReleaseSelection
        from core.adapter_management import ACTIONS
        path = "/api/admin/mail-adapter-setup"
        copy_path = "/api/admin/mail-adapter-command"
        csrf = {"X-CSRF-Token": "matrix-csrf"}
        key = secrets.token_hex(32)
        target = ReleaseSelection("manifest_ready", "2026.12-beta", "beta", "f"*40, "e"*64, True, True)
        script = b"#!/bin/bash\nexit 0\n"
        manifest = {"repository": "VeiglbergTech/OpenSigWeave", "source_commit": "f"*40, "content_sha256": "e"*64,
                    "engine_version": "2026.12-beta", "channel": "beta", "installable": True,
                    "files": [{"path": "adapters/mailcow/osw-adapter.sh", "size": len(script),
                               "sha256": hashlib.sha256(script).hexdigest(),
                               "url": "https://raw.githubusercontent.com/VeiglbergTech/OpenSigWeave/" + "f"*40 + "/adapters/mailcow/osw-adapter.sh"}]}
        self.login({Role.ADMINISTRATOR})
        with patch.object(main, "resolve_release", return_value=target), \
             patch.object(main, "ENGINE_API_KEY", key), \
             patch("core.adapter_build_manifest.load_build_manifest", return_value=manifest):
            payload = {"mail_server": "mailcow_rspamd", "engine_url": "https://engine.example.test",
                       "bootstrap": {"root": "/opt/mailcow/"}}
            saved = self.client.put(path, json=payload, headers=csrf)
            self.assertEqual(saved.status_code, 200, saved.text[:300])
            data = saved.json()
            self.assertNotIn(key, saved.text)
            self.assertNotIn(key, self.client.get(path).text)
            self.assertEqual(data["host_report"]["status"], "not_reported")
            self.assertTrue(all(data["management"]["available"].values()))
            body = {"action": "install", "config_revision": data["desired_config_revision"],
                    "source_commit": "f"*40, "content_sha256": "e"*64}
            self.assertEqual(self.client.post(copy_path, json=body).status_code, 403)
            for role in ROLE_ORDER:
                if role == Role.ADMINISTRATOR:
                    continue
                self.login({role})
                denied = self.client.post(copy_path, json=body, headers=csrf)
                self.assertIn(denied.status_code, (401, 403))
                self.assertNotIn(key, denied.text)
            self.login({Role.ADMINISTRATOR})
            for changed in (dict(body, config_revision="a"*64), dict(body, source_commit="a"*40)):
                denied = self.client.post(copy_path, json=changed, headers=csrf)
                self.assertEqual(denied.status_code, 409)
                self.assertNotIn(key, denied.text)
            bad = self.client.post(copy_path, json=dict(body, action=key), headers=csrf)
            self.assertEqual(bad.status_code, 422)
            self.assertNotIn(key, bad.text)
            for action in ACTIONS:
                response = self.client.post(copy_path, json=dict(body, action=action), headers=csrf)
                self.assertEqual(response.status_code, 200, response.text[:100] if action not in ("install", "repair") else "bootstrap failed")
                self.assertIn("no-store", response.headers["Cache-Control"])
                command = response.json()["command"]
                if action in ("install", "repair", "update"):
                    self.assertNotIn(key, command, "global ENGINE_API_KEY must not be distributed in install command")
                    self.assertEqual(len(command.split("\n")), 3)
                    self.assertNotIn("oswreg_", command)
                    self.assertNotIn("OSW_TOKEN", command)
                    self.assertIn(manifest["files"][0]["sha256"], command)
                    if action == "update":
                        self.assertNotIn("registration_token", response.json())
                    else:
                        self.assertIn("--registration-token-prompt", command)
                        self.assertTrue(response.json()["registration_token"].startswith("oswreg_"))
                else:
                    self.assertEqual(command, "sudo -- /opt/mailcow/osw-adapter.sh " +
                                     ("uninstall --all" if action == "uninstall-all" else action))
                    self.assertNotIn(key, command)
            from core.adapter_registration import derive_adapter_id, issue_registration_token, redeem_registration_token
            adapter_id = derive_adapter_id("mailcow_rspamd", "/opt/mailcow")
            with self.Session.begin() as db:
                initial_token_row, initial_token = issue_registration_token(
                    db, adapter_id=adapter_id, adapter_type="mailcow_rspamd", action="install",
                    target_root="/opt/mailcow", config_revision=data["desired_config_revision"],
                )
                initial_credential, _ = redeem_registration_token(
                    db, initial_token, target_root="/opt/mailcow", adapter_type="mailcow_rspamd",
                )
                previous_credential_id = initial_credential.id
            reinstall = self.client.post(copy_path, json=body, headers=csrf)
            self.assertEqual(reinstall.status_code, 200)
            reinstall_data = reinstall.json()
            self.assertNotIn(key, reinstall.text)
            reinstall_prefix = reinstall_data["registration_token"].split("_")[1]
            with self.Session() as db:
                reinstall_row = db.query(AdapterRegistrationTokenDB).filter_by(token_prefix=reinstall_prefix).one()
                self.assertEqual(reinstall_row.action, "install")
                self.assertEqual(reinstall_row.replaces_credential_id, previous_credential_id)
            stale_replacement = self.client.post(
                f"/api/admin/mail-adapter-credentials/{previous_credential_id}/replace",
                json=dict(body, action="repair", source_commit="0" * 40), headers=csrf,
            )
            self.assertEqual(stale_replacement.status_code, 409)
            self.assertNotIn("registration_token", stale_replacement.text)
            replacement = self.client.post(
                f"/api/admin/mail-adapter-credentials/{previous_credential_id}/replace",
                json=dict(body, action="repair"), headers=csrf,
            )
            self.assertEqual(replacement.status_code, 200, replacement.text[:300])
            self.assertIn("no-store", replacement.headers["Cache-Control"])
            replacement_data = replacement.json()
            self.assertIn("--replace-credential", replacement_data["command"])
            self.assertEqual(replacement_data["command"].count("\n"), 2)
            self.assertNotIn(replacement_data["registration_token"], replacement_data["command"])
            self.assertNotIn(key, replacement.text)
            replacement_prefix = replacement_data["registration_token"].split("_")[1]
            with self.Session() as db:
                replacement_row = db.query(AdapterRegistrationTokenDB).filter_by(token_prefix=replacement_prefix).one()
                self.assertEqual(replacement_row.action, "replace")
                self.assertEqual(replacement_row.replaces_credential_id, previous_credential_id)
            # Management machine credentials do not authorize secret-bearing browser copy.
            self.client.cookies.clear()
            with patch.object(main, "MANAGEMENT_API_KEY", secrets.token_hex(32)):
                denied = self.client.post(copy_path, json=body,
                                          headers={"X-Management-Key": main.MANAGEMENT_API_KEY})
                self.assertIn(denied.status_code, (401, 403))
                self.assertNotIn(key, denied.text)

    def test_backup_admin_cannot_export_sensitive_components_or_edit_providers(self):
        self.login({Role.BACKUP_ADMINISTRATOR})
        self.assertEqual(self.client.get(
            "/api/admin/exports?components=identity_providers,oidc_role_mappings"
        ).status_code, 403)
        self.assertEqual(self.client.put(
            "/api/admin/browser-session-settings",
            json={"duration_seconds": 3600, "offer_remember_me": False},
            headers={"X-CSRF-Token": "matrix-csrf"},
        ).status_code, 403)

    def test_write_capabilities_never_bypass_csrf(self):
        self.login({Role.ADMINISTRATOR, Role.SIGNATURE_USER})
        for path in WRITE_ROUTES:
            with self.subTest(path=path):
                self.assertEqual(self.client.delete(path).status_code, 403)


if __name__ == "__main__":
    unittest.main()
