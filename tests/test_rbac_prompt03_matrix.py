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
from models import DomainDB, IdentityProviderDB, OIDCGroupRoleMappingDB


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

    def test_bootstrap_settings_require_full_admin_csrf_and_independent_approval(self):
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
        self.assertEqual(self.client.get(path).json()["instructions"]["commands"], "")
        approved = dict(payload, bootstrap_pins_confirmed=True)
        response = self.client.put(path, json=approved, headers=csrf)
        self.assertEqual(response.status_code, 200, response.text[:300])
        data = response.json()
        self.assertEqual(data["bootstrap"]["root"], "/opt/mailcow")
        self.assertTrue(data["instructions"]["commands"])
        self.assertFalse(data["instructions"]["smtp_verified"])
        self.assertFalse(data["setup_completed"])
        self.assertEqual(data["instructions"]["verify"], "")
        self.assertEqual(self.client.get(path).json()["instructions"]["commands"],
                         data["instructions"]["commands"])
        old_client = {"mail_server": "mailcow_rspamd", "engine_url": payload["engine_url"],
                      "failure_policy": "disabled"}
        saved = self.client.put(path, json=old_client, headers=csrf)
        self.assertEqual(saved.status_code, 200, saved.text[:300])
        self.assertEqual(saved.json()["bootstrap"], data["bootstrap"])
        self.assertEqual(saved.json()["failure_policy"], "disabled")
        changed = dict(payload, bootstrap=dict(payload["bootstrap"], channel="stable"))
        self.assertEqual(self.client.put(path, json=changed, headers=csrf).status_code, 422)
        self.assertEqual(self.client.get(path).json()["bootstrap"]["channel"], "beta")
        invalid = dict(approved, bootstrap=dict(payload["bootstrap"], root="/opt/../foreign"))
        self.assertEqual(self.client.put(path, json=invalid, headers=csrf).status_code, 422)
        self.login({Role.AUDITOR})
        self.assertIn(self.client.get(path).status_code, {401, 403})
        status = self.client.get("/api/admin/system-status")
        self.assertEqual(status.status_code, 200)
        self.assertNotIn("bootstrap_sha256", status.text)
        self.assertNotIn("publisher_key_id", status.text)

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
