"""Provider-scoped OIDC group authorization, session revocation and admin API."""
import base64
import json
import os
import time
import unittest
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")
os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
os.environ.setdefault("APP_ALLOWED_HOSTS", "signature-test.example.org,app.example.org")

from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import main
import rate_limiter
from admin_export import build_admin_export
from admin_import import apply_admin_import, inspect_admin_import
from core.access_control import Role, managed_login_still_authorized, role_from_session, roles_from_session, has_permission, Capability
from core.oidc_role_mapping import browser_role_groups_for_roles, resolve_oidc_role, resolve_provider_roles, valid_oidc_groups
from database import Base
from models import DomainDB, IdentityProviderDB, OIDCGroupRoleMappingDB, IdPBrowserSessionPolicyDB
from signature_storage import SignatureFileStore


class OIDCRoleMappingTests(unittest.IsolatedAsyncioTestCase):
    COOKIE = os.getenv("SESSION_COOKIE_NAME", "__Host-opensigweave-session")

    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                                    poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.old_override = main.app.dependency_overrides.get(main.get_db)
        self.rate_patch = patch.object(rate_limiter, "engine", self.engine)
        self.rate_patch.start()

        def db_dependency():
            with self.Session() as session:
                yield session

        main.app.dependency_overrides[main.get_db] = db_dependency
        self.client = TestClient(main.app, base_url="https://app.example.org")
        with self.Session.begin() as db:
            db.add_all([
                IdentityProviderDB(id="oidc-one", display_name="One", provider_type="authentik", is_enabled=True),
                IdentityProviderDB(id="oidc-two", display_name="Two", provider_type="oidc", is_enabled=True),
                IdPBrowserSessionPolicyDB(provider_id="oidc-one", duration_seconds=3600,
                                         offer_remember_me=False, remember_duration_seconds=28800),
                IdPBrowserSessionPolicyDB(provider_id="oidc-two", duration_seconds=3600,
                                         offer_remember_me=False, remember_duration_seconds=28800),
                DomainDB(domain_name="example.org", authentication_provider_id="oidc-one", is_active=True),
            ])

    def tearDown(self):
        self.client.close()
        if self.old_override is None:
            main.app.dependency_overrides.pop(main.get_db, None)
        else:
            main.app.dependency_overrides[main.get_db] = self.old_override
        self.rate_patch.stop()
        self.engine.dispose()

    def add_mapping(self, group, role="signature_user", provider="oidc-one",
                    enabled=True, mapping_id=None):
        mapping_id = mapping_id or ("a" if group == "Engineering" else "b") * 32
        with self.Session.begin() as db:
            db.add(OIDCGroupRoleMappingDB(
                id=mapping_id, provider_id=provider, group_value=group,
                role=role, is_enabled=enabled,
            ))
        return mapping_id

    def sign_session(self, user, csrf="known-csrf"):
        raw = base64.b64encode(json.dumps({"user": user, "csrf_token": csrf},
                                          separators=(",", ":")).encode())
        cookie = TimestampSigner(main.session_secret).sign(raw).decode()
        self.client.cookies.set(self.COOKIE, cookie)

    def local_admin(self):
        self.sign_session({
            "email": "admin@example.org", "groups": ["signature-admins"],
            "auth_source": "local", "issued_at": int(time.time()),
        })

    def oidc_session(self, groups, role="administrator", provider="oidc-one"):
        now = int(time.time())
        self.sign_session({
            "email": "alice@example.org", "auth_source": "oidc",
            "auth_provider_id": provider, "oidc_groups": groups,
            "idp_roles": [role], "groups": browser_role_groups_for_roles({Role(role)}),
            "issued_at": now, "auth_expires_at": now + 1800,
        })

    def callback_request(self, groups, provider="oidc-one"):
        return SimpleNamespace(session={"pending_managed_login": {"provider_id": provider}})

    async def callback(self, groups, provider="oidc-one", *, fail=False):
        request = self.callback_request(groups, provider)
        userinfo = {
            "sub": "fixed-subject", "email": "alice@example.org",
            "email_verified": True, "name": "Alice",
        }
        if groups is not ...:
            userinfo["groups"] = groups
        client = SimpleNamespace(authorize_access_token=AsyncMock(
            side_effect=RuntimeError("provider offline") if fail
            else None,
            return_value={"userinfo": userinfo},
        ))
        with self.Session() as db, patch.object(main, "managed_oidc_client",
                                               return_value=(client, {})):
            response = await main.managed_oidc_callback(provider, request, db=db)
        return response, request.session

    def test_exact_matching_multi_group_role_priority_and_provider_isolation(self):
        self.add_mapping("Engineering", mapping_id="a" * 32)
        self.add_mapping("Supervisors", "administrator", mapping_id="b" * 32)
        self.add_mapping("Engineering", "administrator", provider="oidc-two", mapping_id="c" * 32)
        with self.Session() as db:
            self.assertIsNone(resolve_oidc_role(db, "oidc-one", []))
            self.assertIsNone(resolve_oidc_role(db, "oidc-one", ["unknown"]))
            self.assertIsNone(resolve_oidc_role(db, "oidc-one", ["engineering"]))
            self.assertIsNone(resolve_oidc_role(db, "oidc-one", ["Engineering-extra"]))
            self.assertEqual(resolve_oidc_role(db, "oidc-one", ["Engineering"]), Role.SIGNATURE_USER)
            self.assertEqual(resolve_oidc_role(db, "oidc-one", ["Supervisors", "Engineering"]),
                             Role.ADMINISTRATOR)
            self.assertEqual(resolve_oidc_role(db, "oidc-two", ["Engineering"]), Role.ADMINISTRATOR)
        self.assertFalse(valid_oidc_groups(None))
        self.assertFalse(valid_oidc_groups("Engineering"))
        self.assertFalse(valid_oidc_groups([{"name": "Engineering"}]))
        self.assertFalse(valid_oidc_groups(["Engineering\n"]))
        self.assertFalse(valid_oidc_groups(["x"] * 129))

    def test_additive_roles_for_one_group_and_multiple_groups(self):
        self.add_mapping("Engineering", "signature_user", mapping_id="a" * 32)
        self.add_mapping("Engineering", "signature_administrator", mapping_id="d" * 32)
        self.add_mapping("Auditors", "auditor", mapping_id="e" * 32)
        with self.Session() as db:
            roles = resolve_provider_roles(db, "oidc-one", ["Engineering", "Auditors"])
            self.assertEqual(roles, {Role.SIGNATURE_USER, Role.SIGNATURE_ADMINISTRATOR, Role.AUDITOR})
            self.assertTrue(has_permission(roles, Capability.SIGNATURE_WRITE))
            self.assertTrue(has_permission(roles, Capability.SYSTEM_STATUS))
            self.assertTrue(has_permission(roles, Capability.PERSONAL_READ))
            self.assertFalse(has_permission(roles, Capability.BACKUP))
            self.assertEqual(resolve_provider_roles(db, "oidc-two", ["Engineering"]), frozenset())

    async def test_oidc_login_deny_by_default_and_validated_claims(self):
        for groups in (["signature-admins"], ["unknown"], [], None, "Engineering",
                       [123], [{"name": "Engineering"}], ...):
            with self.subTest(groups=groups):
                response, session = await self.callback(groups)
                self.assertEqual(response.headers["location"], "/login?error=authentication_failed")
                self.assertNotIn("user", session)
        self.add_mapping("Engineering", "administrator")
        response, session = await self.callback(["Engineering", "signature-admins"])
        self.assertEqual(response.headers["location"], "/")
        self.assertEqual(session["user"]["idp_roles"], ["administrator"])
        self.assertEqual(session["user"]["groups"], ["signature-admins"])
        self.assertEqual(session["user"]["oidc_groups"], ["Engineering", "signature-admins"])

    async def test_provider_outage_never_grants_new_login(self):
        self.add_mapping("Engineering", "administrator")
        response, session = await self.callback(["Engineering"], fail=True)
        self.assertEqual(response.headers["location"], "/login?error=authentication_failed")
        self.assertNotIn("user", session)

    def test_legacy_cookie_denied_and_current_mapping_revoked_immediately(self):
        self.add_mapping("Engineering", "administrator")
        self.oidc_session(["Engineering"])
        with patch.object(main, "SessionLocal", self.Session):
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 200)
            with self.Session.begin() as db:
                db.get(OIDCGroupRoleMappingDB, "a" * 32).is_enabled = False
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 401)
            self.oidc_session(["Engineering"])
            with self.Session.begin() as db:
                db.get(OIDCGroupRoleMappingDB, "a" * 32).is_enabled = True
                db.get(OIDCGroupRoleMappingDB, "a" * 32).role = "signature_user"
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 401)
            self.oidc_session(["Engineering"], role="signature_user")
            self.assertEqual(self.client.get("/api/session/status").status_code, 204)
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 403)
            with self.Session.begin() as db:
                db.delete(db.get(OIDCGroupRoleMappingDB, "a" * 32))
            self.assertEqual(self.client.get("/api/session/status").status_code, 401)
            self.sign_session({"email": "alice@example.org", "groups": ["signature-admins"],
                               "auth_source": "oidc", "auth_provider_id": "oidc-one"})
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 401)
            self.local_admin()
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 200)


    def test_disabled_oidc_provider_denies_existing_cookie_but_not_local_admin(self):
        self.add_mapping("Engineering", "administrator")
        self.oidc_session(["Engineering"])
        with patch.object(main, "SessionLocal", self.Session):
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 200)
            with self.Session.begin() as db:
                db.get(IdentityProviderDB, "oidc-one").is_enabled = False
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 401)
            self.local_admin()
            self.assertEqual(self.client.get("/api/admin/system-status").status_code, 200)

    def test_websocket_auth_respects_oidc_role_and_local_mapping_revocation(self):
        from starlette.websockets import WebSocketDisconnect

        self.add_mapping("Engineering", "signature_user")
        self.oidc_session(["Engineering"], role="signature_user")
        signed_cookie = self.client.cookies.get(self.COOKIE)
        headers = {
            "Origin": "https://app.example.org", "Host": "app.example.org",
            "Cookie": f"{self.COOKIE}={signed_cookie}",
        }
        with patch.object(main, "SessionLocal", self.Session):
            with self.client.websocket_connect("wss://app.example.org/ws/portal", headers=headers) as ws:
                message = ws.receive_json()
                self.assertEqual(message["type"], "ready")
                self.assertFalse(message["status_available"])

            with self.Session.begin() as db:
                db.get(OIDCGroupRoleMappingDB, "a" * 32).is_enabled = False

            with self.assertRaises(WebSocketDisconnect) as denied:
                with self.client.websocket_connect("wss://app.example.org/ws/portal", headers=headers) as ws:
                    ws.receive_json()
            self.assertEqual(denied.exception.code, 1008)

    def test_admin_crud_server_permissions_conflicts_and_revocation(self):
        payload = {"provider_id": "oidc-one", "group_value": "Engineering",
                   "role": "administrator", "is_enabled": True}
        self.sign_session({"email": "user@example.org", "groups": ["signature-users"]})
        self.assertEqual(self.client.get("/api/admin/oidc-role-mappings").status_code, 403)
        self.assertEqual(self.client.post("/api/admin/oidc-role-mappings",
                             json=payload, headers={"X-CSRF-Token": "known-csrf"}).status_code, 403)
        self.local_admin()
        headers = {"X-CSRF-Token": "known-csrf"}
        response = self.client.post("/api/admin/oidc-role-mappings", json=payload, headers=headers)
        self.assertEqual(response.status_code, 201, response.text)
        mapping_id = response.json()["id"]
        self.assertEqual(self.client.post("/api/admin/oidc-role-mappings",
                         json=payload, headers=headers).status_code, 409)
        self.assertEqual(self.client.get("/api/admin/oidc-role-mappings").json()[0]["role"],
                         "administrator")
        change = {**payload, "role": "signature_user", "is_enabled": False}
        self.assertEqual(self.client.put(f"/api/admin/oidc-role-mappings/{mapping_id}",
                         json=change, headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/api/admin/oidc-role-mappings").json()[0]["is_enabled"], False)
        self.assertEqual(self.client.post("/api/admin/oidc-role-mappings",
                         json={**payload, "provider_id": "missing"},
                         headers=headers).status_code, 422)
        self.assertEqual(self.client.post("/api/admin/oidc-role-mappings",
                         json={**payload, "role": "management_machine"},
                         headers=headers).status_code, 422)
        self.assertEqual(self.client.delete(f"/api/admin/oidc-role-mappings/{mapping_id}",
                         headers=headers).status_code, 204)
        self.assertEqual(self.client.get("/api/admin/oidc-role-mappings").json(), [])

    def test_component_export_import_preserves_explicit_mappings_and_conflicts(self):
        self.add_mapping("Engineering", "administrator")
        with TemporaryDirectory() as root:
            store = SignatureFileStore(root)
            with self.Session() as db:
                archive, _ = build_admin_export(
                    db, store, ["identity_providers", "oidc_role_mappings"])
            other_engine = create_engine("sqlite:///:memory:")
            Base.metadata.create_all(other_engine)
            OtherSession = sessionmaker(bind=other_engine)
            with OtherSession() as target:
                plan = inspect_admin_import(target, store, archive)
                self.assertTrue(plan["can_apply"], plan["conflicts"])
                self.assertEqual(plan["additions"]["oidc_role_mappings"], 1)
                result = apply_admin_import(target, store, archive)
                self.assertEqual(result["status"], "imported")
                self.assertEqual(
                    target.query(OIDCGroupRoleMappingDB).one().role, "administrator")
                repeated = inspect_admin_import(target, store, archive)
                self.assertTrue(repeated["can_apply"])
                self.assertEqual(repeated["reusable"]["oidc_role_mappings"], 1)
                target.query(OIDCGroupRoleMappingDB).one().is_enabled = False
                target.commit()
                conflict = inspect_admin_import(target, store, archive)
                self.assertFalse(conflict["can_apply"])
            other_engine.dispose()


if __name__ == "__main__":
    unittest.main()
