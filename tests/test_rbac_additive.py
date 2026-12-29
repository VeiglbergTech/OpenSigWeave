"""Five-role additive RBAC, provider-scoped grants and independent mail provisioning.

All endpoints run against disposable in-memory databases with signed test cookies.
No real identity provider, mail server, deployment or GitHub branch is touched.
"""
import base64
import json
import os
import time
import unittest
from types import SimpleNamespace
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
from core.access_control import Capability, Role, has_permission, effective_permissions
from core.engine_contract import SignatureEngineRequest, SignatureEngineError
from core.engine_service import SignatureEngineService
from core.oidc_role_mapping import browser_role_groups_for_roles, resolve_provider_roles
from core.provisioning import authorized_for_mail_signature
from database import Base
from models import (
    DomainDB, IdentityProviderDB, OIDCGroupRoleMappingDB,
    IdPProvisioningGroupDB,
)


ROLE_MATRIX = {
    Role.ADMINISTRATOR: set(Capability) - {
        Capability.PERSONAL_READ, Capability.PERSONAL_WRITE,
        Capability.PERSONAL_PREVIEW, Capability.ENGINE_RESOLVE,
    },
    Role.SIGNATURE_ADMINISTRATOR: {Capability.SIGNATURE_READ, Capability.SIGNATURE_WRITE,
                                   Capability.GROUP_READ, Capability.GROUP_WRITE,
                                   Capability.RULE_READ, Capability.RULE_WRITE},
    Role.AUDITOR: {Capability.SYSTEM_STATUS, Capability.SIGNATURE_READ,
                   Capability.GROUP_READ, Capability.RULE_READ},
    Role.SIGNATURE_USER: {Capability.PERSONAL_READ, Capability.PERSONAL_WRITE,
                          Capability.PERSONAL_PREVIEW},
    Role.BACKUP_ADMINISTRATOR: {Capability.SYSTEM_STATUS, Capability.BACKUP,
                                Capability.IMPORT_EXPORT},
}


class AdditiveRoleUnitTests(unittest.TestCase):
    def test_exact_five_roles_and_additive_permissions(self):
        for role, expected in ROLE_MATRIX.items():
            with self.subTest(role=role):
                self.assertEqual(effective_permissions({role}), expected)
                self.assertFalse(has_permission({role}, Capability.ENGINE_RESOLVE))
        self.assertFalse(has_permission({Role.ADMINISTRATOR}, Capability.PERSONAL_READ))
        self.assertFalse(has_permission({Role.AUDITOR}, Capability.SIGNATURE_WRITE))
        self.assertFalse(has_permission({Role.BACKUP_ADMINISTRATOR}, Capability.PROVIDER_CONFIG))
        self.assertFalse(has_permission(["administrator"], Capability.ADMIN_READ))
        self.assertEqual(effective_permissions(["administrator"]), frozenset())
        with self.assertRaises(ValueError):
            browser_role_groups_for_roles({"administrator"})
        self.assertEqual(effective_permissions(set()), set())
        roles = {Role.SIGNATURE_ADMINISTRATOR, Role.AUDITOR}
        self.assertEqual(effective_permissions(roles), ROLE_MATRIX[Role.SIGNATURE_ADMINISTRATOR] |
                         ROLE_MATRIX[Role.AUDITOR])
        roles = {Role.SIGNATURE_USER, Role.BACKUP_ADMINISTRATOR}
        self.assertTrue(has_permission(roles, Capability.PERSONAL_READ))
        self.assertTrue(has_permission(roles, Capability.BACKUP))
        self.assertFalse(has_permission(roles, Capability.ADMIN_WRITE))
        # Exhaustively verify all 2^5 role sets, not just selected examples.
        role_list = list(ROLE_MATRIX)
        for mask in range(1 << len(role_list)):
            roles = frozenset(role for i, role in enumerate(role_list) if mask & (1 << i))
            expected = frozenset(capability for role in roles for capability in ROLE_MATRIX[role])
            self.assertEqual(effective_permissions(roles), expected)
        self.assertEqual(browser_role_groups_for_roles({Role.ADMINISTRATOR}), ["signature-admins"])
        self.assertEqual(browser_role_groups_for_roles({Role.ADMINISTRATOR, Role.SIGNATURE_USER}),
                         ["signature-admins", "signature-users"])


class AdditiveRoleIntegrationTests(unittest.IsolatedAsyncioTestCase):
    COOKIE = os.getenv("SESSION_COOKIE_NAME", "__Host-opensigweave-session")

    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                                    poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.old_override = main.app.dependency_overrides.get(main.get_db)
        self.db_patch = patch.object(main, "SessionLocal", self.Session)
        self.rate_patch = patch.object(rate_limiter, "engine", self.engine)
        self.db_patch.start()
        self.rate_patch.start()
        def get_db():
            with self.Session() as session:
                yield session
        main.app.dependency_overrides[main.get_db] = get_db
        self.client = TestClient(main.app, base_url="https://app.example.org")
        with self.Session.begin() as db:
            db.add_all([
                IdentityProviderDB(id="oidc-rbac", display_name="OIDC", provider_type="oidc",
                                   is_enabled=True),
                IdentityProviderDB(id="ldap-mail", display_name="LDAP", provider_type="ldap",
                                   is_enabled=True),
                DomainDB(domain_name="example.org", authentication_provider_id="oidc-rbac",
                         identity_provider_id="ldap-mail", is_active=True, allow_overrides=True),
            ])
            for idx, role in enumerate(ROLE_MATRIX):
                db.add(OIDCGroupRoleMappingDB(
                    id=f"{idx+1:032x}", provider_id="oidc-rbac", group_value=role.value,
                    role=role.value, is_enabled=True))
            db.add(IdPProvisioningGroupDB(
                id="f" * 32, provider_id="ldap-mail", group_value="MailEligible", is_enabled=True))

    def tearDown(self):
        self.client.close()
        if self.old_override is None:
            main.app.dependency_overrides.pop(main.get_db, None)
        else:
            main.app.dependency_overrides[main.get_db] = self.old_override
        self.rate_patch.stop()
        self.db_patch.stop()
        self.engine.dispose()

    def login_roles(self, *roles):
        now = int(time.time())
        ordered = sorted(roles, key=lambda x: x.value)
        user = {
            "email": "alice@example.org", "sub": "oidc:oidc-rbac:alice",
            "auth_source": "oidc", "auth_provider_id": "oidc-rbac",
            "oidc_groups": [role.value for role in ordered],
            "idp_roles": [role.value for role in ordered],
            "groups": browser_role_groups_for_roles(frozenset(ordered)),
            "issued_at": now, "auth_expires_at": now + 1800,
        }
        raw = base64.b64encode(json.dumps({"user": user, "csrf_token": "rbac-csrf"},
                                          separators=(",", ":")).encode())
        cookie = TimestampSigner(main.session_secret).sign(raw).decode()
        self.client.cookies.set(self.COOKIE, cookie)

    def test_provider_scoping_and_same_group_multiple_roles(self):
        with self.Session.begin() as db:
            db.add(OIDCGroupRoleMappingDB(
                id="d" * 32, provider_id="oidc-rbac", group_value="shared",
                role="signature_user", is_enabled=True))
            db.add(OIDCGroupRoleMappingDB(
                id="e" * 32, provider_id="oidc-rbac", group_value="shared",
                role="auditor", is_enabled=True))
        with self.Session() as db:
            self.assertEqual(resolve_provider_roles(db, "oidc-rbac", ["shared"]),
                             {Role.SIGNATURE_USER, Role.AUDITOR})
            self.assertEqual(resolve_provider_roles(db, "ldap-mail", ["shared"]), frozenset())
            self.assertEqual(resolve_provider_roles(db, "oidc-rbac", ["Shared"]), frozenset())

    def test_http_permissions_and_negative_access(self):
        for role in ROLE_MATRIX:
            with self.subTest(role=role):
                self.login_roles(role)
                expected_signature = 200 if role in {
                    Role.ADMINISTRATOR, Role.SIGNATURE_ADMINISTRATOR, Role.AUDITOR} else 403
                self.assertEqual(self.client.get("/api/admin/signatures").status_code,
                                 expected_signature)
                expected_system = 200 if role in {
                    Role.ADMINISTRATOR, Role.AUDITOR, Role.BACKUP_ADMINISTRATOR} else 403
                self.assertEqual(self.client.get("/api/admin/system-status").status_code,
                                 expected_system)
                expected_personal = 200 if role == Role.SIGNATURE_USER else 403
                self.assertEqual(self.client.get("/api/my-signature").status_code,
                                 expected_personal)
                self.assertEqual(self.client.get("/api/admin/identity-providers").status_code,
                                 200 if role == Role.ADMINISTRATOR else 403)
                self.assertEqual(self.client.get("/api/admin/backups/history").status_code,
                                 200 if role in {Role.ADMINISTRATOR, Role.BACKUP_ADMINISTRATOR} else 403)

    def test_additive_http_and_revocation(self):
        self.login_roles(Role.AUDITOR, Role.BACKUP_ADMINISTRATOR)
        self.assertEqual(self.client.get("/api/admin/signatures").status_code, 200)
        self.assertEqual(self.client.get("/api/admin/backups/history").status_code, 200)
        self.assertEqual(self.client.get("/api/my-signature").status_code, 403)
        with self.Session.begin() as db:
            db.query(OIDCGroupRoleMappingDB).filter_by(
                provider_id="oidc-rbac", group_value="auditor"
            ).one().is_enabled = False
        self.assertEqual(self.client.get("/api/session/status").status_code, 401)

    def test_all_negative_mutations_and_import_boundary(self):
        for role in (Role.AUDITOR, Role.SIGNATURE_USER, Role.BACKUP_ADMINISTRATOR):
            with self.subTest(role=role):
                self.login_roles(role)
                for path in ("/api/admin/signatures/missing",
                             "/api/admin/signature-groups/missing",
                             "/api/admin/rules/missing"):
                    self.assertEqual(
                        self.client.delete(path, headers={"X-CSRF-Token": "rbac-csrf"}).status_code,
                        403)
        self.login_roles(Role.SIGNATURE_ADMINISTRATOR)
        self.assertEqual(self.client.get("/api/admin/signatures").status_code, 200)
        self.assertEqual(self.client.get("/domains/").status_code, 403)
        self.assertEqual(self.client.get("/api/admin/overrides/example.org").status_code, 403)
        self.assertEqual(self.client.get("/api/admin/backups/history").status_code, 403)
        self.login_roles(Role.BACKUP_ADMINISTRATOR)
        self.assertEqual(
            self.client.get("/api/admin/exports?components=identity_providers").status_code, 403)
        self.assertEqual(
            self.client.get("/api/admin/exports?components=signatures,rules,groups").status_code,
            200)

    def test_websocket_capability_isolated(self):
        self.login_roles(Role.AUDITOR)
        cookie = self.client.cookies.get(self.COOKIE)
        headers = {"Origin": "https://app.example.org", "Host": "app.example.org",
                   "Cookie": f"{self.COOKIE}={cookie}"}
        with self.client.websocket_connect("wss://app.example.org/ws/portal", headers=headers) as ws:
            ready = ws.receive_json()
            self.assertTrue(ready["status_available"])

    async def test_mail_provisioning_independent_of_web_roles(self):
        class Registry:
            def __init__(self, groups):
                self.groups = groups
            def get(self, provider_id):
                assert provider_id == "ldap-mail"
                return SimpleNamespace(get_attributes=self.attributes)
            async def attributes(self, email):
                return SimpleNamespace(principal_id="ldap-mail:123",
                                       groups=frozenset(self.groups))
        with self.Session() as db:
            domain = db.query(DomainDB).first()
            self.assertTrue(await authorized_for_mail_signature(
                db, "mail-only@example.org", domain, Registry(["MailEligible"])))
            self.assertFalse(await authorized_for_mail_signature(
                db, "mail-only@example.org", domain, Registry(["OtherGroup"])))
            db.query(IdPProvisioningGroupDB).one().is_enabled = False
            db.commit()
            self.assertFalse(await authorized_for_mail_signature(
                db, "mail-only@example.org", domain, Registry(["MailEligible"])))

    async def test_mandatory_mail_never_signs_unprovisioned_user(self):
        with self.Session.begin() as db:
            db.query(DomainDB).first().signature_required = True
        from signature_storage import SignatureFileStore
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as root:
            async def deny(_db, _email, _domain):
                return False
            svc = SignatureEngineService(
                identity_resolver=lambda *_args: None,
                file_store=SignatureFileStore(root), provisioning_guard=deny)
            with self.Session() as db:
                request = SignatureEngineRequest(sender_email="mail-only@example.org")
                with self.assertRaises(SignatureEngineError) as raised:
                    await svc.resolve(db, request)
                self.assertEqual(raised.exception.code, "PROVISIONING_DENIED")


if __name__ == "__main__":
    unittest.main()
