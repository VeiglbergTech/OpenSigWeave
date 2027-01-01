"""Direct tests for the framework-independent signature engine service."""

import asyncio
import hashlib
import uuid
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from core.engine_contract import SignatureEngineError, normalize_engine_request
from core.engine_service import SignatureEngineService
from database import Base
from identity.attributes import IdentityAttributes
from models import (
    DomainDB,
    GroupSelectionStateDB,
    SignatureDB,
    SignatureDomainDB,
    SignatureGroupDB,
    SignatureGroupDomainDB,
    SignatureGroupMemberDB,
    SignatureRuleConditionDB,
    SignatureRuleDB,
    SignatureScheduleDB,
    SignatureVersionDB,
    UserOverrideDB,
)
from signature_storage import SignatureStorageError


class SignatureEngineServiceTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.db = self.Session()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def _add_versioned_signature(self, name, html):
        signature_id = uuid.uuid4().hex
        version_id = uuid.uuid4().hex
        signature = SignatureDB(
            id=signature_id,
            name=name,
            domain_id=None,
            scope="GLOBAL",
            mode="UNUSED",
            is_active=True,
        )
        version = SignatureVersionDB(
            id=version_id,
            signature_id=signature_id,
            version_number=1,
            relative_path=f"{signature_id}/{version_id}/signature.html",
            sha256="a" * 64,
            size_bytes=len(html.encode("utf-8")),
        )
        self.db.add_all([signature, version])
        return signature

    def _service(self, identity=None, file_store=None):
        resolver = AsyncMock(return_value=identity or IdentityAttributes(
            principal_id="idp-immutable:principal-1",
            first_name="Ada",
            last_name="Lovelace",
        ))
        store = file_store or Mock()
        return SignatureEngineService(resolver, store), resolver, store

    def test_no_matching_rule_never_uses_legacy_domain_template(self):
        domain = DomainDB(
            domain_name="example.org",
            is_active=True,
            inject_on_replies=True,
            trim_whitespace=False,
            strip_device_signatures=True,
            template_html="<p>Hello {{ first_name }} {{ last_name }}</p>",
        )
        self.db.add(domain)
        self.db.commit()

        identity = IdentityAttributes(
            principal_id="principal-1",
            first_name="Ada",
            last_name="Lovelace",
        )
        service, identity_resolver, file_store = self._service(identity)

        result = asyncio.run(
            service.resolve(self.db, normalize_engine_request("Ada@Example.org"))
        )

        self.assertEqual(result.html, "")
        self.assertTrue(result.inject_on_replies)
        self.assertFalse(result.trim_whitespace)
        self.assertTrue(result.strip_device_signatures)
        identity_resolver.assert_awaited_once_with(self.db, "ada@example.org", None)
        file_store.read.assert_not_called()

    def test_valid_body_marker_selects_global_signature(self):
        self.db.add(DomainDB(domain_name="example.org", is_active=True))
        signature = self._add_versioned_signature(
            "Sales", "<p>Sales signature</p>"
        )
        self.db.commit()

        store = Mock()
        store.read.return_value = "<p>Sales signature</p>"
        service, resolver, _ = self._service(file_store=store)
        code = hashlib.sha256(b"sales").hexdigest()[:4]
        result = asyncio.run(
            service.resolve(
                self.db,
                normalize_engine_request(
                    "ada@example.org", "Sales", code.upper()
                ),
            )
        )

        self.assertEqual(result.html, "<p>Sales signature</p>")
        self.assertEqual(result.selected_signature_id, signature.id)
        self.assertEqual(result.selection_source, "explicit_selector")
        self.assertNotIn("selected_signature_id", result.to_payload())
        store.read.assert_called_once()
        resolver.assert_awaited_once()

    def test_generated_signature_preserves_ckeditor_font_styles(self):
        """Engine output used by mail adapters retains safe inline px styling."""
        self.db.add(DomainDB(domain_name="example.org", is_active=True))
        template = (
            '<p><span style="font-family: Georgia, serif; font-size: 17px;">'
            '{{ first_name }}</span> '
            '<span style="font-family: Arial, Helvetica, sans-serif; '
            'font-size: 18px;">Support</span></p>'
        )
        signature = self._add_versioned_signature("Email font test", template)
        self.db.commit()
        store = Mock()
        store.read.return_value = template
        service, _, _ = self._service(file_store=store)
        marker_code = hashlib.sha256(b"email font test").hexdigest()[:4]
        result = asyncio.run(
            service.resolve(
                self.db,
                normalize_engine_request("ada@example.org", signature.name, marker_code),
            )
        )
        self.assertIn("Ada", result.html)
        self.assertRegex(result.html, r"font-family:\s*Georgia\s*,\s*serif")
        self.assertRegex(result.html, r"font-family:\s*Arial\s*,\s*Helvetica\s*,\s*sans-serif")
        self.assertRegex(result.html, r"font-size:\s*17px")
        self.assertRegex(result.html, r"font-size:\s*18px")
        self.assertNotIn("<script", result.html.lower())
        store.read.assert_called_once()

    def test_invalid_body_marker_does_not_veto_automatic_policy(self):
        self.db.add(DomainDB(domain_name="example.org", is_active=True))
        self.db.commit()
        service, resolver, store = self._service()

        result = asyncio.run(
            service.resolve(
                self.db,
                normalize_engine_request("ada@example.org", "Sales", "0000"),
            )
        )

        self.assertEqual(result.html, "")
        resolver.assert_awaited_once()
        store.read.assert_not_called()

    def test_invalid_or_foreign_marker_falls_back_to_sender_rule(self):
        domain = DomainDB(domain_name="example.org", is_active=True)
        other = DomainDB(domain_name="another.org", is_active=True)
        self.db.add_all([domain, other])
        self.db.flush()
        target = self._add_versioned_signature("Rule-default", "<p>Default</p>")
        foreign = self._add_versioned_signature("Another-only", "<p>Other</p>")
        self.db.add(SignatureDomainDB(signature_id=foreign.id, domain_id=other.id))
        self.db.add(SignatureRuleDB(
            id=uuid.uuid4().hex, name="Default for example.org",
            priority=30, action_mode="SIGNATURE",
            signature_id=target.id, is_enabled=True,
        ))
        self.db.commit()
        store = Mock()
        store.read.side_effect = lambda name, *_: f"<p>{name}</p>"
        service, resolver, _ = self._service(file_store=store)

        for name, code in (
            ("Rule-default", "0000"),                # wrong checksum
            ("Another-only", hashlib.sha256(b"another-only").hexdigest()[:4]),
            ("Deleted-name", hashlib.sha256(b"deleted-name").hexdigest()[:4]),
            ("Rule-default", ""),                    # incomplete transport headers
        ):
            with self.subTest(name=name, code=code):
                result = asyncio.run(service.resolve(
                    self.db, normalize_engine_request("ada@example.org", name, code)
                ))
                self.assertEqual(result.html, "<p>Rule-default</p>")
                self.assertEqual(result.selected_signature_id, target.id)
                self.assertEqual(result.selection_source, "rule_signature")
        self.assertEqual(resolver.await_count, 4)

        valid = asyncio.run(service.resolve(
            self.db,
            normalize_engine_request(
                "ada@example.org", "Rule-default",
                hashlib.sha256(b"rule-default").hexdigest()[:4],
            ),
        ))
        self.assertEqual(valid.selection_source, "explicit_selector")
        self.assertEqual(valid.selected_signature_id, target.id)

    def test_invalid_marker_cannot_suppress_active_schedule(self):
        domain = DomainDB(domain_name="example.org", is_active=True)
        self.db.add(domain)
        self.db.flush()
        chosen = self._add_versioned_signature("Scheduled", "<p>Scheduled</p>")
        now = datetime.now(timezone.utc)
        self.db.add(SignatureScheduleDB(
            id=uuid.uuid4().hex, name="Active", domain_id=domain.id,
            target_type="SIGNATURE", signature_id=chosen.id,
            starts_at=now - timedelta(minutes=5),
            ends_at=now + timedelta(minutes=5),
            priority=100, is_enabled=True,
        ))
        self.db.commit()
        service, _, store = self._service()
        store.read.return_value = "<p>Scheduled</p>"
        result = asyncio.run(service.resolve(
            self.db, normalize_engine_request("ada@example.org", "Invalid", "0000")
        ))
        self.assertEqual(result.html, "<p>Scheduled</p>")
        self.assertEqual(result.selection_source, "schedule")

    def test_foreign_domain_rule_target_falls_through_to_valid_lower_priority(self):
        domain = DomainDB(domain_name="example.org", is_active=True)
        other = DomainDB(domain_name="another.org", is_active=True)
        self.db.add_all([domain, other])
        self.db.flush()
        foreign = self._add_versioned_signature("Foreign signature", "<p>Other</p>")
        fallback = self._add_versioned_signature("Own fallback", "<p>Fallback</p>")
        self.db.add_all([
            SignatureDomainDB(signature_id=foreign.id, domain_id=other.id),
            SignatureDomainDB(signature_id=fallback.id, domain_id=domain.id),
            SignatureRuleDB(
                id=uuid.uuid4().hex, name="Unscoped high priority",
                priority=100, action_mode="SIGNATURE",
                signature_id=foreign.id, is_enabled=True,
            ),
            SignatureRuleDB(
                id=uuid.uuid4().hex, name="Valid lower priority",
                priority=5, action_mode="SIGNATURE",
                signature_id=fallback.id, is_enabled=True,
            ),
        ])
        self.db.commit()
        store = Mock()
        store.read.side_effect = lambda name, *_: f"<p>{name}</p>"
        service, _, _ = self._service(file_store=store)
        own = asyncio.run(service.resolve(
            self.db, normalize_engine_request("ada@example.org")
        ))
        self.assertEqual(own.selected_signature_id, fallback.id)
        self.assertEqual(own.html, "<p>Own fallback</p>")
        foreign_result = asyncio.run(service.resolve(
            self.db, normalize_engine_request("ada@another.org")
        ))
        self.assertEqual(foreign_result.selected_signature_id, foreign.id)
        self.assertEqual(foreign_result.html, "<p>Foreign signature</p>")

    def test_foreign_or_inactive_group_rule_cannot_hide_default(self):
        domain = DomainDB(domain_name="example.org", is_active=True)
        other = DomainDB(domain_name="other.org", is_active=True)
        self.db.add_all([domain, other])
        self.db.flush()
        fallback = self._add_versioned_signature("Default", "<p>Default</p>")
        member = self._add_versioned_signature("Foreign member", "<p>Foreign</p>")
        group = SignatureGroupDB(
            id=uuid.uuid4().hex, name="Scoped group",
            slug="scoped-group", is_active=True,
        )
        self.db.add_all([
            group,
            SignatureGroupDomainDB(group_id=group.id, domain_id=other.id),
            SignatureGroupMemberDB(
                group_id=group.id, signature_id=member.id,
                weight=1, is_enabled=True,
            ),
            SignatureRuleDB(
                id=uuid.uuid4().hex, name="High foreign group",
                priority=100, action_mode="GROUP",
                group_id=group.id, is_enabled=True,
            ),
            SignatureRuleDB(
                id=uuid.uuid4().hex, name="Global default",
                priority=1, action_mode="SIGNATURE",
                signature_id=fallback.id, is_enabled=True,
            ),
        ])
        self.db.commit()
        store = Mock()
        store.read.return_value = "<p>Default</p>"
        service, _, _ = self._service(file_store=store)
        own = asyncio.run(service.resolve(
            self.db, normalize_engine_request("ada@example.org")
        ))
        self.assertEqual(own.selected_signature_id, fallback.id)
        self.assertEqual(self.db.query(GroupSelectionStateDB).count(), 0)
        group.is_active = False
        self.db.commit()
        other_result = asyncio.run(service.resolve(
            self.db, normalize_engine_request("ada@other.org")
        ))
        self.assertEqual(other_result.selected_signature_id, fallback.id)

    def test_explicit_none_rule_remains_final_after_fallback_hardening(self):
        self.db.add(DomainDB(domain_name="example.org", is_active=True))
        signature = self._add_versioned_signature(
            "Should not be selected", "<p>Hidden by NONE</p>",
        )
        self.db.add_all([
            SignatureRuleDB(
                id=uuid.uuid4().hex, name="Explicit no signature",
                priority=100, action_mode="NONE", is_enabled=True,
            ),
            SignatureRuleDB(
                id=uuid.uuid4().hex, name="Lower default",
                priority=1, action_mode="SIGNATURE",
                signature_id=signature.id, is_enabled=True,
            ),
        ])
        self.db.commit()
        service, resolver, store = self._service()
        outcome = asyncio.run(service.resolve(
            self.db,
            normalize_engine_request("ada@example.org", "Not-real", "0000"),
        ))
        self.assertEqual(outcome.html, "")
        self.assertIsNone(outcome.selected_signature_id)
        resolver.assert_awaited_once()
        store.read.assert_not_called()

    def test_allowed_personal_override_is_rendered_before_automatic_rules(self):
        self.db.add(DomainDB(
            domain_name="example.org",
            is_active=True,
            allow_overrides=True,
        ))
        self.db.add(UserOverrideDB(
            user_email="ada@example.org",
            html_content="<p>Personal {{ first_name }}</p>",
            is_disabled=False,
        ))
        self.db.commit()

        service, resolver, store = self._service()
        result = asyncio.run(
            service.resolve(self.db, normalize_engine_request("ADA@example.org"))
        )

        self.assertEqual(result.html, "<p>Personal Ada</p>")
        resolver.assert_awaited_once()
        store.read.assert_not_called()

    def test_time_window_rule_overrides_personal_override_only_while_active(self):
        domain = DomainDB(domain_name="example.org", is_active=True, allow_overrides=True)
        self.db.add(domain)
        signature = self._add_versioned_signature("Campaign", "<p>Campaign</p>")
        self.db.add(UserOverrideDB(user_email="ada@example.org",
                                   html_content="<p>Personal override</p>", is_disabled=False))
        rule = SignatureRuleDB(id=uuid.uuid4().hex, name="Timed campaign",
                               priority=-100, action_mode="SIGNATURE",
                               signature_id=signature.id, is_enabled=True)
        self.db.add(rule)
        now = datetime.now(timezone.utc)
        window = SignatureRuleConditionDB(rule_id=rule.id, kind="time_window",
                                          key=(now - timedelta(hours=1)).isoformat(),
                                          value=(now + timedelta(hours=1)).isoformat())
        self.db.add(window)
        self.db.commit()

        store = Mock()
        store.read.return_value = "<p>Campaign</p>"
        service, _, _ = self._service(file_store=store)
        active = asyncio.run(service.resolve(self.db, normalize_engine_request("ada@example.org")))
        self.assertEqual(active.html, "<p>Campaign</p>")

        window.key = (now - timedelta(days=3)).isoformat()
        window.value = (now - timedelta(days=2)).isoformat()
        self.db.commit()
        inactive = asyncio.run(service.resolve(self.db, normalize_engine_request("ada@example.org")))
        self.assertEqual(inactive.html, "<p>Personal override</p>")

    def test_active_signature_schedule_overrides_personal_override(self):
        domain = DomainDB(domain_name="example.org", is_active=True, allow_overrides=True)
        self.db.add(domain)
        self.db.flush()
        signature = self._add_versioned_signature(
            "Christmas", "<p>Christmas schedule</p>"
        )
        self.db.add(UserOverrideDB(
            user_email="ada@example.org",
            html_content="<p>Personal override</p>",
            is_disabled=False,
        ))
        now = datetime.now(timezone.utc)
        self.db.add(SignatureScheduleDB(
            id=uuid.uuid4().hex,
            name="Christmas campaign",
            domain_id=domain.id,
            target_type="SIGNATURE",
            signature_id=signature.id,
            starts_at=now - timedelta(hours=1),
            ends_at=now + timedelta(hours=1),
            priority=100,
            is_enabled=True,
        ))
        self.db.commit()

        store = Mock()
        store.read.return_value = "<p>Christmas schedule</p>"
        service, resolver, _ = self._service(file_store=store)
        result = asyncio.run(
            service.resolve(self.db, normalize_engine_request("ada@example.org"))
        )

        self.assertEqual(result.html, "<p>Christmas schedule</p>")
        resolver.assert_awaited_once()
        store.read.assert_called_once()

    def test_expired_schedule_falls_back_to_personal_override(self):
        domain = DomainDB(domain_name="example.org", is_active=True, allow_overrides=True)
        self.db.add(domain)
        self.db.flush()
        signature = self._add_versioned_signature(
            "Expired Christmas", "<p>Expired</p>"
        )
        self.db.add(UserOverrideDB(
            user_email="ada@example.org",
            html_content="<p>Personal override</p>",
            is_disabled=False,
        ))
        now = datetime.now(timezone.utc)
        self.db.add(SignatureScheduleDB(
            id=uuid.uuid4().hex,
            name="Expired campaign",
            domain_id=domain.id,
            target_type="SIGNATURE",
            signature_id=signature.id,
            starts_at=now - timedelta(days=2),
            ends_at=now - timedelta(days=1),
            priority=100,
            is_enabled=True,
        ))
        self.db.commit()

        service, _, store = self._service()
        result = asyncio.run(
            service.resolve(self.db, normalize_engine_request("ada@example.org"))
        )

        self.assertEqual(result.html, "<p>Personal override</p>")
        store.read.assert_not_called()

    def test_active_group_schedule_selects_group_member(self):
        domain = DomainDB(domain_name="example.org", is_active=True)
        self.db.add(domain)
        self.db.flush()
        signature = self._add_versioned_signature(
            "Christmas group member", "<p>Scheduled group</p>"
        )
        group = SignatureGroupDB(
            id=uuid.uuid4().hex,
            name="Christmas",
            slug="christmas",
            is_active=True,
        )
        self.db.add(group)
        self.db.add(SignatureGroupMemberDB(
            group_id=group.id,
            signature_id=signature.id,
            weight=1,
            is_enabled=True,
        ))
        now = datetime.now(timezone.utc)
        self.db.add(SignatureScheduleDB(
            id=uuid.uuid4().hex,
            name="Christmas group campaign",
            domain_id=domain.id,
            target_type="GROUP",
            group_id=group.id,
            starts_at=now - timedelta(minutes=5),
            ends_at=now + timedelta(minutes=5),
            priority=10,
            is_enabled=True,
        ))
        self.db.commit()

        store = Mock()
        store.read.return_value = "<p>Scheduled group</p>"
        service, _, _ = self._service(file_store=store)
        result = asyncio.run(
            service.resolve(self.db, normalize_engine_request("ada@example.org"))
        )

        self.assertEqual(result.html, "<p>Scheduled group</p>")
        state = self.db.query(GroupSelectionStateDB).one()
        self.assertEqual(state.group_id, group.id)
        self.assertEqual(state.last_signature_id, signature.id)

    def test_signature_rule_selects_exact_signature(self):
        self.db.add(DomainDB(domain_name="example.org", is_active=True))
        signature = self._add_versioned_signature(
            "Direct rule target", "<p>Direct rule selected</p>"
        )
        rule = SignatureRuleDB(
            id=uuid.uuid4().hex,
            name="Direct signature rule",
            priority=20,
            action_mode="SIGNATURE",
            signature_id=signature.id,
            is_enabled=True,
        )
        condition = SignatureRuleConditionDB(
            rule_id=rule.id,
            kind="domain_equals",
            key="",
            value="example.org",
        )
        self.db.add_all([rule, condition])
        self.db.commit()

        store = Mock()
        store.read.return_value = "<p>Direct rule selected</p>"
        service, _, _ = self._service(file_store=store)
        result = asyncio.run(
            service.resolve(self.db, normalize_engine_request("ada@example.org"))
        )

        self.assertEqual(result.html, "<p>Direct rule selected</p>")
        store.read.assert_called_once()

    def test_group_rule_selects_signature_and_persists_rotation_state(self):
        domain = DomainDB(domain_name="example.org", is_active=True)
        self.db.add(domain)
        signature = self._add_versioned_signature(
            "Group member", "<p>Group selected</p>"
        )
        group = SignatureGroupDB(
            id=uuid.uuid4().hex,
            name="Sales team",
            slug="sales-team",
            is_active=True,
        )
        rule = SignatureRuleDB(
            id=uuid.uuid4().hex,
            name="Sales group rule",
            priority=10,
            action_mode="GROUP",
            group_id=group.id,
            is_enabled=True,
        )
        member = SignatureGroupMemberDB(
            group_id=group.id,
            signature_id=signature.id,
            weight=1,
            is_enabled=True,
        )
        self.db.add_all([group, rule, member])
        self.db.commit()

        store = Mock()
        store.read.return_value = "<p>Group selected</p>"
        identity = IdentityAttributes(
            principal_id="idp-immutable:ada-1",
            first_name="Ada",
        )
        service, _, _ = self._service(identity, store)
        result = asyncio.run(
            service.resolve(self.db, normalize_engine_request("ada@example.org"))
        )

        self.assertEqual(result.html, "<p>Group selected</p>")
        state = self.db.query(GroupSelectionStateDB).one()
        self.assertEqual(state.principal_id, "idp-immutable:ada-1")
        self.assertEqual(state.last_signature_id, signature.id)

    def test_adapter_can_defer_group_rotation_commit_until_message_is_accepted(self):
        self.db.add(DomainDB(domain_name="example.org", is_active=True))
        signature = self._add_versioned_signature(
            "Deferred group member", "<p>Deferred signature</p>"
        )
        group = SignatureGroupDB(
            id=uuid.uuid4().hex,
            name="Deferred group",
            slug="deferred-group",
            is_active=True,
        )
        rule = SignatureRuleDB(
            id=uuid.uuid4().hex,
            name="Deferred group rule",
            priority=10,
            action_mode="GROUP",
            group_id=group.id,
            is_enabled=True,
        )
        member = SignatureGroupMemberDB(
            group_id=group.id,
            signature_id=signature.id,
            weight=1,
            is_enabled=True,
        )
        self.db.add_all([group, rule, member])
        self.db.commit()

        store = Mock()
        store.read.return_value = "<p>Deferred signature</p>"
        service, _, _ = self._service(file_store=store)
        with patch.object(self.db, "commit", wraps=self.db.commit) as commit:
            result = asyncio.run(
                service.resolve(
                    self.db,
                    normalize_engine_request("ada@example.org"),
                    commit_selection=False,
                )
            )

        self.assertEqual(result.html, "<p>Deferred signature</p>")
        commit.assert_not_called()
        self.assertEqual(self.db.query(GroupSelectionStateDB).count(), 1)
        self.db.rollback()
        self.assertEqual(self.db.query(GroupSelectionStateDB).count(), 0)

    def test_rule_derived_preview_does_not_touch_group_rotation_history(self):
        self.db.add(DomainDB(domain_name="example.org", is_active=True))
        signature = self._add_versioned_signature(
            "Preview group member", "<p>Hello {{ first_name }}</p>"
        )
        group = SignatureGroupDB(
            id=uuid.uuid4().hex, name="Preview group",
            slug="preview-group", is_active=True,
        )
        self.db.add_all([
            group,
            SignatureGroupMemberDB(
                group_id=group.id, signature_id=signature.id,
                weight=1, is_enabled=True,
            ),
            SignatureRuleDB(
                id=uuid.uuid4().hex, name="Preview group rule",
                priority=10, action_mode="GROUP",
                group_id=group.id, is_enabled=True,
            ),
        ])
        self.db.commit()
        store = Mock()
        store.read.return_value = "<p>Hello {{ first_name }}</p>"
        service, _, _ = self._service(file_store=store)

        with patch.object(self.db, "commit", wraps=self.db.commit) as commit:
            preview = asyncio.run(service.resolve(
                self.db, normalize_engine_request("ada@example.org"),
                commit_selection=False, preview_only=True,
            ))

        self.assertEqual(preview.html, "<p>Hello Ada</p>")
        self.assertEqual(preview.template_html, "<p>Hello {{ first_name }}</p>")
        commit.assert_not_called()
        self.assertEqual(self.db.query(GroupSelectionStateDB).count(), 0)

    def test_unsaved_override_draft_preview_uses_same_template_renderer(self):
        self.db.add(DomainDB(domain_name="example.org", is_active=True))
        self.db.commit()
        service, _, _ = self._service()
        preview = asyncio.run(service.resolve(
            self.db, normalize_engine_request("ada@example.org"),
            commit_selection=False, preview_only=True,
            preview_template_html="<p>{{ first_name }} {{ last_name }}</p>",
        ))
        self.assertEqual(preview.html, "<p>Ada Lovelace</p>")
        self.assertEqual(preview.template_html, "<p>{{ first_name }} {{ last_name }}</p>")
        production = asyncio.run(service.resolve(
            self.db, normalize_engine_request("ada@example.org"),
        ))
        self.assertEqual(production.html, "")

    def test_failed_group_render_does_not_commit_rotation_state(self):
        domain = DomainDB(domain_name="example.org", is_active=True)
        self.db.add(domain)
        signature = self._add_versioned_signature(
            "Broken group member", "<p>{% if %}</p>"
        )
        group = SignatureGroupDB(
            id=uuid.uuid4().hex,
            name="Broken group",
            slug="broken-group",
            is_active=True,
        )
        rule = SignatureRuleDB(
            id=uuid.uuid4().hex,
            name="Broken group rule",
            priority=10,
            action_mode="GROUP",
            group_id=group.id,
            is_enabled=True,
        )
        member = SignatureGroupMemberDB(
            group_id=group.id,
            signature_id=signature.id,
            weight=1,
            is_enabled=True,
        )
        self.db.add_all([group, rule, member])
        self.db.commit()

        store = Mock()
        store.read.return_value = "<p>{% if %}</p>"
        identity = IdentityAttributes(
            principal_id="idp-immutable:ada-transaction-test",
            first_name="Ada",
        )
        service, _, _ = self._service(identity, store)
        with self.assertRaises(SignatureEngineError) as raised:
            asyncio.run(
                service.resolve(self.db, normalize_engine_request("ada@example.org"))
            )

        self.assertEqual(raised.exception.code, "INVALID_TEMPLATE")
        self.db.rollback()
        self.assertEqual(self.db.query(GroupSelectionStateDB).count(), 0)

    def test_unavailable_versioned_asset_returns_stable_engine_error(self):
        self.db.add(DomainDB(domain_name="example.org", is_active=True))
        signature = self._add_versioned_signature(
            "Unavailable", "<p>Not available</p>"
        )
        self.db.add(SignatureRuleDB(
            id=uuid.uuid4().hex,
            name="Unavailable signature rule",
            priority=10,
            action_mode="SIGNATURE",
            signature_id=signature.id,
            is_enabled=True,
        ))
        self.db.commit()

        store = Mock()
        store.read.side_effect = SignatureStorageError("private storage detail")
        service, _, _ = self._service(file_store=store)
        with self.assertRaises(SignatureEngineError) as raised:
            asyncio.run(
                service.resolve(
                    self.db,
                    normalize_engine_request("ada@example.org"),
                )
            )

        self.assertEqual(raised.exception.code, "SIGNATURE_ASSET_UNAVAILABLE")
        self.assertEqual(raised.exception.safe_message, "Signature asset unavailable")

    def test_service_module_has_no_http_transport_dependency(self):
        source = (
            Path(__file__).resolve().parents[1] / "core" / "engine_service.py"
        ).read_text(encoding="utf-8")

        self.assertNotRegex(source, r"(?m)^\s*(?:from|import)\s+fastapi")
        self.assertNotIn("HTTPException", source)
        self.assertNotIn("Response", source)
        # Match the standalone HTTP Request symbol, not SignatureEngineRequest.
        self.assertNotRegex(source, r"\bRequest\b")
        self.assertNotIn("os.environ", source)
        self.assertNotIn("os.getenv", source)


if __name__ == "__main__":
    unittest.main()
