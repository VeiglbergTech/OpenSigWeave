"""Private adapter-contract unit, security, negative and bounded fuzz tests."""
from dataclasses import FrozenInstanceError
import random
import string
import unittest

from core.adapter_contract import (
    AdapterCapabilities,
    AdapterOutcome,
    Capability,
    ContractError,
    FailureClass,
    MessageKind,
    OutcomeKind,
    INTERNAL_CONTRACT_VERSION,
    SUPPORTED_INTERNAL_VERSIONS,
    prepare_adapter_context,
)
from core.engine_contract import SignatureEngineResult, normalize_engine_request


def context(**changes):
    kwargs = {
        "authenticated_principal": "user@example.test",
        "adapter_name": "stalwart",
        "adapter_version": "experimental-1",
    }
    kwargs.update(changes)
    return prepare_adapter_context("User+tag@Example.TEST", **kwargs)


def result(html):
    return SignatureEngineResult(html, True, False, True)


class InternalAdapterContractTests(unittest.TestCase):
    def test_existing_wire_payload_is_unchanged(self):
        value = result("<p>Hello</p>")
        self.assertEqual(value.to_payload(), {
            "html": "<p>Hello</p>",
            "inject_on_replies": True,
            "trim_whitespace": False,
            "strip_device_signatures": True,
        })
        self.assertNotIn("outcome", value.to_payload())
        self.assertEqual(
            normalize_engine_request(" User@Example.TEST ").sender_email,
            "user@example.test",
        )

    def test_trusted_sender_is_envelope_not_header(self):
        c = context(header_from="forged@external.test")
        self.assertEqual(c.envelope_sender, "user+tag@example.test")
        self.assertEqual(c.domain, "example.test")
        self.assertEqual(c.authenticated_principal, "user@example.test")
        self.assertEqual(c.header_from, "forged@external.test")
        self.assertFalse(c.engine_request.marker_requested)
        with self.assertRaises(FrozenInstanceError):
            c.domain = "external.test"

    def test_concrete_marker_stays_a_selector_not_authentication(self):
        c = context(signature_name="Sales", signature_code="a1b2")
        self.assertEqual(c.engine_request.signature_name, "Sales")
        self.assertEqual(c.engine_request.signature_code, "a1b2")
        self.assertTrue(c.engine_request.marker_requested)
        self.assertEqual(c.authenticated_principal, "user@example.test")

    def test_internal_version_one_only_and_legacy_payload_kept(self):
        self.assertEqual(INTERNAL_CONTRACT_VERSION, 1)
        self.assertEqual(SUPPORTED_INTERNAL_VERSIONS, frozenset({1}))
        self.assertEqual(context().contract_version, 1)
        for version in (0, 2, -1, "1", True, None, 1.0):
            with self.subTest(version=version):
                with self.assertRaises(ContractError) as raised:
                    context(contract_version=version)
                self.assertEqual(raised.exception.code, "UNSUPPORTED_CONTRACT_VERSION")

    def test_reply_and_forward_capabilities_are_explicit(self):
        features = AdapterCapabilities(frozenset({
            Capability.PLAIN, Capability.HTML, Capability.REPLY_PLACEMENT
        }))
        self.assertEqual(context(capabilities=features, message_kind=MessageKind.REPLY).message_kind,
                         MessageKind.REPLY)
        with self.assertRaises(ContractError) as raised:
            context(capabilities=features, message_kind=MessageKind.FORWARD)
        self.assertEqual(raised.exception.code, "UNSUPPORTED_CAPABILITY")

    def test_explicit_cid_requirement_rejected_unless_supported(self):
        with self.assertRaises(ContractError) as raised:
            context(required_features=(Capability.CID_IMAGES,))
        self.assertEqual(raised.exception.code, "UNSUPPORTED_CAPABILITY")
        cap = AdapterCapabilities(frozenset({Capability.HTML, Capability.CID_IMAGES}))
        self.assertEqual(
            context(capabilities=cap, required_features=(Capability.CID_IMAGES,)).capabilities,
            cap,
        )

    def test_never_infer_system_or_inbound_from_untrusted_from(self):
        for kind in (MessageKind.SYSTEM, MessageKind.DSN, MessageKind.BOUNCE,
                     MessageKind.INBOUND):
            with self.subTest(kind=kind):
                with self.assertRaises(ContractError) as raised:
                    context(message_kind=kind, header_from="alerts@example.test")
                self.assertEqual(raised.exception.code, "UNSUPPORTED_MESSAGE_KIND")
        with self.assertRaises(ContractError):
            context(message_kind="system")

    def test_untrusted_or_missing_principals_are_rejected(self):
        for value in (None, "", " ", "name with spaces", "user\r\nInjected: yes",
                      "a" * 257, 42):
            with self.subTest(principal=repr(value)[:25]):
                with self.assertRaises(ContractError) as raised:
                    context(authenticated_principal=value)
                self.assertEqual(raised.exception.code, "INVALID_AUTHENTICATED_PRINCIPAL")
        self.assertEqual(context(authenticated_principal="uid-123").authenticated_principal, "uid-123")

    def test_header_from_is_display_only_and_bounded(self):
        for value in (22, "a" * 513, "From: victim@example.test\nNew: evil",
                      "x\rmore", "\x00"):
            with self.subTest(value=repr(value)[:30]):
                with self.assertRaises(ContractError) as raised:
                    context(header_from=value)
                self.assertEqual(raised.exception.code, "INVALID_HEADER_FROM")

    def test_correlation_and_adapter_metadata_are_bounded(self):
        self.assertEqual(context(correlation_id="queue-123:retry.2").correlation_id,
                         "queue-123:retry.2")
        for kwargs, expected in (
            ({"correlation_id": "id\r\nX: secret"}, "INVALID_CORRELATION_ID"),
            ({"correlation_id": "x" * 81}, "INVALID_CORRELATION_ID"),
            ({"adapter_name": "Stalwart/../../bad"}, "INVALID_ADAPTER_NAME"),
            ({"adapter_version": "v" * 49}, "INVALID_ADAPTER_VERSION"),
            ({"adapter_version": "v1\nEXTRA"}, "INVALID_ADAPTER_VERSION"),
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ContractError) as raised:
                    context(**kwargs)
                self.assertEqual(raised.exception.code, expected)

    def test_invalid_capability_shapes_are_rejected(self):
        for value in (None, "text/html", [Capability.HTML], frozenset({"text/html"})):
            with self.subTest(value=repr(value)):
                if value is None:
                    # Optional missing capability declaration uses safe default.
                    self.assertIsInstance(context(capabilities=value).capabilities,
                                          AdapterCapabilities)
                else:
                    with self.assertRaises(ContractError):
                        context(capabilities=value)
        with self.assertRaises(ContractError):
            context(required_features=("cid_images",))

    def test_verified_selection_metadata_not_exposed_on_wire(self):
        selected = SignatureEngineResult(
            "<p>Signature</p>", True, True, False,
            selected_signature_id="a" * 32,
            selection_source="rule_signature",
        )
        self.assertNotIn("selected_signature_id", selected.to_payload())
        self.assertNotIn("selection_source", selected.to_payload())
        choice = AdapterOutcome.from_engine(selected)
        self.assertEqual(choice.selected_signature_id, "a" * 32)
        self.assertEqual(choice.selection_source, "rule_signature")
        applied = AdapterOutcome.applied(selected, mutation_verified=True)
        self.assertEqual(applied.kind, OutcomeKind.SIGNATURE_APPLIED)
        self.assertEqual(applied.selected_signature_id, choice.selected_signature_id)
        self.assertEqual(applied.selection_source, choice.selection_source)
        with self.assertRaises(ContractError):
            AdapterOutcome(OutcomeKind.NO_SIGNATURE,
                           selected_signature_id="a" * 32)
        with self.assertRaises(ContractError):
            AdapterOutcome.from_engine(SignatureEngineResult(
                "<p>x</p>", True, True, True,
                selected_signature_id="bad\r\nvalue",
            ))

    def test_selection_not_confused_with_successful_mime_mutation(self):
        self.assertEqual(AdapterOutcome.from_engine(result("")).kind,
                         OutcomeKind.NO_SIGNATURE)
        self.assertEqual(AdapterOutcome.from_engine(result("<p>x</p>")).kind,
                         OutcomeKind.SIGNATURE_SELECTED)
        self.assertEqual(AdapterOutcome.applied(result("<p>x</p>"), mutation_verified=True).kind,
                         OutcomeKind.SIGNATURE_APPLIED)
        with self.assertRaises(ContractError):
            AdapterOutcome.applied(result(""), mutation_verified=True)
        with self.assertRaises(ContractError) as raised:
            AdapterOutcome.applied(result("<p>x</p>"), mutation_verified=False)
        self.assertEqual(raised.exception.code, "MIME_MUTATION_NOT_CONFIRMED")
        self.assertEqual(AdapterOutcome.unchanged("protected_mime").kind,
                         OutcomeKind.UNCHANGED)
        error = AdapterOutcome.technical_error("ENGINE_UNAVAILABLE", FailureClass.ENGINE)
        self.assertEqual(error.kind, OutcomeKind.TECHNICAL_ERROR)
        self.assertEqual(error.failure_class, FailureClass.ENGINE)
        self.assertEqual(error.code, "ENGINE_UNAVAILABLE")
        with self.assertRaises(ContractError):
            AdapterOutcome.technical_error("ENGINE\nsecret", FailureClass.ENGINE)
        with self.assertRaises(ContractError):
            AdapterOutcome.technical_error("FAILURE", "smtp")

    def test_failure_does_not_decide_smtp_behavior(self):
        for kind in FailureClass:
            observed = AdapterOutcome.technical_error("TRANSIENT_FAILURE", kind)
            self.assertFalse(hasattr(observed, "smtp_action"))
            self.assertFalse(hasattr(observed, "http_status"))

    def test_sender_and_selector_malformed_negative_table(self):
        bad = (None, 42, [], "bad", "nobody@", "@example.test",
               "user@example.test\nBcc: other@example.test",
               "local@" + "d" * 300,
               "a" * 65 + "@example.test",
               "user@.example.test", "user@example.test.",
               "user@bad/path", "user@bad?query")
        for value in bad:
            with self.subTest(value=repr(value)[:30]):
                with self.assertRaises(ValueError):
                    normalize_engine_request(value)
        for choice in (42, "a" * 300, "bad\r\nCode: x"):
            with self.subTest(selector=repr(choice)[:30]):
                with self.assertRaises(ValueError):
                    normalize_engine_request("person@example.test", signature_name=choice)

    def test_bounded_deterministic_fuzz_never_accepts_control_injection(self):
        rng = random.Random(20261204)
        alphabet = string.ascii_letters + string.digits + "\r\n\x00\x1f"
        for _ in range(160):
            attack = "".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 120)))
            invalid_sender = "person@" + attack + "\n.example.test"
            with self.assertRaises(ValueError):
                normalize_engine_request(invalid_sender)
            with self.assertRaises(ContractError):
                context(correlation_id=attack + "\r")

    def test_result_type_requires_actual_engine_result(self):
        for candidate in (None, "", {}, ["html"]):
            with self.subTest(candidate=repr(candidate)):
                with self.assertRaises(ContractError):
                    AdapterOutcome.from_engine(candidate)


if __name__ == "__main__":
    unittest.main()
