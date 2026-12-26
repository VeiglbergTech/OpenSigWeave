"""Private mail-adapter contract for OpenSigWeave Release 2.

This module describes verified transport facts and the engine/adapter boundary.
It has NO HTTP/SMTP dependencies and is not a public third-party SDK.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
from typing import Iterable

from core.engine_contract import (
    SignatureEngineRequest,
    SignatureEngineResult,
    normalize_engine_request,
)

INTERNAL_CONTRACT_VERSION = 1
SUPPORTED_INTERNAL_VERSIONS = frozenset({INTERNAL_CONTRACT_VERSION})
MAX_PRINCIPAL_BYTES = 256
MAX_HEADER_FROM_BYTES = 512
MAX_CORRELATION_BYTES = 80
MAX_ADAPTER_VERSION_BYTES = 48
_ID_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
_ADAPTER_NAME = re.compile(r"^[a-z][a-z0-9_-]*$")
_AUTH_ID = re.compile(r"^[^\s\x00-\x1f\x7f]+$")


class ContractError(ValueError):
    """Bounded, safe validation error; callers must not log raw client input."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class MessageKind(str, Enum):
    NEW = "new"
    REPLY = "reply"
    FORWARD = "forward"
    SYSTEM = "system"
    BOUNCE = "bounce"
    DSN = "dsn"
    INBOUND = "inbound"


class Capability(str, Enum):
    PLAIN = "text/plain"
    HTML = "text/html"
    REPLY_PLACEMENT = "reply_placement"
    FORWARD_PLACEMENT = "forward_placement"
    CID_IMAGES = "cid_images"


class OutcomeKind(str, Enum):
    NO_SIGNATURE = "no_signature"
    SIGNATURE_SELECTED = "signature_selected"
    UNCHANGED = "unchanged"
    SIGNATURE_APPLIED = "signature_applied"
    TECHNICAL_ERROR = "technical_error"


class FailureClass(str, Enum):
    AUTH = "authentication"
    INPUT = "invalid_input"
    CAPABILITY = "unsupported_capability"
    POLICY = "policy"
    ENGINE = "engine"
    MIME = "mime"
    TRANSPORT = "transport"


def _token(value: object, max_bytes: int, code: str, pattern: re.Pattern[str] = _ID_TOKEN) -> str:
    if (not isinstance(value, str) or not value or
            len(value.encode("utf-8")) > max_bytes or not pattern.fullmatch(value)):
        raise ContractError(code)
    return value


@dataclass(frozen=True)
class AdapterCapabilities:
    """Actual adapter features, not a claim of universal mail-server support."""

    features: frozenset[Capability] = frozenset(
        {Capability.PLAIN, Capability.HTML}
    )

    def __post_init__(self) -> None:
        if (not isinstance(self.features, frozenset)
                or not self.features
                or any(not isinstance(item, Capability) for item in self.features)):
            raise ContractError("INVALID_CAPABILITIES")

    def requires(self, features: Iterable[Capability]) -> None:
        try:
            requested = frozenset(features)
        except (TypeError, ValueError) as exc:
            raise ContractError("INVALID_CAPABILITIES") from exc
        if any(not isinstance(item, Capability) for item in requested):
            raise ContractError("INVALID_CAPABILITIES")
        if not requested.issubset(self.features):
            raise ContractError("UNSUPPORTED_CAPABILITY")


@dataclass(frozen=True)
class AdapterContext:
    """Trusted MTA context; header_from is informational, never authorization."""

    engine_request: SignatureEngineRequest
    authenticated_principal: str
    domain: str
    adapter_name: str
    adapter_version: str
    contract_version: int
    message_kind: MessageKind
    capabilities: AdapterCapabilities
    header_from: str | None = None
    correlation_id: str | None = None

    @property
    def envelope_sender(self) -> str:
        return self.engine_request.sender_email


def prepare_adapter_context(
    envelope_sender: str,
    *,
    authenticated_principal: str,
    adapter_name: str,
    adapter_version: str,
    message_kind: MessageKind = MessageKind.NEW,
    capabilities: AdapterCapabilities | None = None,
    required_features: Iterable[Capability] = (),
    contract_version: int = INTERNAL_CONTRACT_VERSION,
    header_from: str | None = None,
    correlation_id: str | None = None,
    signature_name: str | None = None,
    signature_code: str | None = None,
) -> AdapterContext:
    """Validate a trusted authenticated submission, without deciding SMTP action.

    Non-authenticated systemmail/DSN/inbound integration requires a separate
    reviewed provenance contract. It MUST NOT be inferred from From headers.
    """
    if type(contract_version) is not int or contract_version not in SUPPORTED_INTERNAL_VERSIONS:
        raise ContractError("UNSUPPORTED_CONTRACT_VERSION")
    if not isinstance(message_kind, MessageKind):
        raise ContractError("INVALID_MESSAGE_KIND")
    if message_kind not in (MessageKind.NEW, MessageKind.REPLY, MessageKind.FORWARD):
        raise ContractError("UNSUPPORTED_MESSAGE_KIND")
    _token(authenticated_principal, MAX_PRINCIPAL_BYTES, "INVALID_AUTHENTICATED_PRINCIPAL", _AUTH_ID)
    _token(adapter_name, 48, "INVALID_ADAPTER_NAME", _ADAPTER_NAME)
    _token(adapter_version, MAX_ADAPTER_VERSION_BYTES, "INVALID_ADAPTER_VERSION")
    if header_from is not None and (
        not isinstance(header_from, str)
        or len(header_from.encode("utf-8")) > MAX_HEADER_FROM_BYTES
        or any(ord(char) < 32 or ord(char) == 127 for char in header_from)
    ):
        raise ContractError("INVALID_HEADER_FROM")
    if correlation_id is not None:
        _token(correlation_id, MAX_CORRELATION_BYTES, "INVALID_CORRELATION_ID")
    effective = capabilities if capabilities is not None else AdapterCapabilities()
    if not isinstance(effective, AdapterCapabilities):
        raise ContractError("INVALID_CAPABILITIES")
    effective.requires(required_features)
    if message_kind == MessageKind.REPLY:
        effective.requires((Capability.REPLY_PLACEMENT,))
    if message_kind == MessageKind.FORWARD:
        effective.requires((Capability.FORWARD_PLACEMENT,))
    try:
        engine_request = normalize_engine_request(
            envelope_sender, signature_name, signature_code
        )
    except ValueError as exc:
        raise ContractError("INVALID_ENVELOPE_SENDER_OR_SELECTOR") from exc
    return AdapterContext(
        engine_request=engine_request,
        authenticated_principal=authenticated_principal,
        domain=engine_request.sender_email.rsplit("@", 1)[1],
        adapter_name=adapter_name,
        adapter_version=adapter_version,
        contract_version=contract_version,
        message_kind=message_kind,
        capabilities=effective,
        header_from=header_from,
        correlation_id=correlation_id,
    )


@dataclass(frozen=True)
class AdapterOutcome:
    """Internal state; 'selected' is NOT proof that SMTP mutation succeeded."""

    kind: OutcomeKind
    code: str = ""
    failure_class: FailureClass | None = None
    selected_signature_id: str | None = None
    selection_source: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, OutcomeKind):
            raise ContractError("INVALID_OUTCOME")
        if self.kind == OutcomeKind.TECHNICAL_ERROR:
            _token(self.code, 64, "INVALID_ERROR_CODE")
            if not isinstance(self.failure_class, FailureClass):
                raise ContractError("INVALID_FAILURE_CLASS")
        elif self.kind == OutcomeKind.UNCHANGED:
            _token(self.code, 64, "INVALID_SKIP_REASON")
            if self.failure_class is not None:
                raise ContractError("INVALID_OUTCOME")
        elif self.code or self.failure_class is not None:
            raise ContractError("INVALID_OUTCOME")
        if self.selected_signature_id is not None:
            _token(self.selected_signature_id, 64, "INVALID_SELECTED_SIGNATURE_ID")
            if self.kind not in (OutcomeKind.SIGNATURE_SELECTED, OutcomeKind.SIGNATURE_APPLIED):
                raise ContractError("INVALID_OUTCOME")
        if self.selection_source is not None:
            _token(self.selection_source, 48, "INVALID_SELECTION_SOURCE")
            if self.kind not in (OutcomeKind.SIGNATURE_SELECTED, OutcomeKind.SIGNATURE_APPLIED):
                raise ContractError("INVALID_OUTCOME")

    @classmethod
    def from_engine(cls, result: SignatureEngineResult) -> AdapterOutcome:
        if (not isinstance(result, SignatureEngineResult)
                or not isinstance(result.html, str)
                or not all(isinstance(getattr(result, field), bool) for field in (
                    "inject_on_replies", "trim_whitespace", "strip_device_signatures"
                ))):
            raise ContractError("INVALID_ENGINE_RESULT")
        return cls(
            OutcomeKind.SIGNATURE_SELECTED if result.html else OutcomeKind.NO_SIGNATURE,
            selected_signature_id=result.selected_signature_id if result.html else None,
            selection_source=result.selection_source if result.html else None,
        )

    @classmethod
    def applied(
        cls, result: SignatureEngineResult, *, mutation_verified: bool
    ) -> AdapterOutcome:
        # A selected template is not yet a signed message. The transport must
        # explicitly attest that its MIME/body replacement actually completed.
        selected = cls.from_engine(result)
        if selected.kind != OutcomeKind.SIGNATURE_SELECTED:
            raise ContractError("CANNOT_APPLY_EMPTY_SIGNATURE")
        if mutation_verified is not True:
            raise ContractError("MIME_MUTATION_NOT_CONFIRMED")
        return cls(
            OutcomeKind.SIGNATURE_APPLIED,
            selected_signature_id=selected.selected_signature_id,
            selection_source=selected.selection_source,
        )

    @classmethod
    def unchanged(cls, reason: str) -> AdapterOutcome:
        return cls(OutcomeKind.UNCHANGED, _token(reason, 64, "INVALID_SKIP_REASON"))

    @classmethod
    def technical_error(cls, code: str, category: FailureClass) -> AdapterOutcome:
        if not isinstance(category, FailureClass):
            raise ContractError("INVALID_FAILURE_CLASS")
        return cls(
            OutcomeKind.TECHNICAL_ERROR,
            _token(code, 64, "INVALID_ERROR_CODE"),
            category,
        )
