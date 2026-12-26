"""Framework-independent signature selection and rendering service."""

import hashlib
import hmac
import uuid

from jinja2 import TemplateError
from markupsafe import Markup
from sqlalchemy import func
from sqlalchemy.orm import Session

from core.engine_contract import (
    SignatureEngineError,
    SignatureEngineRequest,
    SignatureEngineResult,
)
from core.group_selection_repository import select_and_record_group_signature, get_group_preview_signature
from core.domain_fallbacks import signature_profile_values
from core.rule_repository import load_signature_rules
from core.rules import RuleContext, SignatureRule, evaluate_rules
from core.schedule_repository import load_active_schedule
from models import (
    DomainDB,
    SignatureDB,
    SignatureDomainDB,
    SignatureGroupDB,
    SignatureVersionDB,
    UserOverrideDB,
)
from signature_renderer import (
    prepare_group_placeholders,
    render_signature_template,
    strip_group_placeholders,
)
from signature_sanitizer import sanitize_signature_html
from signature_storage import SignatureStorageError





def _rule_target_eligible(
    db: Session,
    rule: SignatureRule,
    domain_id: int,
    principal_available: bool,
) -> bool:
    """Ignore rules pointing to inactive or foreign-domain targets.

    Unavailable targets must not veto an otherwise valid lower-priority rule.
    Explicit NONE rules remain authoritative and never receive a fallback.
    """
    if rule.action == "SIGNATURE":
        if not rule.signature_id:
            return False
        signature = db.get(SignatureDB, rule.signature_id)
        if signature is None or not signature.is_active:
            return False
        domains = {
            row.domain_id for row in db.query(SignatureDomainDB).filter(
                SignatureDomainDB.signature_id == signature.id
            ).all()
        }
        return not domains or domain_id in domains
    if rule.action == "GROUP":
        return bool(
            rule.group_id and principal_available and
            get_group_preview_signature(db, rule.group_id, domain_id) is not None
        )
    # NONE is an explicit administrative no-signature decision.
    # Unknown stored actions still raise the existing INVALID_STORED_RULE.
    return True


def _authorized_marker_target(
    db: Session,
    domain_id: int,
    signature_name: str | None,
    signature_code: str | None,
) -> SignatureDB | None:
    """Resolve only a valid, unambiguous in-domain selector.

    A user-supplied marker is *never* sender authentication or an opt-out from
    mandatory automatic selection. Invalid, stale and out-of-scope markers are
    ignored so the ordinary schedule/rule policy still applies.
    """
    if not isinstance(signature_name, str) or not isinstance(signature_code, str):
        return None
    marker_name = signature_name.strip()
    marker_code = signature_code.strip().casefold()
    if not marker_name or len(marker_name.encode("utf-8")) > 255 or len(marker_code) != 4:
        return None
    expected = hashlib.sha256(marker_name.casefold().encode("utf-8")).hexdigest()[:4]
    if not hmac.compare_digest(marker_code, expected):
        return None

    # Compare Unicode names with Python casefold to retain existing wire
    # semantics; SQLite lower() cannot express general Unicode casefold.
    eligible = db.query(SignatureDB).filter(
        SignatureDB.is_active.is_(True),
        (
            SignatureDB.id.in_(
                db.query(SignatureDomainDB.signature_id).filter(
                    SignatureDomainDB.domain_id == domain_id
                )
            )
            | ~SignatureDB.id.in_(db.query(SignatureDomainDB.signature_id))
        ),
    ).all()
    matching = [item for item in eligible if item.name.casefold() == marker_name.casefold()]
    if not matching:
        return None
    assigned = {
        row.signature_id
        for row in db.query(SignatureDomainDB).filter(
            SignatureDomainDB.domain_id == domain_id
        ).all()
    }
    exact = [item for item in matching if item.id in assigned]
    # A corrupt duplicate name must fail closed instead of selecting whichever
    # happened to be first in the database.
    candidates = exact if exact else matching
    return candidates[0] if len(candidates) == 1 else None


class SignatureEngineService:
    """Resolve one sender's signature without depending on an HTTP framework.

    The database session is supplied per call. Identity resolution and signature
    storage are injected so transports share the same business logic while tests
    can replace external collaborators.
    """

    def __init__(self, identity_resolver, file_store, provisioning_guard=None):
        self.identity_resolver = identity_resolver
        self.file_store = file_store
        self.provisioning_guard = provisioning_guard

    async def resolve(
        self,
        db: Session,
        request: SignatureEngineRequest,
        *,
        commit_selection: bool = True,
        preview_only: bool = False,
        preview_template_html: str | None = None,
    ) -> SignatureEngineResult:
        normalized_email = request.sender_email
        domain_part = normalized_email.rsplit("@", 1)[-1]
        domain_obj = db.query(DomainDB).filter(
            func.lower(DomainDB.domain_name) == domain_part
        ).first()

        empty_result = SignatureEngineResult(
            html="",
            inject_on_replies=bool(domain_obj and domain_obj.inject_on_replies),
            trim_whitespace=bool(domain_obj.trim_whitespace) if domain_obj else True,
            strip_device_signatures=bool(domain_obj.strip_device_signatures) if domain_obj else False,
        )
        if not domain_obj or not domain_obj.is_active:
            return empty_result

        # Outgoing signatures require an independent explicit provisioning grant.
        # The guard always uses a fresh directory response, never the identity
        # attribute cache. Preview-only operations do not send mail.
        if not preview_only and preview_template_html is None and self.provisioning_guard is not None:
            try:
                provisioned = await self.provisioning_guard(db, normalized_email, domain_obj)
            except Exception as exc:
                if isinstance(exc, SignatureEngineError):
                    raise
                raise SignatureEngineError(
                    "IDENTITY_PROVIDER_UNAVAILABLE",
                    "Signature provisioning identity verification unavailable",
                ) from exc
            if not provisioned:
                if domain_obj.signature_required:
                    raise SignatureEngineError(
                        "PROVISIONING_DENIED", "Signature provisioning is not authorized"
                    )
                return empty_result

        # Unknown senders may rotate if this domain has fallbacks, using a
        # sender-scoped key that is never saved as a provider identity.
        fallback_rotation_principal = (
            'fallback:' + hashlib.sha256(normalized_email.encode('utf-8')).hexdigest()
            if domain_obj.fallback_values else ''
        )

        override = db.query(UserOverrideDB).filter(
            func.lower(UserOverrideDB.user_email) == normalized_email
        ).first()
        if override and override.is_disabled:
            return empty_result

        selected_from_group = False
        selected_signature = None
        selection_source = "none"
        selected_group_id = None
        selected_group_signature = None
        # Never allow an invalid or unauthorized marker/header to suppress
        # an applicable schedule or rule. The sender is always the envelope
        # identity supplied by the already authenticated adapter context.
        marker_signature = (
            _authorized_marker_target(
                db, domain_obj.id, request.signature_name, request.signature_code
            ) if request.marker_requested and preview_template_html is None else None
        )
        marker_requested = marker_signature is not None

        active_schedule = None
        if not marker_requested:
            active_schedule = load_active_schedule(db, domain_obj.id)

        if preview_template_html is not None:
            selection_source = "preview"
            # An authenticated portal draft is rendered with the same identity,
            # fallback, sanitization and group-placeholder pipeline as delivery.
            identity_attributes = await self.identity_resolver(
                db, normalized_email, domain_obj.identity_provider_id
            )
            raw_template = preview_template_html
        elif marker_requested:
            selection_source = "explicit_selector"
            selected_signature = marker_signature
            identity_attributes = await self.identity_resolver(
                db, normalized_email, domain_obj.identity_provider_id
            )
            latest_version = (
                db.query(SignatureVersionDB)
                .filter(SignatureVersionDB.signature_id == selected_signature.id)
                .order_by(SignatureVersionDB.version_number.desc())
                .first()
            )
            if latest_version is None:
                raise SignatureEngineError(
                    "SIGNATURE_VERSION_METADATA_MISSING",
                    "Signature version metadata is missing",
                )
            try:
                raw_template = self.file_store.read(
                    selected_signature.name,
                    uuid.UUID(hex=latest_version.id),
                    latest_version.sha256,
                )
            except (SignatureStorageError, ValueError, TypeError):
                raise SignatureEngineError(
                    "SIGNATURE_ASSET_UNAVAILABLE", "Signature asset unavailable"
                )

        elif active_schedule is not None:
            selection_source = "schedule"
            identity_attributes = await self.identity_resolver(
                db, normalized_email, domain_obj.identity_provider_id
            )
            if active_schedule.target_type == "GROUP":
                if not active_schedule.group_id or not (identity_attributes.principal_id or fallback_rotation_principal):
                    return empty_result
                selected_signature = (
                    get_group_preview_signature(db, active_schedule.group_id, domain_obj.id)
                    if preview_only else select_and_record_group_signature(
                        db,
                        principal_id=identity_attributes.principal_id or fallback_rotation_principal,
                        group_id=active_schedule.group_id,
                        domain_id=domain_obj.id,
                    )
                )
                if selected_signature is None:
                    return empty_result
                selected_group_id = active_schedule.group_id
                selected_group_signature = selected_signature
                selected_from_group = True
            elif active_schedule.target_type == "SIGNATURE":
                if not active_schedule.signature_id:
                    return empty_result
                selected_signature = db.get(SignatureDB, active_schedule.signature_id)
                if selected_signature is None or not selected_signature.is_active:
                    return empty_result
                assigned_domains = {
                    row.domain_id for row in db.query(SignatureDomainDB).filter(
                        SignatureDomainDB.signature_id == selected_signature.id
                    ).all()
                }
                if assigned_domains and domain_obj.id not in assigned_domains:
                    return empty_result
            else:
                return empty_result

            latest_version = (
                db.query(SignatureVersionDB)
                .filter(SignatureVersionDB.signature_id == selected_signature.id)
                .order_by(SignatureVersionDB.version_number.desc())
                .first()
            )
            if latest_version is None:
                raise SignatureEngineError(
                    "SIGNATURE_VERSION_METADATA_MISSING",
                    "Signature version metadata is missing",
                )
            try:
                raw_template = self.file_store.read(
                    selected_signature.name,
                    uuid.UUID(hex=latest_version.id),
                    latest_version.sha256,
                )
            except (SignatureStorageError, ValueError, TypeError):
                raise SignatureEngineError(
                    "SIGNATURE_ASSET_UNAVAILABLE", "Signature asset unavailable"
                )

        else:
            identity_attributes = await self.identity_resolver(
                db, normalized_email, domain_obj.identity_provider_id
            )
            context = RuleContext(
                sender=normalized_email,
                domain=domain_part,
                groups=identity_attributes.groups,
                claims=identity_attributes.claims,
                attributes=identity_attributes.attributes,
            )
            remaining_rules = load_signature_rules(db)
            matched_rule = evaluate_rules(remaining_rules, context)
            while matched_rule is not None and not _rule_target_eligible(
                db, matched_rule, domain_obj.id,
                bool(identity_attributes.principal_id or fallback_rotation_principal),
            ):
                # A higher-priority rule for an inactive/deleted/foreign target
                # is not an implicit NONE rule. Re-evaluate the remaining
                # matching rules in the same documented deterministic order.
                remaining_rules = tuple(
                    rule for rule in remaining_rules if rule.id != matched_rule.id
                )
                matched_rule = evaluate_rules(remaining_rules, context)
            timed_rule_active = bool(
                matched_rule and any(
                    condition.kind == "time_window" for condition in matched_rule.conditions
                )
            )
            # Preserve the old schedule precedence: active time-bound rules
            # override personal HTML, while normal rules do not.
            if override and domain_obj.allow_overrides and not timed_rule_active:
                selection_source = "personal_override"
                raw_template = override.html_content
            elif matched_rule and matched_rule.action == "GROUP":
                selection_source = "rule_group"
                if not matched_rule.group_id or not (identity_attributes.principal_id or fallback_rotation_principal):
                    return empty_result
                selected_signature = (
                    get_group_preview_signature(db, matched_rule.group_id, domain_obj.id)
                    if preview_only else select_and_record_group_signature(
                        db,
                        principal_id=identity_attributes.principal_id or fallback_rotation_principal,
                        group_id=matched_rule.group_id,
                        domain_id=domain_obj.id,
                    )
                )
                if selected_signature is None:
                    return empty_result
                selected_group_id = matched_rule.group_id
                selected_group_signature = selected_signature
                latest_version = (
                    db.query(SignatureVersionDB)
                    .filter(SignatureVersionDB.signature_id == selected_signature.id)
                    .order_by(SignatureVersionDB.version_number.desc())
                    .first()
                )
                if latest_version is None:
                    raise SignatureEngineError(
                        "SIGNATURE_VERSION_METADATA_MISSING",
                        "Signature version metadata is missing",
                    )
                try:
                    raw_template = self.file_store.read(
                        selected_signature.name,
                        uuid.UUID(hex=latest_version.id),
                        latest_version.sha256,
                    )
                    selected_from_group = True
                except (SignatureStorageError, ValueError, TypeError):
                    raise SignatureEngineError(
                        "SIGNATURE_ASSET_UNAVAILABLE", "Signature asset unavailable"
                    )
            elif matched_rule and matched_rule.action == "SIGNATURE":
                selection_source = "rule_signature"
                if not matched_rule.signature_id:
                    return empty_result
                selected_signature = db.get(SignatureDB, matched_rule.signature_id)
                if selected_signature is None or not selected_signature.is_active:
                    return empty_result
                assigned_domains = {
                    row.domain_id
                    for row in db.query(SignatureDomainDB)
                    .filter(SignatureDomainDB.signature_id == selected_signature.id)
                    .all()
                }
                if assigned_domains and domain_obj.id not in assigned_domains:
                    return empty_result
                latest_version = (
                    db.query(SignatureVersionDB)
                    .filter(SignatureVersionDB.signature_id == selected_signature.id)
                    .order_by(SignatureVersionDB.version_number.desc())
                    .first()
                )
                if latest_version is None:
                    raise SignatureEngineError(
                        "SIGNATURE_VERSION_METADATA_MISSING",
                        "Signature version metadata is missing",
                    )
                try:
                    raw_template = self.file_store.read(
                        selected_signature.name,
                        uuid.UUID(hex=latest_version.id),
                        latest_version.sha256,
                    )
                except (SignatureStorageError, ValueError, TypeError):
                    raise SignatureEngineError(
                        "SIGNATURE_ASSET_UNAVAILABLE", "Signature asset unavailable"
                    )
            elif matched_rule and matched_rule.action == "NONE":
                return empty_result
            elif matched_rule:
                raise SignatureEngineError(
                    "INVALID_STORED_RULE",
                    "A stored signature rule has an invalid action",
                )
            else:
                # No matching rule means no signature. Retired domain master templates
                # remain stored for backwards-compatible upgrades but are never selected.
                return empty_result

        if not raw_template:
            return empty_result
        source_template = raw_template

        profile_values = signature_profile_values(
            identity_attributes, normalized_email, domain_part, domain_obj.fallback_values
        )
        try:
            raw_template = sanitize_signature_html(raw_template)
            raw_template, group_slots = prepare_group_placeholders(raw_template)
            group_values = {}
            for slug, template_key in group_slots.items():
                group = db.query(SignatureGroupDB).filter(
                    SignatureGroupDB.slug == slug,
                    SignatureGroupDB.is_active.is_(True),
                ).first()
                selected = None
                if group is not None and (identity_attributes.principal_id or fallback_rotation_principal):
                    if group.id == selected_group_id:
                        selected = selected_group_signature
                    else:
                        selected = (
                            get_group_preview_signature(db, group.id, domain_obj.id)
                            if preview_only else select_and_record_group_signature(
                                db,
                                principal_id=identity_attributes.principal_id or fallback_rotation_principal,
                                group_id=group.id,
                                domain_id=domain_obj.id,
                            )
                        )
                        if selected is not None:
                            selected_from_group = True
                if selected is None:
                    group_values[template_key] = Markup("")
                    continue
                nested_version = (
                    db.query(SignatureVersionDB)
                    .filter(SignatureVersionDB.signature_id == selected.id)
                    .order_by(SignatureVersionDB.version_number.desc())
                    .first()
                )
                if nested_version is None:
                    raise SignatureEngineError(
                        "GROUP_SIGNATURE_VERSION_METADATA_MISSING",
                        "Group signature version metadata is missing",
                    )
                try:
                    nested_html = self.file_store.read(
                        selected.name,
                        uuid.UUID(hex=nested_version.id),
                        nested_version.sha256,
                    )
                    nested_html = sanitize_signature_html(nested_html)
                    # Group nesting is intentionally one level deep to prevent recursive templates.
                    nested_html = strip_group_placeholders(nested_html)
                    rendered_group = render_signature_template(
                        nested_html, profile_values
                    )
                    # The nested fragment is allowlist-sanitized above; profile values remain autoescaped.
                    group_values[template_key] = Markup(rendered_group)  # nosec B704
                except (SignatureStorageError, ValueError, TypeError):
                    raise SignatureEngineError(
                        "GROUP_SIGNATURE_ASSET_UNAVAILABLE",
                        "Group signature asset unavailable",
                    )
            parsed = render_signature_template(
                raw_template, {**profile_values, **group_values}
            )
        except TemplateError:
            raise SignatureEngineError(
                "INVALID_TEMPLATE", "Invalid signature template"
            )

        # Capture provenance before a commit may expire ORM objects, avoiding
        # an unnecessary lazy SQL refresh or database read after rotation commit.
        selected_catalog_id = selected_signature.id if selected_signature is not None else None
        if commit_selection and selected_from_group:
            db.commit()

        return SignatureEngineResult(
            html=parsed,
            inject_on_replies=domain_obj.inject_on_replies,
            trim_whitespace=domain_obj.trim_whitespace,
            strip_device_signatures=domain_obj.strip_device_signatures,
            template_html=source_template,
            selected_signature_id=selected_catalog_id,
            selection_source=selection_source,
        )
