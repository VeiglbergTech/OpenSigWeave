"""Selection of currently active signature schedules."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import case, or_
from sqlalchemy.orm import Session

from models import SignatureDB, SignatureDomainDB, SignatureScheduleDB
from core.group_selection_repository import get_group_preview_signature


def load_active_schedule(
    session: Session,
    domain_id: int,
    *,
    now: datetime | None = None,
) -> SignatureScheduleDB | None:
    """Return the highest-precedence active schedule for one domain.

    Windows are half-open: starts_at is inclusive and ends_at is exclusive.
    Domain-specific schedules win a tie against all-domain schedules.
    A schedule whose target became inactive, empty or foreign to the current
    domain is skipped rather than becoming an implicit no-signature override.
    """
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("Schedule evaluation time must be timezone-aware")
    current = current.astimezone(timezone.utc)
    ordered = (
        session.query(SignatureScheduleDB)
        .filter(
            SignatureScheduleDB.is_enabled.is_(True),
            SignatureScheduleDB.starts_at <= current,
            SignatureScheduleDB.ends_at > current,
            or_(
                SignatureScheduleDB.domain_id.is_(None),
                SignatureScheduleDB.domain_id == domain_id,
            ),
        )
        .order_by(
            SignatureScheduleDB.priority.desc(),
            case((SignatureScheduleDB.domain_id == domain_id, 0), else_=1),
            SignatureScheduleDB.starts_at.desc(),
            SignatureScheduleDB.id.asc(),
        )
        .all()
    )
    for schedule in ordered:
        if schedule.target_type == "SIGNATURE":
            if not schedule.signature_id:
                continue
            signature = session.get(SignatureDB, schedule.signature_id)
            if signature is None or not signature.is_active:
                continue
            assigned_domains = {
                row.domain_id for row in session.query(SignatureDomainDB).filter(
                    SignatureDomainDB.signature_id == signature.id
                ).all()
            }
            if assigned_domains and domain_id not in assigned_domains:
                continue
        elif schedule.target_type == "GROUP":
            if not schedule.group_id or get_group_preview_signature(
                session, schedule.group_id, domain_id
            ) is None:
                continue
        else:
            continue
        return schedule
    # Inaccessible or deactivated targets must not suppress a valid lower
    # schedule or the sender's normal override/rule policy.
    return None
