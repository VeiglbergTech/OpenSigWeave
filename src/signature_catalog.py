"""Transactional catalog operations for signature metadata and HTML assets."""
import uuid

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from models import (
    DomainDB,
    SignatureDB,
    SignatureDomainDB,
    SignatureVersionDB,
)
from signature_renderer import validate_signature_template
from signature_storage import SignatureFileStore, SignatureStorageError, StoredSignature


class DuplicateSignatureNameError(ValueError):
    """The requested name is already assigned to another signature."""


class SignatureNotFoundError(LookupError):
    pass


class SignatureVersionNotFoundError(LookupError):
    pass



def _lock_catalog_name(session: Session, name: str) -> None:
    """Serialize casefold-equivalent catalog names on the production database.

    The name is a SQL parameter, not interpolated SQL. Advisory locks last only
    for the caller's transaction and prevent concurrent create/rename races
    from bypassing the application-level Unicode casefold uniqueness check.
    """
    if session.get_bind().dialect.name == "postgresql":
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:name, 0))"),
            {"name": "opensigweave:catalog-name:" + name.casefold()},
        )


def _persist_version(
    session: Session,
    store: SignatureFileStore,
    signature_id: str,
    signature_name: str,
    html_content: str,
    created_by: str | None,
    version_number: int,
) -> tuple[SignatureVersionDB, StoredSignature]:
    version_uuid = uuid.uuid4()
    stored = store.write(version_uuid, signature_name, html_content)
    version = SignatureVersionDB(
        id=version_uuid.hex,
        signature_id=signature_id,
        version_number=version_number,
        relative_path=stored.relative_path,
        sha256=stored.sha256,
        size_bytes=stored.size_bytes,
        created_by=created_by,
    )
    session.add(version)
    return version, stored


def create_signature(
    session: Session,
    store: SignatureFileStore,
    *,
    name: str,
    domain_id: int | None = None,
    domain_ids: list[int] | None = None,
    html_content: str,
    is_active: bool = True,
    created_by: str | None = None,
) -> tuple[SignatureDB, SignatureVersionDB]:
    if not name.strip():
        raise ValueError("name must not be empty")
    validate_signature_template(html_content)
    assigned_domain_ids = sorted(set(domain_ids if domain_ids is not None else ([domain_id] if domain_id is not None else [])))
    if assigned_domain_ids and any(session.get(DomainDB, item) is None for item in assigned_domain_ids):
        raise ValueError("One or more domain_ids do not exist")

    _lock_catalog_name(session, name.strip())
    existing_names = session.execute(select(SignatureDB.name)).scalars().all()
    if any(existing.casefold() == name.strip().casefold() for existing in existing_names):
        raise DuplicateSignatureNameError("A signature with this name already exists")

    signature_id = uuid.uuid4().hex
    signature = SignatureDB(
        id=signature_id,
        name=name.strip(),
        domain_id=assigned_domain_ids[0] if len(assigned_domain_ids) == 1 else None,
        scope="DOMAIN" if assigned_domain_ids else "GLOBAL",
        is_active=is_active,
    )

    stored = None
    try:
        store.ensure_name_available(name.strip())
    except SignatureStorageError as exc:
        raise ValueError(str(exc)) from exc
    try:
        session.add(signature)
        session.flush()
        for assigned_domain_id in assigned_domain_ids:
            session.add(SignatureDomainDB(signature_id=signature_id, domain_id=assigned_domain_id))
        version, stored = _persist_version(
            session, store, signature_id, name.strip(), html_content, created_by, 1
        )
        session.commit()
        return signature, version
    except Exception:
        session.rollback()
        if stored is not None:
            try:
                store.delete(name, uuid.UUID(hex=version.id))
            except Exception:
                pass
        raise


def add_signature_version(
    session: Session,
    store: SignatureFileStore,
    signature_id: str,
    html_content: str,
    created_by: str | None = None,
) -> SignatureVersionDB:
    signature = session.execute(
        select(SignatureDB)
        .where(SignatureDB.id == signature_id)
        .with_for_update()
    ).scalar_one_or_none()
    if signature is None:
        raise SignatureNotFoundError(signature_id)
    validate_signature_template(html_content)

    latest_version_number = session.scalar(
        select(func.max(SignatureVersionDB.version_number)).where(
            SignatureVersionDB.signature_id == signature_id
        )
    )
    latest_version = session.execute(
        select(SignatureVersionDB)
        .where(SignatureVersionDB.signature_id == signature_id)
        .order_by(SignatureVersionDB.version_number.desc())
        .limit(1)
    ).scalar_one_or_none()
    version_number = (latest_version_number or 0) + 1
    version_uuid = uuid.uuid4()
    stored = None
    try:
        stored = store.write(version_uuid, signature.name, html_content)
        version = SignatureVersionDB(
            id=version_uuid.hex,
            signature_id=signature_id,
            version_number=version_number,
            relative_path=stored.relative_path,
            sha256=stored.sha256,
            size_bytes=stored.size_bytes,
            created_by=created_by,
        )
        session.add(version)
        session.commit()
        return version
    except Exception:
        session.rollback()
        if stored is not None:
            try:
                store.delete(signature.name, version_uuid)
                if latest_version is not None:
                    store.restore_current(signature.name, uuid.UUID(hex=latest_version.id), latest_version.sha256)
            except Exception:
                pass
        raise


def restore_signature_version(
    session: Session,
    store: SignatureFileStore,
    signature_id: str,
    source_version_id: str,
    created_by: str | None = None,
) -> SignatureVersionDB:
    """Restore an immutable historical snapshot by creating a new latest version."""
    signature = session.get(SignatureDB, signature_id)
    if signature is None:
        raise SignatureNotFoundError(signature_id)

    source_version = session.get(SignatureVersionDB, source_version_id)
    if source_version is None or source_version.signature_id != signature_id:
        raise SignatureVersionNotFoundError(source_version_id)

    latest_version = session.execute(
        select(SignatureVersionDB)
        .where(SignatureVersionDB.signature_id == signature_id)
        .order_by(SignatureVersionDB.version_number.desc())
        .limit(1)
    ).scalar_one_or_none()
    if latest_version is not None and latest_version.id == source_version.id:
        raise ValueError("Selected version is already current")

    html_content = store.read(
        signature.name,
        uuid.UUID(hex=source_version.id),
        source_version.sha256,
    )
    return add_signature_version(
        session,
        store,
        signature_id,
        html_content,
        created_by=created_by,
    )


def update_signature(
    session: Session,
    store: SignatureFileStore,
    signature_id: str,
    *,
    name: str,
    domain_id: int | None = None,
    domain_ids: list[int] | None = None,
    is_active: bool,
    html_content: str | None = None,
    created_by: str | None = None,
) -> SignatureDB:
    """Update metadata and move the on-disk catalog with transaction recovery.

    Lock the signature row to serialize concurrent renames, version creation
    and deletion in PostgreSQL. All operations after moving the directory,
    including metadata and association writes, must be inside the recovery
    scope: database rollback alone does not undo a filesystem rename.
    """
    signature = session.execute(
        select(SignatureDB).where(SignatureDB.id == signature_id).with_for_update()
    ).scalar_one_or_none()
    if signature is None:
        raise SignatureNotFoundError(signature_id)
    if not name.strip():
        raise ValueError("name must not be empty")
    assigned_domain_ids = sorted(set(
        domain_ids if domain_ids is not None
        else ([domain_id] if domain_id is not None else [])
    ))
    if assigned_domain_ids and any(
        session.get(DomainDB, item) is None for item in assigned_domain_ids
    ):
        raise ValueError("One or more domain_ids do not exist")

    latest_version = session.execute(
        select(SignatureVersionDB)
        .where(SignatureVersionDB.signature_id == signature_id)
        .order_by(SignatureVersionDB.version_number.desc())
        .limit(1)
    ).scalar_one_or_none()

    if html_content is not None:
        validate_signature_template(html_content)
    elif bool(is_active) and latest_version is not None:
        current_html = store.read(
            signature.name,
            uuid.UUID(hex=latest_version.id),
            latest_version.sha256,
        )
        validate_signature_template(current_html)

    old_name = signature.name
    new_name = name.strip()
    _lock_catalog_name(session, new_name)
    existing_names = session.execute(
        select(SignatureDB.name).where(SignatureDB.id != signature_id)
    ).scalars().all()
    if any(existing.casefold() == new_name.casefold() for existing in existing_names):
        raise DuplicateSignatureNameError("A signature with this name already exists")

    renamed = old_name != new_name
    moved = False
    new_version_uuid = None
    stored_version = None
    try:
        if renamed:
            store.rename_signature(old_name, new_name)
            moved = True
            versions = session.execute(
                select(SignatureVersionDB).where(
                    SignatureVersionDB.signature_id == signature_id
                )
            ).scalars().all()
            old_prefix = f"signatur/{old_name}/"
            for version in versions:
                if not version.relative_path.startswith(old_prefix):
                    raise SignatureStorageError(
                        "Signature version path is inconsistent with catalog name"
                    )
                version.relative_path = (
                    f"signatur/{new_name}/" + version.relative_path[len(old_prefix):]
                )

        signature.name = new_name
        signature.domain_id = assigned_domain_ids[0] if len(assigned_domain_ids) == 1 else None
        signature.scope = "DOMAIN" if assigned_domain_ids else "GLOBAL"
        session.query(SignatureDomainDB).filter(
            SignatureDomainDB.signature_id == signature_id
        ).delete(synchronize_session=False)
        for assigned_domain_id in assigned_domain_ids:
            session.add(SignatureDomainDB(
                signature_id=signature_id, domain_id=assigned_domain_id
            ))
        signature.is_active = bool(is_active)

        if html_content is not None:
            latest_version_number = session.scalar(
                select(func.max(SignatureVersionDB.version_number)).where(
                    SignatureVersionDB.signature_id == signature_id
                )
            )
            version_number = (latest_version_number or 0) + 1
            new_version_uuid = uuid.uuid4()
            stored_version = store.write(new_version_uuid, new_name, html_content)
            session.add(
                SignatureVersionDB(
                    id=new_version_uuid.hex,
                    signature_id=signature_id,
                    version_number=version_number,
                    relative_path=stored_version.relative_path,
                    sha256=stored_version.sha256,
                    size_bytes=stored_version.size_bytes,
                    created_by=created_by,
                )
            )

        session.commit()
        return signature
    except Exception:
        session.rollback()
        if stored_version is not None and new_version_uuid is not None:
            try:
                store.delete(new_name, new_version_uuid)
                if latest_version is not None:
                    store.restore_current(
                        new_name,
                        uuid.UUID(hex=latest_version.id),
                        latest_version.sha256,
                    )
            except Exception:
                pass
        if moved:
            try:
                store.rename_signature(new_name, old_name)
            except Exception as exc:
                raise SignatureStorageError(
                    "Signature catalog update rolled back; the storage directory "
                    "requires administrator recovery"
                ) from exc
        raise
