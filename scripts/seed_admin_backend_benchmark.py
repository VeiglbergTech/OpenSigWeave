#!/usr/bin/env python3
"""Seed ONLY a newly created disposable PostgreSQL backend benchmark database."""
import argparse
import os
import uuid

from database import SessionLocal
from models import (
    DomainDB, IdentityCacheDB, SignatureDB, SignatureDomainDB,
    SignatureGroupDB, SignatureGroupMemberDB, SignatureGroupDomainDB,
    SignatureVersionDB, SignatureRuleDB, SignatureRuleConditionDB,
)


def validate_fixture_shape(signatures: int, domains: int) -> None:
    """Bound database fixture growth before any transaction is opened."""
    if type(signatures) is not int or not 1 <= signatures <= 500:
        raise ValueError("Benchmark signatures must be 1..500")
    if type(domains) is not int or not 1 <= domains <= 60 or domains > signatures:
        raise ValueError("Benchmark domains must be 1..min(60, signatures)")


def seed(signatures: int = 60, domains: int = 1):
    validate_fixture_shape(signatures, domains)
    if os.getenv("BENCHMARK_DISPOSABLE_DB") != "1":
        raise RuntimeError("BENCHMARK_DISPOSABLE_DB=1 is required")
    if not os.getenv("DATABASE_URL", "").startswith("postgresql"):
        raise RuntimeError("A disposable PostgreSQL database is required")
    with SessionLocal.begin() as db:
        if any(db.query(table).first() is not None for table in (
            DomainDB, IdentityCacheDB, SignatureDB, SignatureGroupDB, SignatureRuleDB,
        )):
            raise RuntimeError("Refusing to modify a non-empty database")
        domain_rows = []
        for domain_index in range(domains):
            name = ("bench-admin.example.test" if domain_index == 0 else
                    f"bench-admin-{domain_index}.example.test")
            domain = DomainDB(domain_name=name, is_active=True)
            db.add(domain)
            domain_rows.append(domain)
        db.flush()
        for index in range(signatures):
            domain = domain_rows[index % domains]
            sid = uuid.uuid4().hex
            db.add(SignatureDB(id=sid, name=f"Benchmark signature {index:03d}",
                               domain_id=domain.id, scope="DOMAIN",
                               mode="UNUSED", is_active=True))
            db.flush()  # Parent row must exist before foreign-key children.
            db.add(SignatureDomainDB(signature_id=sid, domain_id=domain.id))
            for number in (1, 2):
                db.add(SignatureVersionDB(
                    id=uuid.uuid4().hex, signature_id=sid, version_number=number,
                    relative_path=f"benchmark/{index}/{number}",
                    sha256="0" * 64, size_bytes=1,
                ))
            if index < 40:
                gid = uuid.uuid4().hex
                db.add(SignatureGroupDB(id=gid, name=f"Benchmark group {index:03d}",
                                        slug=f"bench-group-{index:03d}", is_active=True))
                db.flush()
                db.add(SignatureGroupDomainDB(group_id=gid, domain_id=domain.id))
                db.add(SignatureGroupMemberDB(group_id=gid, signature_id=sid,
                                              weight=index + 1, is_enabled=True))
            if index < 40:
                rid = uuid.uuid4().hex
                db.add(SignatureRuleDB(id=rid, name=f"Benchmark rule {index:03d}",
                                       priority=index, is_enabled=True))
                db.flush()
                for sub in range(2):
                    db.add(SignatureRuleConditionDB(
                        rule_id=rid, kind="sender", key=f"field-{sub}",
                        value=f"benchmark-{index}-{sub}",
                    ))
    print(f"Seeded {signatures} signatures, {signatures * 2} versions, "
          f"{min(40, signatures)} groups, {min(40, signatures)} rules, "
          f"{domains} domains (disposable database).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable", action="store_true", required=True)
    parser.add_argument("--signatures", type=int, default=60)
    parser.add_argument("--domains", type=int, default=1)
    args = parser.parse_args()
    seed(signatures=args.signatures, domains=args.domains)
