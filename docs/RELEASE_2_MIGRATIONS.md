# Release 2 — database integrity, migrations and upgrade proof

> **Release-2 source/CI versus real evidence (Prompt 21, 2026-12-05):** [consolidated verified status and unresolved P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered acceptance matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). Historical alpha observations, unit tests and disposable Docker do **not** certify complete Release-2 Mailcow operation or production use.


**Scope:** Prompt 04; read-only migration preflight and preservation verification.
No production Mailcow / WAL-TEST-01 access, no schema rewrite, and no new
Alembic revision. This is not a two-host restore or a production upgrade.

**Native HTTPS configuration transition:** `APP_WEB_MODE=native`, explicit HTTP/HTTPS ports and the separate persisted TLS volume are created only after a new interactive first-install selection. Existing deployments remain in proxy mode without a port/certificate rewrite. Database migrations must preserve credentials, source revision and already provisioned certificate state; a secure tested migration to native mode is a separate host acceptance task, not implicit in Alembic or `generate_config.sh --migrate`.

## Existing database model retained

OpenSigWeave uses the linear Alembic chain `0001_initial_schema` through
`0023_mail_failure_policy`. PostgreSQL is the supported production database;
SQLite is retained for local/legacy compatibility and unit fixtures, **not**
a PostgreSQL-equivalent concurrency guarantee.

The relational model already provides:

| Invariant | Enforcement |
| --- | --- |
| Domain uniqueness | `domains.domain_name` unique index |
| Signature version uniqueness | `(signature_id, version_number)` constraint and unique `relative_path` |
| Domain-specific reuse | `signature_domains`, composite primary key and FKs |
| Group membership/weight | composite primary key and `weight > 0` check |
| Rotation state | `(principal_id, group_id)` primary key with foreign keys |
| Rule condition ownership | `signature_rule_conditions.rule_id` cascade |
| Schedule time window | `starts_at < ends_at`, single target-type check and deterministic priority |
| Backup destinations and rules | unique names and `backup_rules.location_id` `RESTRICT` |
| Provider deletion | affected domain/provider FKs `SET NULL`, no automatic change to an unrelated domain |

`core/group_selection_repository.py` inserts the rotation-state key with
`ON CONFLICT DO NOTHING`, then locks the sender+group row using
`SELECT .. FOR UPDATE` on PostgreSQL. The caller owns commit/rollback.
An adapter that abandons an uncommitted MIME rewrite must roll back; a preview
must not write rotation state. An additional PostgreSQL integration test
covers rollback then committed no-repeat selection. SQLite test execution
does not prove these PostgreSQL locking semantics.

## Managed update flow (both Git and Git-free release)

The existing updater already uses a single-process exclusive lock, a
persistent permission-0600 journal, pre-update backup policy, old schema
validation, application stop, Alembic upgrade, revision check, healthcheck and
fail-stop recovery guidance. This is **retained**, not replaced.

Prompt 04 adds a narrow `core/migration_integrity.py` scanner with a
read-only container CLI, `scripts/migration_integrity.py`. Between stopping
the old application and migrating the schema, the updater now:

1. Runs `snapshot` on the existing database through the **verified target
   container**, requiring a known single linear Alembic revision and target
   ancestry. Unknown revisions, multiple heads or unstamped databases fail.
2. Checks baseline tables, key foreign-key relationships and signature-version
   metadata. Unsafe relative paths and malformed SHA-256 digests fail.
3. Computes deterministic row counts and SHA-256 fingerprints of intentionally
   stable fields: domains, overrides, catalog IDs/versions/paths, rules, identity
   metadata, schedules, encrypted backup-location references, backup
   config/history, branding, local recovery administrator and system settings.
   Fingerprints never expose database content or credentials in logs.
4. Appends this evidence to the already-existing durable update journal in
   `migration-snapshot` stage, *before* running Alembic.
5. Applies `alembic upgrade head`, verifies actual Alembic head, then runs
   `verify --snapshot-json ...` to prove that all previously present tracked
   records were retained byte-equivalently. Extra newly created migration
   tables are allowed; the preexisting stable rows may not silently change.
6. Only starts the updated app after success. An integrity mismatch keeps the
   journal, blocks a subsequent automatic update and requires operator
   investigation. **Do not revert code against a migrated database.**

### Container startup protection

The Docker entrypoint first runs `scripts/startup_migration.py` read-only.
A truly empty database may be initialized by the usual Alembic startup
command; an existing database already at the exact image's Alembic head may
start normally. Any known older revision, unknown/newer revision, or existing
unstamped application tables fail before `alembic upgrade head` runs.

This closes a bypass where restarting an updated Docker image could
previously run an existing-database migration without the updater's backup,
exclusive lock, integrity snapshot or journal. Explicit upgrades remain
available through the authorized managed updater's one-off migration
container; restoring a legacy unstamped database requires a separate
documented adoption procedure, never automatic destructive initialization.

The journal is not a rollback script. Some schema/data migrations cannot be
reversed by a code checkout. A verified clean backup and a fresh-target restore
are required when a compatible forward repair is not possible. A configured
backup failure remains an explicit separate policy gate; this check does not
pretend an unconfigured backup exists.

The scanner and startup guard are deliberately limited to fixed, known tables/columns and
explicitly verified stable fields. Historical `0014` group conversion adds
members and may remove empty generated compatibility groups; those *newly
created compatibility rows* are not treated as immutable preexisting user
data. It preserves the corresponding domain, signature, rule and version
identities. Materialized `signature_schedules` and signed/hashed signature
file references are included when present.

## What this proves and what it does not

The scanner checks only stored **file references**, their relative-path
safety, SHA-256 metadata shape and row preservation; it does not reopen and
rehash every file in /data/signatures. The latter requires a mounted storage
fixture and will be covered in the isolated application-upgrade/restore drill.
The hash snapshot likewise cannot prove semantic equality of every untracked
column; actual complete backup-and-restore validation is still required.

The selected historical fixtures exercise non-empty `0013` (catalog,
legacy-to-group conversion, identity, override, rule, rotation, schedule,
branding) and `0020` (backup credentials/config/history, local admin,
system setup). They verify both upgrade-to-head and preservation proof.
Additional negative fixtures cover interruption at an intermediate revision,
changed content, missing relations, unsafe storage paths and unknown
revisions. `tests/test_postgres_selection_concurrency.py` verifies actual
PostgreSQL locking and rollback, not only SQLite's behavior.

### CLI (read-only scanner)

A command on an **isolated disposable installation** with application access
disabled may print a snapshot; it must never be treated as evidence of a
successful upgrade:

```bash
python scripts/migration_integrity.py snapshot
```

The managed updater invokes the snapshot and verification commands itself,
passing only bounded, non-secret digest evidence. Never take a snapshot
while unrelated writers may change records, or bypass the source stop /
update journal. Running `alembic upgrade` manually against a live Mailcow
database is not a substitute for the managed flow.

### Regression commands

```bash
python -m unittest discover -s tests -p test_release2_migration_integrity.py -v
python -m unittest discover -s tests -p test_deployment_manager.py -v
# PostgreSQL CI credentials and isolated disposable Postgres required:
python -m unittest discover -s tests -p test_postgres_selection_concurrency.py -v
```

**Release acceptance remains blocked** until the full SHA-specific CI,
realistic non-disposable app-upgrade dry run, complete assets/IDP/backups
and signed Mailcow acceptance/restore tests are finished. This prompt does
not authorize running tests on WAL-TEST-01, manipulating production keys or
closing release-blocking issues.
