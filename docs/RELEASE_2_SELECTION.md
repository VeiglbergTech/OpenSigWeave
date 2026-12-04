# Release 2 — catalog selection, rules, weighted rotation (Prompt 06)

**Scope:** Framework-independent Engine and the native Mailcow Rspamd path.
`dev` implementation, CI evidence is SHA-specific. This document does not
certify real SMTP acceptance or authorize tests on WAL-TEST-01.

## Effective precedence

| Precedence | Decision | Invalid / unavailable case |
| --- | --- | --- |
| 0 | Unknown or inactive domain, or administrator-disabled personal override | No signature; no fallback to bypass administrator policy |
| 1 | Valid explicit signature name and 4-hex SHA-256 prefix marker received via the trusted Engine adapter | Only one active signature assigned to the envelope sender's domain, or one global signature; a missing, ambiguous, inactive, wrong-checksum or foreign-domain marker is ignored and cannot suppress automatic rules |
| 2 | Highest-priority **eligible** active schedule for the current domain | Domain-specific scope breaks ties; a schedule targeting an inactive, deleted or foreign-domain signature or an empty/disabled group is skipped, allowing the next eligible schedule or normal override/rule policy |
| 3 | Enabled personal HTML override when the domain permits it | Standard non-timebound rules do not replace the personal override; an active time-window rule takes precedence when no schedule already applies |
| 4 | Persisted matching rules | Active time windows first, then descending priority and ascending rule ID; all conditions within a rule are AND. If the first target is inactive/deleted or out of domain, try the next eligible rule |
| 5 | Explicit matching `NONE` rule | Intentional no-signature; never silently replaced by a lower rule |
| 6 | Nothing eligible | Empty signature response. The retired stored domain master HTML is **not** an implicit default. Create an explicit catch-all SIGNATURE/GROUP rule to provide a default |

All marker and rule queries operate on the **envelope sender** supplied by
authenticated Submission; the message's `From`, arbitrary HTML comment,
Idempotency header and mode header never establish sender identity. The
four-character checksum is a legacy marker typing/integrity check, **not**
cryptographic authentication or proof of authorization. The Engine API requires
the separate `X-Engine-Key`; Stalwart's experimental hook has its own token
and must enforce SMTP send-as before creating a trusted envelope context.

## Group selection guarantees

- Selection uses enabled group members with **positive integer weights** and
  active signature records, filtered by both optional group-domain and
  signature-domain assignments. Candidate rows are sorted by ID.
- All alternative eligible signatures exclude the last committed selected
  ID. Remaining weights determine a bounded secure random draw; higher
  weight means higher probability, not a deterministic delivery quota.
- A group with exactly **one** eligible signature may repeat. An empty or
  disabled group produces no group member and cannot leak a foreign-domain
  signature.
- PostgreSQL transactionally creates the missing state row using
  `INSERT ... ON CONFLICT DO NOTHING`, locks the
  `(principal_id, group_id)` row with `SELECT FOR UPDATE`, reads current
  eligible members **after** acquiring the lock, and persists the selection
  in the caller's transaction. Unrelated principals do not require a
  catalog-wide exclusive lock.
- `principal_id` is an immutable provider-namespaced identity, not arbitrary
  caller-supplied From/Reply-To or user message headers. Sender-specific
  fallback principals use SHA-256 of the normalized trusted envelope email
  and never become a provider identity.
- Previews choose a stable candidate without creating/changing selection
  history. Failed template processing and in-process MTA-hook MIME failures
  roll back uncommitted rotation state. Stalwart uses deferred
  `commit_selection=False`.
- **Current state scope:** group + identity principal, **not an independent
  state row for each domain when the exact same group/identity is reused**.
  Domain-specific eligibility is always enforced; for fully independent
  cross-domain rotation history configure separate groups per domain.
  Changing this key is a future explicitly migratable database change, not
  an implicit breaking migration in this prompt.

The separate-process Rspamd adapter commits a finished Engine selection
before the mail server finishes rewriting/accepting the message. SMTP retry
after that boundary can therefore consume rotation without final delivery.
**No end-to-end exactly-once or guaranteed post-accept rollback is claimed.**
If stricter semantics become necessary, the adapter/Engine must use an
explicitly authenticated, durable selection receipt and commit protocol.
Do not derive idempotency from forged headers or arbitrary HTML content.
Rspamd's existing best-effort duplicate check now ignores HTML comments
before testing for an already-inserted signature; this is **not** a
cryptographic guarantee against deliberately copied visible content.

## Catalog and historical snapshots

- `signatur/{Name}/signature.html` remains the current editable file.
  Immutable historical files live under `signatur/{Name}/.versions/`.
  The database stores UUIDs, contiguous version numbers, relative paths,
  content SHA-256 and immutable snapshots.
- Renaming locks the signature row to serialize version creation/deletion,
  moves the signature directory, updates historical relative paths using
  a checked **exact prefix** and updates domain assignments. Any error
  after the move, including a DB metadata error or commit failure, rolls
  back SQL and restores the original directory. If restoration itself
  fails, operations raise an explicit storage-recovery error instead of
  claiming success.
- PostgreSQL transaction-level advisory locks on the Unicode-casefolded
  proposed name serialize competing creations and renames. Two concurrent
  `Corporate`/`corporate` creates cannot both pass the name check.
  This safeguard is PostgreSQL-specific, matching the supported production
  database. Existing installations are not silently rebuilt or migrated.
- Deletion stages the entire directory outside the active tree, updates
  references, disables affected groups/rules/schedules and purges the staged
  files after commit. Its existing recovery reconciliation checks database
  state before deciding whether to restore or purge a staged directory.

**Crash caveat:** SQL transaction and POSIX filesystem directory move cannot
be one atomic transaction. This prompt verifies exception rollback, but a
host power loss between rename and SQL commit still requires a documented
storage/database consistency repair or verified restore. No false guarantee
of fully crash-atomic rename is implied. Concurrent multi-instance storage
writers also remain outside the approved single-instance deployment scope.

## Tests and operational checks

```bash
python -m unittest discover -s tests -p test_engine_service.py -v
python -m unittest discover -s tests -p test_group_selection_repository.py -v
python -m unittest discover -s tests -p test_weighted_selector.py -v
python -m unittest discover -s tests -p test_signature_catalog.py -v
python -m unittest discover -s tests -p test_signature_deletion.py -v
python -m unittest discover -s tests -p test_rspamd_contract.py -v
# Real disposable PostgreSQL in CI:
python -m unittest discover -s tests -p test_postgres_selection_concurrency.py -v
# Entire application and adapter regression suite:
python -m unittest discover -s tests -v
```

These tests verify deterministic weights/no-repeat/single-choice, arbitrary
rule ordering and negative predicates, schedule boundaries, identity/override
and marker precedence, out-of-domain and disabled targets, rollback,
concurrent PostgreSQL selection, concurrent name creation/versioning, and
historical reference preservation. Existing Lua syntax and simulated Rspamd
tests complement, but do not replace, authentic Mailcow SMTP testing.

**Remaining release gates:** whole SHA-specific CI and security scans; real
Mailcow Submission policy, DKIM/MIME/SOGo/Thunderbird/Outlook, update/restore
drills and accepted issue #14/#34/#36. No automatic release approval.
