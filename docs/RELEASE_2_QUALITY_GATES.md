# Release 2 — test pyramid, regression and exact-SHA quality gates (Prompt 20)

> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


**Source:** `OpenSigWeave_Release2_Prompts_Gesamt.md`, Prompt 20.
**Release status: NOT APPROVED.** This document describes what is
automated, not authorization to touch Mailcow/WAL-TEST-01, send real mail,
publish a stable release or close #14/#34/#36. The binding coverage index
is [release2_test_coverage.json](release2_test_coverage.json) (schema 1).

## Test pyramid and CI ownership

| Layer | Automated checks / disposable environment | CI ownership |
| --- | --- | --- |
| Fast source and contract | `python -m compileall`, actionlint, configuration/coverage schema, Engine/internal adapter, rules, group rotation, identity and access tests | `tests.yml` |
| Migration/data integrity | PostgreSQL service, Alembic upgrade, SQLite compatibility, isolated selection concurrency, migration snapshots | `tests.yml` |
| Native portal HTTPS | `tests/test_native_https.py`: ports, Docker/proxy isolation, cert SAN/key persistence, redirects; real disposable Docker TLS smoke | `tests.yml` |
| Native Rspamd behavior | Lua 5.1 syntax, domain policy, guard, marker, injection, CID, multipart and MIME fixtures | `tests.yml` |
| Independent fixture interpretation | Python BytesParser on Lua-produced raw MIME, exact attachment/CID, placement and idempotence; corruption/mutation rejection and explicit block of optimized Python validators | `tests.yml` |
| Mailcow host installer/config | Synthetic `postconf` listener policies, protected offline policies and managed installer/rollback states | `tests.yml` (NO real Mailcow daemon) |
| App, browser and database | Disposable PostgreSQL + Docker Compose, /readyz, HTTP authorization, static bundles, Playwright/CKEditor and both themes, restart persistence | `tests.yml` |
| Recovery | Offline migration fixtures, real age-encrypted application backup and **isolated staging extraction** in disposable Docker; wrong key, corruption and existing-target guards | `tests.yml` |
| Security/CI provenance | Bandit, pip-audit, CKEditor npm audit, Gitleaks history, Trivy filesystem and image with unfixed CVEs, SBOM, CodeQL Python/JS and open finding gate | `security.yml`; exact-SHA `dev` push required |
| Conditional adapter compatibility | Real *disposable* standalone Postfix/PyMilter protocol and end-to-end integration when cumulative Postfix source differs from beta; no second Mailcow Milter obligation | `postfix-milter-compat.yml` |
| Bounded performance | One/two Uvicorn workers on disposable PostgreSQL, bounded requests, errors never ignored; Engine and web baselines are advisory | `backend-benchmark.yml` (conditional exact-SHA), `benchmark.yml`, `web-benchmark.yml` |

The CI runs fast schema/syntax and contract checks before expensive
Docker/browser and restore tests. The full Python regression suite runs last,
with **1,106 passing Python regression tests** from the verified pre-documentation SHA `0f8bc29c928e83355436c8be3e5b8d5e769fc96f`. The *current* documentation SHA requires its own CI result; no prior SHA can be reused.

## Machine-readable requirement contract

Each record has a unique `test_id`, requirement, P1/P2 priority, test type,
environment, existing executable test paths, owning CI workflows,
**expected negative result**, and a separately declared `live_remainder`
plus `live_state`. The `automated_outcome` is intentionally
`required_not_certified_by_manifest`. This is a plan plus CI mapping,
**not an automatically self-asserted green test result**. All P1 live
states remain `pending`; experimental integrations are `out_of_scope`
of the native Mailcow acceptance gate.

`python -m scripts.validate_release2_coverage` validates the source
matrix, path existence, mandatory test stages and absence of pre-declared
success. A failed/missing row stops `tests.yml` early, before expensive
Docker tests. After the **full test job's previous steps have succeeded**,
`python -m scripts.validate_release2_coverage --sha "$GITHUB_SHA"
--output "$RUNNER_TEMP/release2-quality-evidence.json"` emits a
JSON manifest with the exact source SHA, SHA-256 of the matrix,
requirement counts and explicit `NOT_TESTED` live status.

This artifact is uploaded only after the test job passes its preceding
steps. It **does not** claim that a separate `security.yml`,
Postfix/Backend conditional job, actual SMTP test or release review passed.
The existing `auto_promote_beta.py` independently verifies the successful
**exact same candidate SHA** for Tests, Security, and any heavy
Postfix/Backend jobs required by the *cumulative* beta-to-dev diff.
A skipped, missing or failed required job is a blocker; incidental
skipped expensive tests for an **unaffected** adapter are not evidence
of its success.

## P1 false-positive regression cases

- SMTP: a `451` response to **MAIL FROM** or **RCPT TO** must be
  `INCONCLUSIVE`, not evidence that OpenSigWeave failed closed at DATA or
  End-of-Message. Only a DATA-stage/EOM temporary failure after an
  authenticated isolated submission qualifies for that narrow test.
  A `250` means acceptance **only**, not injection, final delivery,
  MIME integrity or DKIM.
- MIME: a syntactically valid Lua script alone does not establish a
  correct message. A second parser validates generated output. All
  four fixture verifiers reject Python `-O`, which would otherwise
  disable their Python `assert` statements. Dedicated mutation tests
  replace a real MIME Content-Type field and require verification failure.
- Attachments/CID: compare decoded bytes and Content-ID uniqueness;
  non-empty HTML or a successful HTTP response alone is insufficient.
- Failure-policy: all known authenticated listener configurations
  require effective Rspamd fail-closed settings when policy is enabled;
  **absence of both Rspamd enforcement Lua modules remains a
  documented unsolved fail-closed edge case**. None of these synthetic
  checks proves live Postfix queue behavior.
- Backup/upgrade: bad integrity, bad decryption key, foreign Docker
  volume and insufficient disk space must fail before unsafe mutation;
  target-host upgrade and cold restore remain pending.
- Authentication and security: forged sender/role, invalid LDAP
  certificates, cross-tenant read/write, unsafe remote URL, added
  container privileges, new/highly escalated CVE and stale source SHA
  must fail closed.

## CI instability and evidence hygiene

Uncommitted environment keys are created only in disposable CI
containers; login fixtures use `.test`/`.invalid` identities and no
production credentials or mailboxes. The automatic promotion **never**
fast-forwards `beta` on a failed or incomplete exact-SHA CI set.
No retries, ignored transport errors or relaxed SLA may quietly change
a failed benchmark into a pass. Earlier intermittent backend benchmark
transport behavior motivated bounded HTTP keepalive configuration and
failure-log collection in Prompt 16; the exact cause of that isolated
event was not proven. GitHub workflow `cancel-in-progress` on a
superseded dev SHA means a canceled older run is expected and cannot be
reused as proof of the new SHA. Investigate actual same-SHA failures
rather than broadly retrying everything.

Keep fixture outputs in temporary/disposable paths. Do not copy raw user
emails, server logs, LDAP credentials, live DKIM private keys, authentic
Engine keys or real MIME attachments into CI artifacts. An image scan
against the **local Docker config digest** is not proof of the exact
published GHCR **manifest digest**; #36 remains open.

## Actual live acceptance: pending, not mocked

Real Mailcow installation/update/rollback; all authenticated submission
paths (including SOGo internal listeners), PostgreSQL/Rspamd/Engine
outages and both enforcement modules absent; EOM/noqueue failures;
multi-domain system message eligibility; SOGo/Thunderbird/Outlook
reply/forward raw MIME including CID and attachment SHA-256; independent
recipient-side DKIM verification; identity providers, cold
restore, and release-image attestations **are not certified by any
source-only test suite**. They require a separate approved isolated
acceptance, then the documented human release decision. Separate
IMAP Sent Items issue #33 is not automatically a Release-2 gate.

## Useful read-only/disposable commands

```bash
python -m scripts.validate_release2_coverage
python -m unittest tests.test_release2_quality_matrix -v
python -m unittest tests.test_probe_mailcow_submission -v
python -m unittest tests.test_mime_fixture_harness -v
python -m unittest discover -s tests -v
```

The MIME mutation suite requires Lua 5.1 on CI; without it on a local
workstation those mutation tests report a skip rather than pretending to
have run. The dedicated GitHub CI job **requires Lua** and fails if it
is unexpectedly absent. For final provenance compare exact
`dev` SHA and all required `push` workflow results, their real job
conclusions, the uploaded test-stage quality evidence JSON and the
separate security image scan. Do not confuse an artifact label with
a passed cross-workflow result.


**CI path ownership:** Browser screenshot directories under `test-artifacts/`
may be created from a root-owned disposable Playwright container. The
quality-evidence writer therefore uses `$RUNNER_TEMP` (owned by the GitHub
runner process) for its JSON output and the artifact upload points to
`runner.temp`. This avoids making a valid test suite appear failed by a
false filesystem-permission dependency; the job still fails closed if
it cannot produce a complete evidence file.

**Prompt-21 documentation regression:** `tests/test_release2_documentation.py` requires exactly one R2-01…R2-26 entry, P1 native HTTPS in the schema-1 coverage manifest and clear separation of CI evidence from live/mailserver production claims. This test is automatically discovered by the existing full regression stage and does not mark unexecuted live checks as passed.
