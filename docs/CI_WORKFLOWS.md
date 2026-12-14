# CI workflows and manual diagnostics

OpenSigWeave keeps functional and security checks mandatory on `dev`,
`beta` and `main`. CI changes must preserve exact-commit provenance
for the automatic `dev` -> `beta` promotion.

## Required automated checks

| Workflow | Scope |
| --- | --- |
| `tests.yml` | Python regression discovery, Lua 5.1 MIME/CID fixtures, browser and Docker integration, PostgreSQL and SQLite migrations, backups, native HTTPS |
| `security.yml` | Dependencies, secrets, CodeQL, Trivy and built Docker image |
| `postfix-milter-compat.yml` | Real Postfix/Milter compatibility; expensive jobs run on cumulative `beta..dev` changes |
| `backend-benchmark.yml` | Required backend performance gate when cumulative `beta..dev` changes affect backend |
| `rspamd-phase06.yml` | MIME/CID attachment integrity checks on relevant `dev` pushes |
| `promotion-policy.yml`, `auto-promote-beta.yml` | Protect branch progression and require exact-SHA proof |

The removed `rspamd-phase07-preflight.yml` duplicated Python module tests
already included by the complete `unittest discover -s tests` run. The same
suite also covers the former separate Mailcow health, authorization, backup
rules, deployment manager and Release-2 matrix invocations. Early auth and
MIME/SMTP test guards remain deliberately duplicated for rapid diagnostics.
PostgreSQL and SQLite migrations remain separate checks.

## Manual performance measurements

Choose **Actions > workflow > Run workflow** on `dev`:

- `benchmark.yml`: signature engine, quick/stress.
- `web-benchmark.yml`: web interface and API.
- `rspamd-mime-baseline.yml`: synthetic Lua 5.1 MIME baseline.
- `rspamd-signature-perf.yml`: synthetic Lua signature insertion.
- `vue-architecture-spike.yml`: disposable Vue comparison.
- `rspamd-phase06.yml`: also runs virtual and materialized large MIME/CID
  capacity tests on manual dispatch. The integrity job remains automatic.

Synthetic performance measurements do not prove native Rspamd runtime,
Mailcow/SOGo SMTP correctness or final-recipient DKIM validation. Keep
those live release-acceptance tests separate.

**Promotion contract:** Do not rename required job names or paths used by
`scripts/auto_promote_beta.py` or `scripts/verify_promotion.py` without
updating the associated fail-closed checks and regression tests in the same
change. A skipped mandatory job is not a successful promotion gate.

CI maintenance commits can include `[no-beta-promotion]` to prevent automatic
promotion before their own verification.
