# Backend and PostgreSQL performance – dev

## Scope and safeguards

Benchmark target: a **new disposable local PostgreSQL instance only**, with a
local administrator and fake catalog. The scripts reject non-loopback HTTP or
an unmarked/non-PostgreSQL database, and seeding rejects populated databases.
No live LDAP, Authentik, SMTP, Rspamd or production credentials are used.
Concurrent write operations/rotation are covered separately in
`tests/test_postgres_selection_concurrency.py` and the existing engine CI
benchmark; the admin benchmark intentionally uses **read-only** requests.

## Findings from source and existing measurements (1 December 2026)

- Existing [web baseline](WEB_PERFORMANCE_BASELINE.md) recorded P95 of about
  3–8 ms for simple admin GETs on a mostly empty isolated local database;
  it did not include meaningful catalog sizes or high concurrent request load.
- The admin signatures endpoint performed **1 + 2N SQL SELECTs** when listing N
  signatures (one versions count and one domain query per signature).
  The groups endpoint similarly performed **1 + 2N**, and rules **1 + N**.
  These query counts follow directly from the pre-change code and are verified
  by SQL statement-count regression tests after batching, not inferred from WAN timings.
- Batched implementations now require **3, 3 and 2 SQL SELECTs** respectively
  for a nonempty catalog, preserving ordering, exact response field semantics
  and authentication. No schema migration, index, cache or transaction change.
- PostgreSQL session pooling already uses per-worker bounded pool size,
  overflow, timeout, recycle and pre-ping in `database.py`. Total possible
  connections scale roughly as `UVICORN_WORKERS * (DB_POOL_SIZE + DB_MAX_OVERFLOW)`.
  At 1 worker and 5+10 this is 15 application connections; 2 workers allow 30.
  Choose worker counts only after observing memory, connection limits and load.
- The shared engine offloads synchronous ORM/rendering from the ASGI loop for
  PostgreSQL. SQLite intentionally retains its existing special-case behavior.
  Rotation locks a single `(principal_id, group_id)` row and retains the
  transaction boundary; these are correctness requirements, not tuning knobs.
- The `/admin/system` HTML path can perform external profile resolution.
  LDAP provider calls are offloaded and Authentik uses async HTTP. The
  read-root handler also contains synchronous SQL calls. Its actual impact
  under LDAP/Authentik cache hits/misses remains **unmeasured**; no cache
  TTL or authorization shortcuts were introduced.

## Reproduction and results

`.github/workflows/backend-benchmark.yml` runs on `dev` and tests the
same disposable stack sequentially using **1 and 2 Uvicorn workers**.
For both, fresh PostgreSQL/containers are started, migrations applied, and
60 signatures, 120 versions, 40 groups, 40 rules and 80 rule conditions seeded.
The harness sends 80 authenticated read-only requests per endpoint at 1, 8
and 24 outstanding requests and records P50/P95/P99, rates and error counts.
Runner information and raw JSON are uploaded as the
`backend-admin-benchmark` GitHub Actions artifact. HTTP failures fail the job.

Run locally only against a **fresh disposable** Compose deployment with
`BENCHMARK_DISPOSABLE_DB=1` in the container environment. First run
`python scripts/seed_admin_backend_benchmark.py --confirm-disposable`
inside that disposable container. Then run the HTTP harness with the matching
test administrator, for example:

```bash
BENCHMARK_DISPOSABLE_DB=1 \
PERF_ADMIN_EMAIL=admin@example.test \
PERF_ADMIN_PASSWORD='<disposable-local-password>' \
python scripts/benchmark_admin_backend.py --workers 1 \
  --output benchmark-results/backend-workers-1.json
```

This comparison measures worker configurations, **not** pre-change versus
post-change latency: the old empty-catalog web benchmark used a different
fixture. Do not claim a numerical speedup without identical sampling of both
revisions. GitHub-hosted CI CPU variation, single-run tails and browser/WAN
network time remain limitations. The existing engine benchmark includes
rotation concurrency and historical P50/P95/P99, but does not measure
the identity-provider cold path or full mail delivery.

## Evidence needed before further tuning

For live deployment decisions, collect sanitized SQL query plans via
`EXPLAIN (ANALYZE, BUFFERS)`, connection checkout/pool wait statistics,
CPU and memory, PostgreSQL `pg_stat_statements`, and isolated LDAP/Authentik
cache-hit and cache-miss timings. Never export credentials, user attributes,
unredacted SQL bindings or mail content into CI artifacts. Add or change
indexes, caching, worker limits or provider handling **only** after identifying
a reproducible bottleneck and checking authorization and rotation integrity.
