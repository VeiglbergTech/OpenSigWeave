# Backend and PostgreSQL performance – dev

> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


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
`python -m scripts.seed_admin_backend_benchmark --confirm-disposable`
inside that disposable container. Then run the HTTP harness with the matching
test administrator, for example:

```bash
BENCHMARK_DISPOSABLE_DB=1 \
PERF_ADMIN_EMAIL=admin@example.test \
PERF_ADMIN_PASSWORD='<disposable-local-password>' \
python -m scripts.benchmark_admin_backend --workers 1 \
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


## Release 2 Prompt 16 – expanded isolated backend load matrix (4 December 2026)

**Baseline evidence:** Before this work, `dev` SHA
`0d2af798b3b77d6db378a7f04984e982b303f546` passed Tests,
Security, Web Benchmark and automated beta promotion. Earlier administration
benchmarks used 60 signatures and one domain, with 1/2 worker comparisons.
These measurements did not establish a production capacity SLA.

The benchmark harness now records a bounded fixture and connection-pool
configuration. The disposable CI workflow creates four **fresh, separate
PostgreSQL volumes**:

| Profile | Workers | Signatures | Domains | Pool + overflow / worker |
| --- | ---: | ---: | ---: | ---: |
| baseline | 1 | 60 | 1 | 5 + 10 |
| baseline | 2 | 60 | 1 | 5 + 10 |
| dense | 1 | 240 | 12 | 3 + 3 |
| dense | 2 | 240 | 12 | 3 + 3 |

The seeded catalog includes two versions per signature and up to 40 groups
and rules. Each variant sends 80 authenticated read-only requests per endpoint
at concurrency 1, 8 and 24, recording P50/P95/P99, throughput and error
counts. An independent sampler captures aggregate PostgreSQL connection,
lock-waiter and I/O-waiter counts, plus Docker CPU/memory snapshots. It does
not collect user contents, SQL parameter bindings or credentials.

The existing isolated Engine benchmark also covers fixed signatures,
rotation across many senders, rotation contention on a single sender and
larger 32 KiB signature templates. The PostgreSQL correctness tests cover
transactional no-repeat rotation, rollback, parallel catalog writes and
version preservation. The API benchmark measures **Engine signature
resolution/rendering**, not completed SMTP injection; physical MIME
insertion, DKIM and attachments require adapter tests and later real Mailcow
acceptance.

**Evidence limits:** The new matrix records separate worker comparisons only
within the same fixture and pool profile. The dense profile changes multiple
variables simultaneously; differences between dense and baseline cannot be
attributed solely to domain count or pool size. Docker snapshots are not
continuous peak measurements. No artificial memory/CPU limit, slow real
LDAP/Authentik provider, cross-host Caddy path or real mail-adapter delivery
is simulated. The highest error-free concurrency observed is only a CI
envelope, **not** a production SLA or proven saturation boundary.

**Future multi-instance prerequisites:** The application requires centralized
PostgreSQL rotation state and shared storage/locking guarantees; backup
snapshot locks must resolve to the same inode across all writers. Independent
Compose stacks with uncoordinated volumes are not supported as a safe
multi-instance configuration. Do not claim horizontal scaling on the basis
of multiple Uvicorn worker results.

**Before this prompt can be declared complete:** Inspect the new SHA-matched
backend CI artifacts for P95/P99, HTTP and network errors, resource snapshots
and any regressions. Confirm correctness tests remain green. Reproduce
hardware/CPU/RAM-bounded capacity tests and performance at representative
external identity-provider latencies before defining a deployment capacity
limit. There is no reason to introduce speculative framework, cache, database
index or worker-default changes absent a measured bottleneck.

### Benchmark harness import fix (4 December 2026)

The first four-profile backend benchmark on commit `7fef235a81ff534d2acb47a752e9594a12d212cc`
failed **before any measured HTTP requests**, with `ModuleNotFoundError: No module
named 'scripts'`. Database fixture seeding completed for both 60-signature/one-domain
and 240-signature/twelve-domain profiles, so that failure did **not** show an
application performance regression. Root cause: GitHub Actions invoked
`python scripts/benchmark_admin_backend.py` as a file, making the direct
`scripts.*` import unresolvable from its script directory.

The benchmark runner and documented manual reproduction now invoke
`python -m scripts.benchmark_admin_backend` from the repository root.
A unit regression test runs the real module's `--help` and verifies the CI
command, without opening a database or sending HTTP requests. This fix does
not change engine queries, production pool defaults or SMTP processing.
The previous benchmark result is **invalid** for a capacity conclusion;
new SHA-matched benchmark artifacts are required.

### Second benchmark failure and strict transport diagnostics (5 December 2026)

CI for `944d4297ff5d0fe086553064b49da8dd8bc914c2` completed all
four fixtures and HTTP stages. Across 7,680 measured read-only requests,
7,679 returned 200; one request to `/api/admin/system-status` in the
240-signature / 12-domain / 2-worker, 24-concurrent profile raised
`RemoteProtocolError`. The stage's result (79/80) **fails the benchmark**.
The original CI log does not include a per-request exception explanation or
running container diagnostics, so there is no evidence for a specific server
exception or a performance capacity limit.

The benchmark-only HTTPX client now expires idle reused connections after
1 second (below Uvicorn's default 5-second keep-alive timeout), mitigating a
possible client/server keep-alive expiry race. This is a plausible transport
cause, **not an established root cause**. We do not retry failed requests,
ignore exceptions, or relax the zero-failure acceptance rule. The harness
records a bounded example of each transport failure and the workflow prints
up to 80 lines of *disposable-container* application logs on failure. Only
a new successful exact-SHA run can validate the adjusted harness; compare
latency with previous runs cautiously because its connection reuse profile
has changed.

The beta CI gate previously depended on Tests, Security and relevant Postfix
checks, permitting a failed backend benchmark SHA to reach beta. It now
requires a successful exact-commit backend benchmark for every dev push
matching that workflow's paths. Missing, running, failed or cancelled required
benchmark checks block beta promotion. Existing automated, fast-forward-only
promotion remains the only writer of beta, with main and WAL-TEST-01 untouched.

## Release-2 support-boundary clarification (Prompt 21)

The passing disposable [backend CI run](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/47520097081) corresponds to the *previous* verified SHA `0f8bc29c928e83355436c8be3e5b8d5e769fc96f`; results from historical failed or cancelled runs must not be merged into a successful benchmark. A single-instance, reproducible load test is not a multi-node capacity claim, production hardware SLA or a real LDAP/Mailcow network benchmark. R2-23 requires explicit quantitative limits, load profile and error metrics for the final candidate.


## Browser-session load regression, 10 December 2026

During the Release 2 OIDC/session integration, the exact-SHA administration
benchmark on `a3dc6719f31c55ceeb71909c86d78c90ca01cff8` failed under
24 concurrent requests. The diagnostic log recorded PostgreSQL SQLAlchemy
QueuePool timeouts (including a six-connection dense-profile pool), HTTP 503,
and client `ReadTimeout` failures. This is a genuine failed benchmark;
the passing functional and security CI did not establish load acceptance.

Investigation identified synchronous SQLAlchemy operations inside async
`BrowserSessionPolicyGuardMiddleware.dispatch`. Under pool exhaustion,
these operations could block the event loop while other requests needed
that same loop to complete and return connections. The guard now uses
`anyio.to_thread.run_sync` for one read of the current browser policy
and server-side revocation record. It still fails closed on SQLAlchemy
errors, does not cache or extend authorization, and retains the existing
per-request policy and expiry checks.

This change is a *diagnosed contention fix*, not evidence of a passing
benchmark until a new full exact-SHA administration benchmark completes
without any HTTP or transport failures. Maintain the existing 1/8/24
concurrency stages, pool profiles, and strict zero-error check.

Beta promotion remains automatic and contingent on complete exact-SHA
Tests and Security checks plus any cumulatively required non-skipped
backend/Postfix jobs; a skipped or failed required job is not acceptable.
No direct beta ref update is authorized.
