# Web performance baseline (P1, dev only)

**Audit basis:** source at dev commit 4dedc65838347c6f0071be54af748f643f48bb28, 1 December 2026.
This is a measurement-only change. No application behavior, features, deployment architecture, engine benchmarks or release branches were modified. Numerical timings are intentionally **not invented**: use the new CI workflow artifact to populate measured values.

## Reproducible UI measurement

- Existing engine benchmarks remain in scripts/benchmark_engine.py and .github/workflows/benchmark.yml. Their throughput numbers are **not** browser UI performance.
- Dedicated .github/workflows/web-benchmark.yml builds a disposable PostgreSQL volume and local admin, using the existing Compose/Playwright smoke-test architecture. No production SMTP or live identity provider is contacted. Only dev triggers the workflow.
- tests/benchmark_web.cjs: three fresh authenticated Chromium contexts for First Load; three same-context Warm Loads; First Contentful Paint, TTFB, DOMContentLoaded, load and Alpine-ready wall clock; counts of hidden initialized Alpine components and CKEditor editables; eight tab switches (click-to-visible plus 900ms request-observation window); network bytes, HTTP status, ETag, compression and cache control; repeated GET paths; WebSocket open/close; six sequential authenticated read-only GETs per endpoint.
- Output: benchmark-results/web-baseline.json (raw per-sample timings, network summaries and aggregates) plus web-host.txt (runner metadata), uploaded as the web-baseline Action artifact. CI job summary lists selected P50/P95 values.
- No performance threshold is applied before the baseline is repeated on stable hardware. GitHub-hosted CI hardware, CDN response times and real WAN latency vary. Do not equate localhost timings with production user experience.
- Local benchmark guards: BENCHMARK_DISPOSABLE_DB=1, localhost origin, newly created disposable DB, and dummy administrator credentials. Do not point at a real database.

## Audited code paths and hypotheses

| Priority | Observed location | Mechanism / next evidence |
|---|---|---|
| P1 | templates/index.html, all administrator sections | All sections are included in a ~159 kB template with x-show and per-section x-data/x-init. x-show does not delay Alpine initialization. Confirm all initial GET paths and counts in the waterfall. |
| P1 | static/js/portal.js DOMContentLoaded | Personal CKEditor is constructed and /api/my-signature/effective requested even on an initial administrative page. Measure the instance count and associated browser time. |
| P1 | templates/index.html head | CKEditor JS and CSS load unconditionally, with a classic parser-blocking JS tag; additional editor and zoom JS are also unconditional. Measure bytes, blocking time and when they are actually needed. |
| P1 | main.py read_root | Blocking SQLAlchemy ORM calls, branding context and optional awaited identity-provider attribute fetch can delay HTML TTFB. Profile with SQL timing and controlled provider cache-hit/miss fixtures before modifying. |
| P2 | main.py /ws/portal and static/js/portal.js | A single shared socket already replaces broad HTTP polling; subscriptions are tab-aware. Monitor connection count, reconnections and DB status snapshot work before changing. |
| P2 | main.py app.mount StaticFiles and SecurityHeadersMiddleware | No app-level compression middleware is configured. Static cache behavior includes validators, but immutable asset caching is not generally applied. Inspect real headers at both Uvicorn and reverse proxy; authenticated API must remain private/no-store. |
| P2 | branding/logo.png and /branding/logo.png | Bundled PNG in Git is about 1.33 MB; custom logo can be served directly from database. Actual transferred bytes and caching must be measured, not inferred from repository size. |
| P2 | External Alpine.js CDN (jsDelivr) | External DNS, TLS and transfer may delay portal activation. Record browser waterfall; preserve CSP-compatible artifact and SRI. |
| P2 | /api/admin/system-status | Multiple synchronous count() ORM queries per status snapshot. Inspect query counts and timing in a disposable database before considering reductions. |
| P3 | portal.js, portal.css, tailwind.css | Approximately 184 kB JS + 82 kB CSS + 81 kB CSS uncompressed source. Need transfer, parse and Coverage measurements before deciding on splitting/purging. |

## Ordered optimization plan — not part of this audit

1. **P1** Instrument, then initialize administrator Alpine managers on first activation instead of initial hidden-tab x-init; preserve deep links, Back/Forward, live invalidations, and first-run setup behavior.
2. **P1** Initialize personal CKEditor and effective-signature fetch only for the personal view. Preserve editor parity, image support, source fallback and security rules.
3. **P1** Defer or split CKEditor JS/CSS; verify CSP behavior, accessibility and existing Playwright editor tests.
4. **P1/P2** Profile read_root SQL, provider lookups, connection pool waits and HTML templating; address measured blockers, not hypothetical ones.
5. **P2** Confirm compression and cache-control through Caddy/reverse proxy and optimize public static assets with content hashes while keeping authenticated responses no-store/private.
6. **P2** If measured, optimize branding PNG delivery and verify user-upload behavior.
7. **P2/P3** Inspect duplicate GET paths and WebSocket snapshot frequency before removing requests.

## Limitations and evaluation

The benchmark measures a test administrator with no live LDAP/Authentik and only local requests. It does not measure internet TTFB, LCP in real user devices, SMTP throughput, DNS changes, CDN availability in all regions or DB contention under high write load. API timing is a sequential read-only baseline, not a load test. Repeated GETs can be required by permission checks/invalidations, so validate before deleting. Compare before/after only with identical test script revision, sample count, browser, runner, fixture and cache protocol.

**Measurement status:** Engine throughput has published historical results in docs/PERFORMANCE_BENCHMARK.md. The new web UI result becomes valid only after the dedicated CI action successfully runs; check its artifacts and record the commit/run ID in a follow-up baseline update.
