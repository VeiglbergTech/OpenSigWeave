# Web performance baseline (P1, dev only)

**Audit basis:** source at dev commit 4dedc65838347c6f0071be54af748f643f48bb28, 1 December 2026.
This is a measurement-only change. No application behavior, features, deployment architecture, engine benchmarks or release branches were modified. Measured timings below come from the successful isolated CI action; production WAN/IdP measurements remain outstanding.


## Measured web baseline — Chromium CI, 1 December 2026

**Run:** [Web interface performance baseline #46645961144](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46645961144), source commit 4ce24d29ce5b04e94324d92543949ba074be848c. Three independent authenticated Chromium contexts with warm reloads, isolated Docker/PostgreSQL and fake local administrator; successful benchmark with no measured request failures. Raw per-request JSON and runner characteristics are in the GitHub Actions artifact named web-baseline.

| Measure | P50 | P95 |
|---|---:|---:|
| Initial page, to Alpine initialized | 442.62 ms | 606.72 ms |
| Warm reload, to Alpine initialized | 262.06 ms | 270.39 ms |
| First Contentful Paint | 152 ms | 242 ms |
| Admin tab: Domains, click to visible | 67.71 ms | 79.65 ms |
| Admin tab: Signatures | 47.79 ms | 50.06 ms |
| Admin tab: Signature Groups | 48.28 ms | 53.59 ms |
| Admin tab: Rules | 49.07 ms | 50.20 ms |
| Admin tab: Branding | 51.52 ms | 51.71 ms |
| Admin tab: Backup | 52.66 ms | 54.55 ms |
| Admin tab: Identity Providers | 47.01 ms | 58.53 ms |
| Admin tab: System | 50.98 ms | 51.12 ms |
| Initialized but hidden Alpine components (count) | 18 | 18 |
| Initial API requests (count) | 25 | 25 |

Each cold load recorded **43 browser requests (25 API)** and about **11.84 MB of Playwright-reported response bodies**. The warm reload recorded **43 requests (25 API)** and **8.15 MB** of reported bodies. These are browser-observed body sizes, not independently verified bytes transferred over a real WAN. There were no failed requests.

**Repeated cold GET requests per load:** /domains/ (5), /api/admin/signatures (4), /api/admin/signature-groups (3), /api/admin/identity-providers (2), /api/admin/rules (2), /api/admin/schedules (2). All hidden administrator sections are initialized at page startup. After initialization, a typical tab click issues only the session-validation GET; Backup additionally issues three other GETs.

**Primary resource bottleneck:** built-in logo is **1,333,822 bytes**. It appeared in six HTTP 200 responses during first load: /branding/logo.png (3), /branding/logo-dark.png (1), /branding/favicon (2). The favicon fallback returns the same large PNG. Together these make about **8.00 MB** of response bodies. Warm loads remain dominated by the same branding endpoints. CKEditor JavaScript is **2,992,435 bytes**; CKEditor CSS is **271,921 bytes**. Both load on the System page, where one personal CKEditor editable is also initialized unnecessarily.

**Compression and cache:** direct-Uvicorn responses for local CSS, JavaScript and branding did not include Content-Encoding, unlike Brotli-compressed Alpine.js from the external CDN. Browser capture showed no explicit Cache-Control for local /static resources; branding uses no-cache and must-revalidate. Zero 304s observed does not mean browser caching was absent. Measure Caddy and production separately; preserve no-store/private headers on authenticated responses.

**Read-only API latencies**, P50 of six sequential GETs within each of three runs, reported as median across runs:

| Endpoint | P50 ms | P95 ms |
|---|---:|---:|
| /api/my-signature/effective | 4.36 | 5.90 |
| /api/admin/signatures | 3.27 | 3.52 |
| /api/admin/signature-groups | 3.34 | 3.44 |
| /api/admin/rules | 3.42 | 3.47 |
| /api/admin/identity-providers | 3.35 | 3.41 |
| /api/admin/branding | 3.29 | 3.38 |
| /api/admin/system-status | 6.89 | 7.96 |
| /api/admin/backups/history | 3.86 | 3.95 |
| /domains/ | 3.18 | 3.40 |

**Limits:** three localhost samples cannot establish stable tail latency or production load times. No live LDAP/Authentik cache misses, production-size ORM query plans, Caddy/WAN compression or network path, and no per-SQL-query timings were collected. Their investigation remains P1/P2 before server-side changes. This is a reproducible browser/UI baseline, **not** a production SLA.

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
| P1 | branding/logo.png, /branding/logo-dark.png and /branding/favicon | Six 200 responses of the 1.33 MB bundled logo per first load (~8.00 MB total response bodies); the favicon currently falls back to this PNG. Confirm corrected delivery, representation and caching after auditing custom-logo semantics. |
| P2 | External Alpine.js CDN (jsDelivr) | External DNS, TLS and transfer may delay portal activation. Record browser waterfall; preserve CSP-compatible artifact and SRI. |
| P2 | /api/admin/system-status | Multiple synchronous count() ORM queries per status snapshot. Inspect query counts and timing in a disposable database before considering reductions. |
| P3 | portal.js, portal.css, tailwind.css | Approximately 184 kB JS + 82 kB CSS + 81 kB CSS uncompressed source. Need transfer, parse and Coverage measurements before deciding on splitting/purging. |

## Ordered optimization plan — not part of this audit

1. **P1** Stop measured repeated branding downloads; serve a suitable favicon rather than full-size logo fallback, reuse same-URL resources and verify correct validation/caching. Preserve custom branding and security checks.
2. **P1** Instrument, then initialize administrator Alpine managers on first activation instead of initial hidden-tab x-init; preserve deep links, Back/Forward, live invalidations, and first-run setup behavior.
3. **P1** Initialize personal CKEditor and effective-signature fetch only for the personal view. Preserve editor parity, image support, source fallback and security rules.
4. **P1** Defer or split CKEditor JS/CSS; verify CSP behavior, accessibility and existing Playwright editor tests.
5. **P1/P2** Profile read_root SQL, provider lookups, connection pool waits and HTML templating; address measured blockers, not hypothetical ones.
6. **P2** Confirm compression and cache-control through Caddy/reverse proxy and optimize public static assets with content hashes while keeping authenticated responses no-store/private.
7. **P2/P3** Inspect duplicate GET paths and WebSocket snapshot frequency before removing requests.

## Limitations and evaluation

The benchmark measures a test administrator with no live LDAP/Authentik and only local requests. It does not measure internet TTFB, LCP in real user devices, SMTP throughput, DNS changes, CDN availability in all regions or DB contention under high write load. API timing is a sequential read-only baseline, not a load test. Repeated GETs can be required by permission checks/invalidations, so validate before deleting. Compare before/after only with identical test script revision, sample count, browser, runner, fixture and cache protocol.

**Measurement status:** Engine throughput has separate historical results in docs/PERFORMANCE_BENCHMARK.md. The web UI baseline run #46645961144 completed successfully on 4ce24d2; raw JSON and runner metadata are available in its GitHub Actions artifact. Re-run after optimizations under matched conditions.

## Navigation responsiveness change (1 December 2026)

The audited code previously awaited a fresh `GET /api/session/status` in
`setAdminTab`, `openPersonal`, `openAdmin` and the History popstate handler.
This serialized every tab visibility change behind one round trip. The measured
*pre-change* localhost Chromium P50/P95 values above (47–68 ms P50 for admin
sections) include this request, but cannot predict WAN or identity-provider
latency.

The new client-side navigation applies local tab and URL state immediately and
starts validation in the background. A single in-flight check is shared between
navigation, focus/visibility, and API error handling; ordinary checks are
rate-limited to one start per 15 seconds. API 401/403 events force revalidation,
with one trailing recheck allowed when the response races an existing check.
An authoritative session HTTP 401 replaces the page with `/login`; portal-role
revocation (session HTTP 403) reloads through server-side authorization.
Transient transport errors do **not** act as logout. WebSocket connections
remain owned by the page and only subscriptions change across sections.

A new Playwright regression intercepts `/api/session/status` with an **800 ms**
delay and requires an already-initialized tab to become visible in less than
400 ms, while exercising rapid switches, history, socket retention, failed
requests, real session expiry, per-API permission errors, and non-admin roles.
This is a deterministic blocking/nonblocking check, **not** a production
performance sample.

**Measured after-value (navigation implementation `aa757c15`):**
[web benchmark run #46649507488](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46649507488)
completed successfully on 1 December 2026 using the same read-only
`tests/benchmark_web.cjs` methodology (three samples, local disposable
PostgreSQL and Chromium).

| Admin tab | Before P50 ms | After P50 ms | Before P95 ms | After P95 ms |
|---|---:|---:|---:|---:|
| Domains | 67.71 | 66.96 | 79.65 | 75.90 |
| Signatures | 47.79 | 48.45 | 50.06 | 54.79 |
| Signature Groups | 48.28 | 49.24 | 53.59 | 49.38 |
| Rules | 49.07 | 50.39 | 50.20 | 50.90 |
| Branding | 51.52 | 47.58 | 51.71 | 49.36 |
| Backup | 52.66 | 52.38 | 54.55 | 52.76 |
| Identity Providers | 47.01 | 48.03 | 58.53 | 50.40 |
| System | 50.98 | 49.88 | 51.12 | 51.82 |

**Interpretation:** At localhost latencies the difference is within normal
browser/runner noise, and the sample size is too small to claim a significant
speedup. The removed synchronous wait matters most when the session endpoint
is slow or unavailable. The additional 800ms Playwright interception
specifically verifies that scenario; it does not measure real production WAN
performance. New UI metrics do not imply any engine throughput change.

## Verified lazy-tab data loading — 1 December 2026

**Implementation:** [dev commit a4d0a1b](https://github.com/VeiglbergTech/OpenSigWeave/commit/a4d0a1bed7abb2cc2a4be3066585a073d85b6fdf), followed by draft-preservation and isolated-CSP fixes through [4c0a149](https://github.com/VeiglbergTech/OpenSigWeave/commit/4c0a1494d48ed7b09d9283106ce25bcf3291c273). **Verification:** [Chromium web benchmark #46669693112](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46669693112) (successful, 3 samples, source commit `3fcf498`) and [Tests #46669699940](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46669699940) (successful on `4c0a149`). These are isolated localhost measurements rather than production-WAN timings.

Tab data managers now register their fetch methods when Alpine initializes and only issue requests upon first tab activation. Already-mounted sections retain their filters, unsaved forms, rich editors and overlays across navigation. A per-tab 60-second TTL plus WebSocket event-driven dependency invalidation governs refresh; a single in-flight promise prevents repeated refreshes of a tab, and an invalidation during a load is replayed after that load. Unsaved branding drafts are protected from automatic refreshes.

| Metric (Chromium; median of 3 samples) | Before lazy loading | After lazy loading |
|---|---:|---:|
| API requests on first /admin/system load | 25 | **1** |
| First-load portal-ready wall time, P50 | 442.62 ms | **284.88 ms** |
| Warm-load portal-ready wall time, P50 | 262.06 ms | **153.09 ms** |
| Initialized hidden Alpine components | 18 | **18** |

**Important:** Hidden Alpine components still mount, but no longer issue their data-fetch requests while inactive. This phase optimizes network work and preserves component state; it does not yet defer Alpine DOM initialization, CKEditor asset downloads, or other static assets. Do not interpret the lower time as a production latency guarantee.

| Tab | API requests on first visit (P50) | API requests on repeat visit (P50) |
|---|---:|---:|
| Domains | 4 | 0 |
| Signatures | 2 | 0 |
| Signature Groups | 3 | 0 |
| Rules | 5 | 0 |
| Branding | 1 | 0 |
| Backup | 6 | 0 |
| Identity Providers | 1 | 0 |
| System (already active at start) | 0 | 0 |

Counts use the benchmark's per-phase 900 ms observation window and include relevant API requests for each phase. Session checks are subject to their own 15-second coalescing interval. Repeat-visit zeros only hold while the tab cache remains valid and no dependency was invalidated; a stale, expired or explicitly updated tab must refresh. The existing `tests/lazy_tab_loading_smoke.cjs` verifies cold inactive tabs, initial versus warm loads, WebSocket invalidation, repeated-event coalescing, unsaved branding and signature-filter preservation, and personal-editor lazy initialization. The `tests/benchmark_web.cjs` benchmark records first and repeated requests for all eight administrator sections. No production SMTP, IdP or database was changed.

## Current `dev` re-audit checkpoint — 1 December 2026, 20:05 CET

**Audited source:** `236787d3b985f0dcfb9e68084315aafd8f273f1e` (`dev`); this checkpoint consolidates already-existing measured baselines and source-level findings, and **does not claim a new deployment benchmark or production observation**. No application behavior is changed in this audit. Relevant CI work and the isolated Vue experiment have proceeded since the initial baseline; historical results above must not be mistaken for current regressions.

### Last verified dev benchmark results (prior to this checkpoint)

- **Web benchmark:** [successful run 46688415899](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46688415899), source `97aae35760401eca4279bc8971bd6b205b8ac3fa`. Three local Chromium samples, disposable PostgreSQL: cold Alpine-ready **P50 184.53 ms, P95 220.43 ms**; warm **P50 116.53 ms, P95 123.77 ms**; first-contentful-paint **P50 72 ms**. First load **1 API request**; **0** editor asset requests until editor opening. First editor open **P50 220.09 ms**, **317,850 B** reported editor response bodies, **3** requests; repeat open **P50 58.95 ms**, **0** repeated editor asset requests. **18 hidden Alpine components are still mounted**. These measurements do not measure user WAN latency.
- **Tab click-to-visible P50** for Domains 68.14 ms, Signatures 44.50 ms, Groups 49.24 ms, Rules 50.87 ms, Branding 51.88 ms, Backups 47.71 ms, Identity Providers 51.23 ms, System 46.34 ms. These include browser automation overhead. No production network delay is represented.
- **Backend benchmark:** [successful run 46688559088](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46688559088) on `70951e84`, disposable PostgreSQL with 60 signatures, 40 groups, 40 rules. 80 read-only requests per endpoint at concurrency 1/8/24 for one or two Uvicorn workers. No HTTP failures were recorded in the job logs. With **one** worker and **24** concurrent requests, `/api/admin/system-status` **P95 264.68 ms**, `/admin/system` **P95 239.65 ms**, `/api/admin/signatures` **P95 215.68 ms**. At the same concurrency, the **two-worker** run measured P95 208.42 ms, 186.76 ms and 181.86 ms respectively. But at concurrency 1, two-worker readings were ~45–51 ms versus ~4–10 ms for one worker across endpoints, so worker selection is not proven beneficial in every scenario. Inspect HTTP/runner artifacts, timeouts, worker connection behavior and repeat on comparable hardware before changing defaults.

### Newly confirmed P1: inconsistent static-resource revision URLs

At this audited `dev` revision, `templates/index.html`, `templates/login.html` and `templates/setup.html` contain static-resource URLs such as:

```html
/static/js/portal.js?v={{ static_version() }}?v=nonblocking-session-navigation-20261201
/static/css/portal.css?v={{ static_version() }}?v=stacked-dialog-blur-20261129
```

In `main.py` `SecurityHeadersMiddleware`, the immutable-cache condition requires **exactly one query parameter** with `request.query_params.get("v") == static_asset_revision()`. The extra `?v=` is part of the **value** of that one `v` parameter, making it unequal to the 16-character revision. Therefore those URLs are **not eligible for the intended immutable caching** (they fall back to revalidation) even though their content fingerprint is present. The existing `tests/test_static_assets.py` checks only that a fingerprint prefix is present and does not detect an invalid extra suffix. Add a regression test and normalize affected URLs in the subsequent **P1 Asset Optimization** implementation, while verifying deploy-time version invalidation and user-branding freshness. This checkpoint intentionally does **not** make an application fix.

### Prioritized outstanding measurements and boundaries

1. **P1 (runtime):** Verify the current static cache headers and representation at direct Uvicorn and at the actual Caddy TLS endpoints. Compare same-host and separated-host scenarios; inspect `Cache-Control`, `ETag`, `Vary`, `Content-Encoding`, cache reuse and branding-change invalidation. Do not share-cache authenticated HTML, sessions or APIs.
2. **P1 (IdP / database):** Profile slow LDAP / Authentik cache misses and `read_root` synchronous SQL at production-like but non-sensitive fixtures. Record PostgreSQL `EXPLAIN (ANALYZE, BUFFERS)`, connection-pool wait times and request/trace timings without exposing secrets or user data.
3. **P1 (user-perceived):** Capture Chrome DevTools waterfall / real-user or isolated network-throttled tests from the actual deployment, including first and warm load, DNS/TLS/TTFB, LCP, long tasks and tab navigation. Separate client network cost from server time; existing isolated CI runs cannot attribute the user's internet connection.
4. **P2 (lifecycle):** Measure cost of mounting 18 hidden Alpine components; compare against deferring mounts, with navigation, websocket subscriptions, editor preservation and regression tests unchanged.
5. **P2 (evidence quality):** Repeat benchmark with at least 10 matched runs and representative fixture sizes before using P95/P99 as a release or framework-migration gate. The existing three-sample P95/P99 values are descriptive, not statistically robust.

**CI / promotion status at audit time:** Latest source `236787d3` had a successful security scan while the `Tests` workflow was still in progress (its Docker smoke-test step had already failed); this is *not* an all-green verification. Commits marked `[no-beta-promotion]` do not invoke automatic beta promotion. Only `dev` can be edited directly; `beta` remains solely under the existing CI-gated promotion workflow, and `main` is unchanged.

## Release 2 Prompt 15 — noncritical head-script scheduling (4 December 2026)

**Verified starting point:** `dev`/`beta` commit `410420452fda029ea91b2aed793181822b35feeb`,
successful Tests, Security and web benchmark run
[47428397457](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/47428397457).
That disposable three-sample Chromium run measured cold portal-ready P50 **197.26 ms**
(P95 **250.38 ms**), warm P50 **106.68 ms** (P95 **116.27 ms**),
FCP P50 **88 ms** (P95 **124 ms**), first editor opening P50
**214.09 ms** (P95 **217.65 ms**). The first visit made one API
request; no CKEditor assets were fetched until opening the editor.

**Measured issue (from source):** `email-zoom.js` and `editor-assets.js`
were parser-blocking scripts in the document head, despite being noncritical
until a preview or editor is requested. Both are now `defer` scripts, preserving
execution order before the deferred Alpine runtime. `theme.js` deliberately
stays synchronous to prevent a theme flash. The bottom-of-body `portal.js`
still registers Alpine handlers before Alpine runs. No new JS/CSS packages or
external CDNs were introduced. The existing content hash invalidates any
changed static content; authenticated responses remain private and uncached.

**Matched A/B contract:** `tests/benchmark_web.cjs` now measures parser-blocking
versus deferred helper scripts on the **same disposable image, PostgreSQL fixture
and Chromium build**, using separate fresh authenticated contexts and
alternating their execution order. Both arms intercept exactly the same
`/admin/system` HTML; the control removes only these two `defer` attributes.
It records portal-ready, FCP, DOMContentLoaded and parser-blocking head scripts.
The normal benchmark still records cold/warm portal, all tabs, first/repeat
CKEditor open, request counts and API latencies.

**Important:** This is a safe parser-work reduction, **not yet a proven
user-visible speedup**. Inspect the new benchmark artifact and compare A/B
delta, sample noise and errors **before** claiming an improvement. Three
samples provide descriptive P50/P95 values only, not a latency SLO. No
cross-host Caddy or public TLS benchmark is performed in this CI workflow.
The Vue prototype is not feature-equivalent; Alpine remains the maintained
Release-2 frontend. A full migration, backend rewrite or public SPA endpoint
is not authorized by these results.

**Rollback:** Revert the small HTML `defer` change and its associated test/
documentation changes on `dev` if a regression is demonstrated. Backend API
contracts, database and mail flow are unchanged; `beta` remains solely
CI-promoted and `main` unchanged.

### A/B harness correction after first candidate run

The first paired run on commit `4b7ef76bb0e4ad0cc0dec3a4884078879d3547ea`
failed its **new harness assertion**, not the existing application unit tests:
Chromium surfaced the blocked `navigator.serviceWorker` access from an
intentionally isolated preview iframe (sandbox without `allow-same-origin`).
Changing the preview sandbox would weaken a security boundary and is **not**
an option. The corrected harness records occurrences of **that exact browser
message** under `sandboxed_preview_service_worker_errors`, while rejecting
all other page-level JavaScript exceptions. No timing claims are made from the
failed run. This distinction must be maintained in later benchmark reviews.
