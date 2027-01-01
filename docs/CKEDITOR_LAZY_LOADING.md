# CKEditor asset loading and regression plan (P1)

Working branch: `dev`. No release changes.

## Before (measured in the web performance baseline, 1 December 2026)

The portal head eagerly requested CKEditor JavaScript (2,992,435 B), CKEditor CSS
(271,921 B), and the OpenSigWeave editor adapter (~36 KB), even on the
administrator System page. These are **uncompressed response-body sizes** from
the pre-optimization Chromium CI audit, not WAN transfer or load-duration data.

## After (implementation contract; measure in CI)

- A non-editor navigation or Signatures *list* requests none of these assets.
- Opening a personal, administrator override, or catalog signature visual editor
  starts the same-origin JS and CSS on demand. A shared promise deduplicates
  simultaneous downloads and three independent editor hosts can coexist.
- A success stays cached for the page lifetime; failures and timed-out assets can
  be retried without re-downloading assets that completed successfully.
- Failed visual editing retains an editable raw HTML fallback and offers Retry.
  The original raw source, permissions, inline image restrictions, custom font
  fields, preview sizing and CSP boundaries are unchanged.

Run `node tests/editor_assets_smoke.cjs` to validate loading without a server.
The authenticated `lazy_tab_loading_smoke.cjs` verifies network requests and
multiple editor hosts in Chromium. `tests/benchmark_web.cjs` records cold-load
editor requests, first editor-open duration/bytes, and subsequent editor-open
duration/requests. Run using the existing disposable benchmark stack
(`BENCHMARK_DISPOSABLE_DB=1`) and compare to the prior baseline JSON.

No post-change wall-clock or transferred-byte measurements are claimed until
the isolated browser benchmark completes. Expected cold-load reduction:
three unnecessary editor resource requests (about 3.3 MB uncompressed).
