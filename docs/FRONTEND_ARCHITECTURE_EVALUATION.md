# Frontend architecture decision: Alpine retained; Vue prototype retired

**Decision (14 December 2026):** The standalone Vue 3/TypeScript/Vite
read-only prototype and its optional GitHub Actions benchmark were removed.
OpenSigWeave continues with the existing **Jinja2/Alpine.js CSP frontend and
self-hosted CKEditor 5**. No production API, database or editor migration
was authorized.

## Why Vue was not adopted

The former prototype showed only a small, read-only Signature Catalog.
It omitted login, CSRF-protected modifications, navigation parity, CKEditor,
shared WebSocket state, modals, role management and other essential features.
It did not demonstrate that converting the complete portal would improve
latency, security or maintainability enough to justify migration risk.

Historical disposable Chromium measurements on 1 December 2026:
[original CI experiment](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46721365254),
source commit `7b46aea2ed8627b60519e7c54b66f23c7b4d729b`:

| Measurement | Existing full Alpine portal | Minimal Vue read-only catalog |
| --- | ---: | ---: |
| Cold visible P50 | 293.50 ms | 74.80 ms |
| Cold visible P95 (5 samples) | 370.82 ms | 78.52 ms |
| Browser-reported JS response bodies P50 | 56,370 B | 27,336 B |
| API GET requests P50 | 2 | 2 |

**Not a feature-parity speed comparison:** the full Alpine portal and a
read-only Vue table are different workloads. Small-sample tail latency and
browser response-body sizes are not production WAN measurements.
No full-feature Vue performance or maintenance advantage was established.

## Current development direction

Keep the existing frontend and incrementally extract large JavaScript
controllers, reusable UI components and explicit state contracts. Preserve
server-side RBAC, CSP, CSRF, same-origin sessions, CKEditor compatibility,
browser tests and rollback. This decision does not prevent a future
re-evaluation backed by a feature-complete pilot; it only removes an unused
parallel implementation today.
