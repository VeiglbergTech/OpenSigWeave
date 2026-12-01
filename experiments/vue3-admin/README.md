# Vue 3 isolated Signature Catalog prototype

**Evaluation-only, read-only, \`dev\` only.** Neither the productive Jinja/Alpine portal nor the Docker image/CI deploy includes this app.

A disposable OpenSigWeave FastAPI/PostgreSQL instance must be available at \`http://127.0.0.1:8085\`. Sign in as a *disposable administrator* through that original URL first. Browser cookies are shared between the two loopback ports when the hostname is identical. Never expose Vite on a network interface.

Run \`npm install\`, then \`npm run build\` and \`npm run dev\` in this folder; visit \`http://127.0.0.1:5173\`. Vite proxies ONLY the GET endpoints \`/api/admin/signatures\` and \`/domains/\`. The frontend never writes data. Backend authorization is not altered. Dependency lockfile and security/dependency review are required before considering automated CI for the experiment.

For a reproducible architecture comparison use \`docs/FRONTEND_ARCHITECTURE_EVALUATION.md\` and \`tests/benchmark_vue_spike.cjs\`. Development-server timings cannot be compared as if they were production Vite output. The prototype intentionally omits editor, CRUD, modal, realtime, cross-tab state, login and navigation parity.
