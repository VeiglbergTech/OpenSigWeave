# OpenSigWeave CI: seven workflows

The repository deliberately contains **exactly seven** GitHub Actions
workflow files. A regression test in `tests/test_branch_strategy_config.py`
enforces this upper bound. Consolidation must never weaken fail-closed
promotion, security analysis, MIME integrity, or release publication.

| File | Display name | Purpose |
| --- | --- | --- |
| `tests.yml` | CI - Tests and Branch Promotion | Full Python regressions, Rspamd Lua/MIME/CID, migrations, Docker/browser/HTTPS/backup integration; trusted-main branch-promotion PR gate |
| `security.yml` | CI - Security Audits | CodeQL, dependency audit, history secret scanning, Trivy and container vulnerability policy |
| `postfix-milter-compat.yml` | CI - Postfix Milter Compatibility | Required real Postfix/Milter tests when cumulative `beta..dev` change scope demands them |
| `backend-benchmark.yml` | CI - Backend Performance Gate | Exact-SHA mandatory backend benchmark when cumulative `beta..dev` scope demands it |
| `auto-promote-beta.yml` | Release - Verified dev to beta | GitHub App fast-forward promotion after successful exact-SHA checks (unless commit has `[no-beta-promotion]`) |
| `diagnostics.yml` | Diagnostics - Rspamd Integrity and Performance | Automatic Rspamd attachment integrity on relevant dev changes; manual Rspamd capacity/load, engine, web, MIME, signature and Vue experiments |
| `release.yml` | Release - Publish Container and Installer | Tag-triggered protected-main verification/GHCR image publishing; published stable release or main-only dispatch for separately verified installer attachment |

## Diagnostic dispatch

Open **Actions > Diagnostics - Rspamd Integrity and Performance >
Run workflow**. Select the `dev` branch and one `task`:

| Task | Job(s) |
| --- | --- |
| `rspamd-load` | Virtual and materialized 50–100 MiB MIME/CID stress plus integrity check |
| `engine` | Engine throughput/latency; choose `profile=quick` or `profile=stress` |
| `web` | Chromium web and API latency |
| `mime` | Synthetic standalone Lua MIME performance |
| `signature` | Synthetic standalone Lua signature injection |
| `vue` | Disposable Vue UI architecture comparison |

On a matching push to `dev`, **only the integrity job** runs.
Stress tests remain opt-in. Synthetic tests do **not** substitute for
Mailcow/SOGo live SMTP, native Rspamd, CID/attachments or final-recipient
DKIM acceptance.

## Fast dev and beta validation target

The performance target is **approximately five minutes for a dev push** and
**at most 15 minutes end-to-end including the subsequent beta push CI**.
This is a measurement target, not a bypass or job timeout: slow runners or
upstream outages can exceed it and must never trigger automatic promotion.

The `tests.yml` workflow uses independent, concurrent jobs:

- `unit`: full Python discovery, Lua/MIME/CID regression fixtures, schema
  migrations, shell/JavaScript checks and identity tests.
- `browser_e2e`: actual Docker application plus Chromium headless UI tests
  and persisted-branding restart. The browser itself runs on the GitHub-hosted
  runner, not from a large Playwright Docker image.
- `release_backup`: disposable source-image build, simulated installer and
  updater, encrypted backup, isolated restore and retention proofs.
- `native_https`: separate Docker HTTPS deployment test.
- `quality_evidence`: runs only after **all four** jobs pass and emits the
  exact-commit quality artifact. A failed, cancelled or skipped dependency
  cannot produce successful evidence.

This separation does not remove any of the prior test scenarios. The container
test stack, real browser and fresh-restore runs are preserved, but separate
runners can execute concurrently. The Playwright version is pinned and installs
only a headless Chromium shell, with dependencies for the current Ubuntu image.
CI performance should be judged from completed workflow timing data, rather
than assumed from this architecture. The promotion script still requires the
entire successful exact-SHA `tests.yml` workflow and other conditional gates;
it never promotes based on the `unit` job alone.

## Security and promotion invariants

- `tests.yml` and `security.yml` must run on `dev`, `beta` and `main`
  for pushes and pull requests.
- The `promotion-policy` job in `tests.yml` runs only on pull requests
  targeting `main`, uses the protected `main` checkout for
  `scripts.verify_promotion`, and receives read-only contents/actions.
- The automatic beta promotion continues to verify the **unchanged**
  exact-SHA workflow paths `tests.yml`, `security.yml`,
  `postfix-milter-compat.yml`, and `backend-benchmark.yml`.
  Skipped required jobs must never pass the gate.
- `release.yml` separates GHCR tag publishing from installer uploads
  using event-specific job conditions. Image build approval has package-write
  scope only; installer approval has contents-write scope only; each uses
  its own read-only provenance verifier and `ghcr-release` environment.
- The protection rules in GitHub **must** be checked after consolidation.
  If they require the removed workflow identity
  `Release - Branch Promotion Policy`, replace that required check with
  the migrated `Promotion source and CI gate` job in
  `CI - Tests and Branch Promotion` before promoting to main.
- These workflow changes only affect `dev` until reviewed and promoted.
  `[no-beta-promotion]` prevents this migration commit from automatically
  advancing the release branch.

Review required GitHub branch rules before merging the workflow migration.
