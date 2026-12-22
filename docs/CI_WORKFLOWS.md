# OpenSigWeave CI: seven regular workflows and manual screenshots

The repository deliberately contains **seven regular and one manual screenshot** GitHub Actions
workflow files. A regression test in `tests/test_branch_strategy_config.py`
enforces this inventory. Consolidation must never weaken fail-closed
promotion, security analysis, MIME integrity, or release publication.

| File | Display name | Purpose |
| --- | --- | --- |
| `tests.yml` | CI - Tests and Branch Promotion | Full Python regressions, Rspamd Lua/MIME/CID, migrations, Docker/browser/HTTPS/backup integration; trusted-main branch-promotion PR gate |
| `security.yml` | CI - Security Audits | CodeQL, dependency audit, history secret scanning, Trivy and container vulnerability policy |
| `postfix-milter-compat.yml` | CI - Postfix Milter Compatibility | Required real Postfix/Milter tests when cumulative `beta..dev` change scope demands them |
| `backend-benchmark.yml` | CI - Backend Performance Gate | Exact-SHA mandatory backend benchmark when cumulative `beta..dev` scope demands it |
| `auto-promote-beta.yml` | Release - Verified dev to beta | GitHub App fast-forward promotion after successful exact-SHA checks (unless commit has `[no-beta-promotion]`) |
| `diagnostics.yml` | Diagnostics - Rspamd Integrity and Performance | Automatic Rspamd attachment integrity on relevant dev changes; manual Rspamd capacity/load, engine, web, MIME and signature measurements |
| `release.yml` | Release - Publish Container and Installer | Tag-triggered protected-main verification/GHCR image publishing; published stable release or main-only dispatch for separately verified installer attachment |

| `documentation-screenshots.yml` | Documentation - UI Screenshots | Manual-only disposable source build and Chromium captures in light/dark, 1920 × 1080; PNG artifacts retained for 30 days |

## Documentation screenshots

Use Actions → Documentation - UI Screenshots → Run workflow and select the source branch. GitHub requires the workflow to exist on the default branch before manual dispatch is available. The job has no custom job timeout and does not participate in release gates. Only synthetic `.example.test` data is used. Download the SHA-labelled artifact, including the capture manifest. GitHub-hosted runner limits still apply.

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
  updater, encrypted container-native application backup and isolated staging extraction.
- `native_https`: separate Docker HTTPS deployment test.
- `quality_evidence`: runs only after **all four** jobs pass and emits the
  exact-commit quality artifact. A failed, cancelled or skipped dependency
  cannot produce successful evidence.

This separation does not remove any of the prior test scenarios. The container
test stack, real browser and application-profile staging recovery are preserved, but separate
runners can execute concurrently. The Playwright version is pinned and installs
only a headless Chromium shell, with dependencies for the current Ubuntu image.
CI performance should be judged from completed workflow timing data, rather
than assumed from this architecture. The promotion script still requires the
entire successful exact-SHA `tests.yml` workflow and other conditional gates;
it never promotes based on the `unit` job alone.

The existing `tests.yml` jobs for Python/host regression, Chromium/container integration, encrypted recovery and native HTTPS now run as native AMD64/ARM64 matrix legs without adding another workflow. The `quality_evidence` job remains dependent on **all** legs completing successfully. Host-side Ubuntu package installation remains a test-runner concern, not a Linux distribution dependency of the application image. The existing Trivy action is pinned to scanner v0.77.0 while vulnerability databases remain checked online at scan time. Browser packaging availability on ARM64 and the final two-architecture release manifest are still gated by actual CI outcomes; no success is claimed before final exact-SHA runs.

**Draft Tumbleweed migration extension:** `security.yml` now builds the application on native AMD64 and ARM64 GitHub runners and records source commit, local image configuration digest, RPM package/source inventory, full Trivy report and CycloneDX SBOM per architecture. The original host-side Debian/Ubuntu `apt` steps in `tests.yml` must stay: they configure the test runner and are not OSW image dependencies. The RPM security gate must fail if platform detection, scanner package coverage, or the Kerberos advisory is unresolved. A multi-arch security build is not equivalent to a published multi-arch manifest or a real upgrade test; neither is yet accepted. Keep both the original fixable-CVE gate and other security jobs active.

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
  using event-specific job conditions. Native `amd64` and `arm64` builds are scanned and pushed per architecture, verified against exact manifest and multi-architecture index digests before updating the moving channel alias atomically, and installer approval remains scoped to contents-write only; each uses its own read-only provenance verifier and `ghcr-release` environment. See [SECURITY_RELEASE_TRAIN.md](SECURITY_RELEASE_TRAIN.md).
- `security.yml` runs every 30 minutes (`*/30 * * * *`) and includes the `tumbleweed-security-watch` job to detect upstream Tumbleweed base-image digest changes, verify signed RPM inventories on both architectures, and record detection timestamps.
  Its digest-pinned Tumbleweed base comes from the access-controlled, append-only GHCR mirror. CI checks retained AMD64/ARM64 manifests and Cosign provenance before every image build. See [Tumbleweed base-image mirror requirements and refresh](TUMBLEWEED_BASE_IMAGE_MIRROR.md).
- The protection rules in GitHub **must** be checked after consolidation.
  If they require the removed workflow identity
  `Release - Branch Promotion Policy`, replace that required check with
  the migrated `Promotion source and CI gate` job in
  `CI - Tests and Branch Promotion` before promoting to main.
- These workflow changes only affect `dev` until reviewed and promoted.
  `[no-beta-promotion]` prevents this migration commit from automatically
  advancing the release branch.

Review required GitHub branch rules before merging the workflow migration.
