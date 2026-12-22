# Security-only release train (Issue #82)

**Status:** Implemented on development branch; **not yet promoted to `main` and not production-certified**. The Security Release Train will be introduced with the next regular stable release through normal `dev -> beta -> main` promotion (no isolated initial integration into `main` is required). Live GitHub tagged rehearsal and `ghcr-release` environment approval will take place during that next regular stable release.

This procedure delivers reviewed security fixes to the stable release line **without promoting unrelated `dev` or `beta` features** and without altering protected-branch rules (`#34`) or weakening security gates (`#36`).

## 1. Release conditions and scope boundaries

Use the security-only release train only for reviewed fixes targeting:

- OpenSUSE Tumbleweed base-image digest updates or signed vendor RPM security fixes (`Dockerfile`).
- Pinned Python dependency security updates (`deploy/requirements.txt`).
- Narrow, reviewed application or adapter security patches.

**Mandatory exclusions:**

- **No `beta` features:** Security release branches must never merge from `beta` or carry unapproved feature commits.
- **No schema migrations:** `migrations/` and `alembic.ini` cannot be modified in a security-only release, ensuring database state stays compatible with the previous stable image for immediate rollback.
- **No experimental content:** `experiments/` paths are forbidden.
- **No scanner relaxation:** Trivy HIGH/CRITICAL fixable gates, CycloneDX SBOM generation, RPM signing-key verification (`gpg-pubkey`), KDC applicability proof, and CodeQL gates remain mandatory on both `amd64` and `arm64`.

## 2. Branching, tags, and independent `dev`/`beta` propagation

1. **Integrate and test the fix on `dev` first:** Land the reviewed CVE fix commit on `dev` and verify exact-SHA `tests.yml` and `security.yml` push runs succeed.
2. **Branch from approved `main`:** Create `security/YYYY.MM-secN` or `security/YYYY.MM.N` (for example, `security/2026.11-sec1`) from the current approved `main` HEAD (descending from the base stable release tag `YYYY.MM`).
3. **Cherry-pick reviewed commits with `-x`:** Apply only the reviewed security fix commit(s) from `dev`:
   ```bash
   git checkout -b security/2026.11-sec1 main
   git cherry-pick -x <verified-dev-sha>
   ```
4. **Propagate independently to `dev` and `beta`:** The fix already resides on `dev`. `beta` receives it **only** through the existing verified GitHub App `dev -> beta` fast-forward; never cherry-pick or push directly onto `beta`, and never merge `beta` back into `security/*` or `main`.
5. **Verify propagation locally before opening the PR** (add `--require-beta` to fail until the `dev -> beta` fast-forward has delivered every fix):
   ```bash
   PYTHONPATH="$PWD:$PWD/src" python3 scripts/security_release_train.py verify-propagation \
     --main-ref main \
     --security-ref security/2026.11-sec1 \
     --dev-ref dev \
     --beta-ref beta \
     --require-beta
   ```
6. **Open a manual PR targeting `main`:** The `promotion-policy` gate (`scripts/verify_promotion.py`, executed from protected `main`) verifies:
   - `security/*` branches cleanly from current `main` (`behind_by == 0`) with zero `beta` feature commits.
   - Every commit is single-parent with a single `(cherry picked from commit <dev-sha>)` trailer.
   - Each `<dev-sha>` is in `dev` ancestry, passed exact-SHA `dev` push `tests.yml` and `security.yml`, and matches the cherry-picked commit's **file set and normalized patch content** (ignoring shifted hunk line numbers, while rejecting any smuggled or altered lines in the same file).
   - Changed paths exclude `migrations/`, `alembic.ini`, and `experiments/`.
   - PR merge preview tree matches the verified `security/*` tree.

### Version naming (`YYYY.MM[.N][-secX]`) and rehearsal tag semantics

| Git tag | Moving GHCR alias | Purpose |
| --- | --- | --- |
| `YYYY.MM`, `YYYY.MM.N` | `:latest` | Regular immutable stable release (e.g., `2027.05`, `2027.05.2`). Only a new regular release resets the `-secX` counter, and it must preserve all previously published security fixes. |
| `YYYY.MM-secX`, `YYYY.MM.N-secX` | `:latest` | Immutable security-only release bound to the latest regular release (e.g., `2027.05-sec21`, `2027.05.2-sec11`). Calendar month changes do not reset `-secX`; all numeric components compare numerically. |
| `YYYY.MM[.N][-secX]-rehearsalM` | `:rehearsal` | Disposable tagged rehearsal with `ghcr-release` approval; never moves `:latest`, `:beta`, or `:alpha`; ignored by `release_target` and `release_bundle` |

Before building, `scripts/release_tags.py` verifies `YYYY.MM[.N]-secX` descends from its base regular release `YYYY.MM[.N]` (and is not the same unpatched commit), ensures new regular releases do not lose previously published security fixes, and checks `scripts/security_release_train.py rollback-check`.

## 3. Native dual-architecture build, exact digest verification, and atomic alias updates

In `.github/workflows/release.yml`:

1. **`verify` job (read-only, protected `main`):** Validates tag format, base stable tag ancestry, `main` HEAD alignment, completed `main` push `tests.yml` + `security.yml`, and cross-version rollback compatibility.
2. **`publish_amd64` (`ubuntu-24.04`) and `publish_arm64` (`ubuntu-24.04-arm`) jobs (`environment: ghcr-release`):**
   - Refuse to overwrite any already-published final `:$VERSION` tag in GHCR. If a prior attempt failed before `:$VERSION` was assembled, retrying the workflow safely rebuilds, rescans, and replaces the unpublished `:$VERSION-<arch>` staging tag under serialized `opensigweave-release-ghcr-global` concurrency.
   - Build natively per architecture, enforce UID/GID `10001:10001`, capture `image-id.txt`, `rpm-packages.tsv`, `os-release`, and KDC attack-surface evidence.
   - Run Trivy HIGH/CRITICAL JSON + CycloneDX SBOM, verify local evidence (`scripts/verify_release_manifest.py verify-local-evidence`), block fixable HIGH/CRITICAL CVEs, push `:$VERSION-<arch>`, validate the pushed GHCR manifest `config.digest` against `image-id.txt` (`verify-pushed-arch`), and export both the verified `manifest_digest` and `config_digest` as job outputs.
3. **`publish` job (`ubuntu-latest`, `needs: [verify, publish_amd64, publish_arm64]`):**
   - Runs automatically after both `publish_amd64` and `publish_arm64` pass the single `ghcr-release` approval gate (avoiding a second mid-pipeline approval bottleneck).
   - Receives the exact post-scan verified `manifest_digest` and `config_digest` outputs from `publish_amd64` and `publish_arm64`, inspects each pushed `:$VERSION-<arch>` manifest, and **blocks publication** if either digest does not match (`verify-pushed-arch --expected-manifest-digest ... --expected-config-digest ...`).
   - Pulls each verified digest, reconfirms `local_id == expected_config`, `revision`, `version`, `OSW_RELEASE_SHA`, and `OSW_RELEASE_TAG`, extracts `rpm-packages.tsv` from both architectures without host binary execution, assembles `:$VERSION`, and verifies the multi-architecture OCI index (`verify-multiarch-index`).
   - **Atomic alias update:** Updates `:$ALIAS` (`:latest`, `:rehearsal`, `:beta`, or `:alpha`) **only after** `verify-multiarch-index` succeeds, then runs `verify-alias-parity`. A failed or interrupted build, scan, or manifest check leaves `:latest` untouched.

## 4. Missing stable base & disposable tagged rehearsal without modifying `:latest`

**Current stable-base prerequisite:** No approved stable `YYYY.MM` Git tag exists on `main` yet (only `2026.11-alpha` is published, and `main` currently predates the `#79` Tumbleweed runtime migration). Because `scripts/release_tags.py` requires a real `YYYY.MM-secN` / `YYYY.MM.N` tag to descend from an existing stable `YYYY.MM` base tag, a production security-only release cannot execute until an approved stable `YYYY.MM` baseline is promoted and tagged on `main`.

To test the end-to-end release pipeline without impacting `:latest`:

1. Ensure the updated `release.yml`, `release_tags.py`, `verify_release_manifest.py`, and `security_release_train.py` are merged to `main` via an approved PR.
2. Verify `main` push `tests.yml` and `security.yml` are green for the exact target commit.
3. Push a disposable rehearsal tag referencing `main` HEAD (note: `OSW-Tag-Integrity` prohibits deleting tags once pushed, so increment `-rehearsalM` for subsequent drills). Use `YYYY.MM-rehearsalM` for an unpatched `main` HEAD (or when no `YYYY.MM` base tag exists yet); a `YYYY.MM-secN-rehearsalM` tag is only valid once `main` contains a cherry-picked fix beyond an existing `YYYY.MM` tag, because the gate rejects a security tag on the unpatched base commit. Rehearsal tags update **only `:rehearsal`** and never touch `:latest`, `:beta`, or `:alpha`:
   ```bash
   git tag -a 2026.11-rehearsal1 -m "Disposable release train rehearsal" main
   git push origin 2026.11-rehearsal1
   ```
4. Approve the `ghcr-release` environment deployment manually in GitHub Actions.
5. Verify the run summary discloses detection timestamp, upstream availability status, verified AMD64/ARM64 package versions, test/publish UTC timestamps, exact multi-arch index and child digests, and confirms `:latest` was not modified.

**Current rehearsal status:** Local Git propagation, context-bound patch-content parity, rollback compatibility, manifest digest verification, and tag gates pass in offline unit/integration tests (`tests/test_security_release_train.py`, `tests/test_verify_release_manifest.py`, `tests/test_verify_promotion.py`, `tests/test_release_tags.py`). A **live tagged rehearsal on `main` with `ghcr-release` environment approval has not yet executed** because `feat/82-security-release-train` is not yet promoted to `main`.

## 5. Architecture-independent releases, branch CI policy, and vendor watch

### Architecture-independent security releases

- **No mandatory architecture parity:** Upstream security fix availability is evaluated independently for `amd64` and `arm64`. An available fix on one architecture is never blocked waiting for the other architecture.
- **Partial rebuild & verified retention:**
  - If a fix is available for only `amd64` (or only `arm64`), rebuild, scan, verify, and publish that architecture while retaining the previously published, verified immutable digest for the unchanged architecture.
  - If fixes are available for both architectures, rebuild and verify both.
  - Assemble the final multi-architecture OCI index from the newly verified architecture digest(s) and previously verified unchanged digest(s), preserving immutable release tags, provenance, digest verification, and safe retries.
- **Explicit vulnerability disclosure:** Never describe a retained, unchanged architecture as patched while it still contains the vulnerability. Release manifests and release notes (`scripts/security_release_train.py plan-release`, invoked by `.github/workflows/release.yml`) record per-architecture patch status, patched CVEs, outstanding CVEs, image digests, and build timestamps. A subsequent security release updates the remaining architecture as soon as its upstream fix becomes available.
- **Severity-based release targets & persistent deadlines (supersedes blanket two-hour target):**
  - **Critical (CVSS 9.0–10.0) / High (CVSS 7.0–8.9):** within **2 hours** (independent per architecture).
  - **Medium (CVSS 4.0–6.9):** aim for **24 hours**, no later than **48 hours**.
  - **Low (CVSS 0.1–3.9):** next regular release, or bundled into an earlier security release.
  - **Actively exploited vulnerabilities:** **2-hour** target regardless of CVSS score.
  - **Persistent deadlines & automatic batching:** Detection and verified applicable fix availability are tracked separately per architecture; the release clock starts once both are met. Pending state persists across workflow runs and retries (`update_pending_security_state`). New findings never reset or extend existing deadlines, and all available verified fixes are automatically batched under the earliest pending deadline.

### Branch-specific CI security policy (`.github/workflows/security.yml`)

- **Ordinary development branches (`feat/*`, `fix/*`, `refactor/*`, `test/*`, `experiment/*`):** Branch pushes skip CVE and dependency vulnerability scans (`pip-audit`, `npm audit`, Trivy `vuln`, `docker-image-audit`, and `tumbleweed-security-watch`) so existing upstream CVEs do not block ordinary feature work, while retaining unit/integration tests, Docker builds, Gitleaks, CodeQL, Bandit, and Trivy `misconfig,secret` checks.
- **Pull requests targeting `dev` (and `beta`, `main`):** Execute the complete security scanning pipeline and enforce all existing vulnerability thresholds and merge protection; skipped development-branch CVE scans cannot bypass the PR security gate.
- **`dev`, `beta`, and `main`:** Retain full CVE scanning and existing security gates, plus centralized upstream security monitoring every 30 minutes (`cron: '*/30 * * * *'`), avoiding duplicate monitoring across branches.

### Vendor security watch, durable OCC state store, and automated preparation

- **30-minute monitoring (`.github/workflows/security.yml`):** Runs every 30 minutes (`cron: '*/30 * * * *'`) as well as on `dev`/`beta`/`main` pushes, PRs targeting `dev`/`beta`/`main`, and manual dispatch.
- **Durable, concurrency-safe state store:** On trusted non-PR runs, `scripts/security_release_train.py monitor --github-state-repo` persists pending CVE deadlines and batch state in a dedicated `security-release-state` GitHub Issue (never relying on ephemeral GitHub Actions Cache). Concurrent executions are protected by monotonic state merging (`merge_security_states`) and optimistic concurrency control (OCC) read-after-write verification with bounded retries (`sync_durable_github_state`), failing closed on state corruption or exhausted retries without ever resetting existing deadlines.
- **Automated deterministic preparation & manual-review routing:**
  - Base-image digests can enter an automated security PR only after they are present in the append-only, dual-architecture mirror catalog. The upstream watch cannot update a production pin directly. A maintainer must run the protected mirror refresh, verify its Cosign provenance, and review the lock plus Dockerfile update; see [Tumbleweed base-image mirror requirements](TUMBLEWEED_BASE_IMAGE_MIRROR.md).
  - `prepare_deterministic_security_pr` fails closed if a proposed digest is not the approved retained mirror pin. It cannot create a security branch or PR for an upstream-only digest.
  - Non-deterministic application vulnerabilities requiring custom code changes are routed to manual maintainer review via the deduplicated `security-release-prep` tracking issue.
- **Two-hour & severity-based reporting:** `scripts/security_release_train.py lead-time` records `detection_timestamp`, `upstream_fix_timestamp`, `ci_start_timestamp`, `ci_end_timestamp`, `publish_timestamp`, verified package versions, and exact registry digests. Optional commit trailers `Security-Detection-Timestamp:` and `Upstream-Fix-Timestamp:` on the tagged commit supply external timestamps for automated calculation. When they are omitted or `"unresolved"`, the report marks `status: blocked_external_dependency`, `meets_two_hour_target: false`, and `guarantee_claimed: false`.

### Known limitations

- No stable `YYYY.MM` base tag exists on `main` yet (only `2026.11-alpha`); a production `YYYY.MM-secN` release requires an approved stable `YYYY.MM` baseline on `main` first.
- Newly built architecture images in CI and `release.yml` continue to enforce strict Trivy/RPM security gates; reusing a previously published unchanged architecture image is permitted only when its upstream fix is unavailable and is never a general CVE bypass.
- Human review of the `security/* -> main` PR remains mandatory even though `verify_promotion.py` checks context-bound normalized patch content in addition to file sets.

### Documented external dependencies and target blockers

OpenSigWeave **does not claim an unconditional two-hour SLA guarantee** when external dependencies are unresolved:

| Blocker / dependency | Impact on two-hour target | Owner |
| --- | --- | --- |
| Upstream openSUSE Tumbleweed RPM build, mirror sync, or CVE backport availability | Security fix cannot be packaged until a signed vendor fix or base digest is published upstream | Upstream openSUSE / Release Maintainer (daily watch) |
| Manual `security/* -> main` PR review (`#34`) and `ghcr-release` environment approval | Publication halts at environment protection gate until a human maintainer approves | Repository Maintainer / Organization Administrator |
| Initial promotion of dual-arch `release.yml` and `verify_promotion.py` to `main` (`#36`) | Required before tagged `main` security releases or live rehearsals run the hardened workflow | Repository Maintainer |
| External Mailcow/SMTP/OIDC live validation outside disposable CI (`#14`, `#36`) | Synthetic CI validates build/scan/digest/rollback gates, not live mail-server delivery | Release Maintainer |

## 6. Emergency rollback and `age` backup compatibility

Because security-only releases forbid schema migrations (`migrations/`, `alembic.ini`) and dropped `.env` keys (`rollback-check`), rolling back to a separately tested prior stable image (`OSW_IMAGE_TAG=<previous_stable_tag>`) requires no database downgrade:

1. **Verify backup/key format compatibility before rolling back across major tool boundaries:**
   ```bash
   PYTHONPATH="$PWD:$PWD/src" python3 scripts/security_release_train.py rollback-check \
     --base-ref <previous-stable-tag> \
     --target-ref <current-release-ref> \
     --archive-path /path/to/backup.age \
     --identity-path /path/to/age-identity.txt \
     --target-lacks-pq
   ```
   Omit `--target-lacks-pq` when rolling back between Tumbleweed `age >= 1.3` releases; include `--target-lacks-pq` when rolling back to an older Debian release lacking post-quantum (`mlkem768x25519` / `AGE-SECRET-KEY-PQ-`) support. Old tools must never be forced to read hybrid PQ archives.
2. **Pin the previous verified stable image tag and matching Git revision/bundle:** Set `OSW_IMAGE_TAG` in `.env` to the separately tested previous immutable tag (never leave it on a broken version, and verify `org.opencontainers.image.revision` matches the target checkout/manifest) and restart with `docker compose up -d`.
3. **If application or database state was independently modified:** Restore a separately verified compatible `.age` archive into a **fresh isolated Compose project** following [UPGRADE.md](UPGRADE.md) and [CROSS_HOST_RESTORE_DRILL.md](CROSS_HOST_RESTORE_DRILL.md).
