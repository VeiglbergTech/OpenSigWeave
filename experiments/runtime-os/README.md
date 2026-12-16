# Runtime OS comparison (experiment only)

Source baseline: 8f5224078152838a2430be75d382860398693c86. No release or promotion; do not merge this experimental workflow into dev. The existing diagnostics workflow is extended only on this branch to preserve the eight-file CI inventory. A push to this branch runs an independent matrix; failure of one candidate does not cancel others.

| Candidate | Purpose |
| --- | --- |
| debian-current | Unchanged production Dockerfile, including current Sid workaround |
| debian-clean | Python 3.15.3 / Debian 13 stable only |
| alpine | Python 3.15.3 / Alpine 3.24 musl |
| wolfi | Public Wolfi base, Python 3.15, glibc; package availability is tested |
| dhi-debian-dev | DHI Debian 13 developer image compatibility prototype, **not** final shell-less hardening |

All candidates authenticate to Docker Hub using OSW_DHI_USERNAME and OSW_DHI_TOKEN to avoid anonymous rate limits. The DHI candidate additionally authenticates to dhi.io. Absent or rejected credentials produce explicit registry-specific blocked evidence, not a pass. Do not commit credentials. Use an appropriately scoped Docker personal read token.

Every candidate uses the same application, frontend stage, pinned Python requirements and existing browser/Compose/backup integration job. The current reference remains on Python 3.15.2; the other candidates use 3.15.3 or current Wolfi Python 3.15. Record actual versions: this is an operational comparison, not a controlled OS-only benchmark. Native extensions, pg_dump/restore, migrations, UI, RBAC, backup, restart, non-root and read-only Compose configuration are exercised; the existing browser job is reused without removing its assertions. Live SMTP, OIDC/LDAP server interoperability, ARM64 and native HTTPS are separate follow-up acceptance tests. No production traffic or data.

Each job resolves base image digests, records exact candidate image ID, build time, size (image inspect), OS/runtime/library/tool inventory, full Trivy JSON (including unfixed), CycloneDX SBOM and test outcome. Findings are observational, not suppressed or accepted. Different advisory coverage, vendor backports and VEX can alter counts; manually triage applicable CVEs. The DHI developer image includes extra tools and is not representative of the final minimized runtime.

Patch latency cannot be inferred from one snapshot. Repeat runs on future dates and compare the same CVE's first vendor fix availability, package/image rebuild time and fixable versus unfixed findings. No guaranteed update SLA is assumed. Require verified package provenance and successful functional tests before choosing a candidate; then remove unnecessary build tools/shell/package manager where possible and retest. No automated image publication or production deployment.

## First completed comparison and follow-up

Run 49905131681: both Debian variants passed. Alpine built, scanned, started and migrated, but the retired Mailcow host fixture failed before INSTALL because the fixture models a Debian 13 host and compatibility probes read the real OS ID. The fixture remains intact on both Debian reference jobs; non-Debian application candidates record it as not applicable and still run the remaining unchanged application, backup, browser and restart checks. This is not a claim of Mailcow installation support on Alpine or Wolfi. Wolfi failed because PATH selected a pip-less venv interpreter for pip installation; invoke the system interpreter explicitly. DHI installed application packages but pip check found inherited wheel without packaging; remove the build-only wheel package and retain pip check and absence assertion. Re-test before ranking candidates.

Run 49909132709: both Debian variants and Alpine passed all applicable checks. Wolfi built, scanned, started and migrated, but the explicit backup smoke test parsed a human-readable age-keygen comment and passed an incomplete key configuration. Derive the recipient via age-keygen -y, validate both fields, and mask the disposable private key. This preserves all encryption and restore checks. DHI installed Python dependencies successfully but lacks groupadd. Create the locked service account using a build-time Python helper with collision checks, no added account-management packages or privileges. Both changes require CI verification. DHI is still a developer-image prototype, not a minimized final runtime.

Run 49911977852: Alpine and both Debian reference jobs passed. Wolfi has age 1.4.0-r1, whose default is a native hybrid ML-KEM-768 + X25519 key. This exposed an actual OSW compatibility bug (classic identity regex and 200-character recipient limit). Apply the same narrowly scoped backup recovery change to every candidate, retain classic support and existing identities, accept bounded hybrid recipients, and keep real encryption/restore tests. The application source is therefore no longer byte-identical to the initial baseline, but identical across candidates on this commit. No downgrade of age's default. Existing classic-only age releases cannot restore hybrid backups; migration/rollback requires a compatible age version and a separate recovery drill before release. DHI now builds but its tool-discovery assertion failed; explicitly include the PostgreSQL 17 binary directory and report missing tool names. This is a hypothesis pending CI, not a confirmed DHI diagnosis.
