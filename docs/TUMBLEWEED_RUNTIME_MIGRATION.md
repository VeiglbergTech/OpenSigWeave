# Issue #79 — openSUSE Tumbleweed runtime migration

**Status:** Work in progress, not release-approved. Branch `refactor/79-tumbleweed-runtime` starts at `dev` commit `8f5224078152838a2430be75d382860398693c86` (2026-12-17). No direct modifications to `beta` or `main`.

## Decision and scope

The maintainer selected **openSUSE Tumbleweed as the only intended standard application container runtime**, with no Alpine edition in this change. Debian/Ubuntu **Docker hosts remain supported**. Preserve existing published image names/tags, Compose service and volume names, URLs, environment variables, PostgreSQL schema, data and recovery keys. The external Mailcow adapter continues to run on its own host and is not being migrated.

Issue #79's earlier statement that no production candidate was authorized is superseded by the explicit maintainer migration request on 2026-12-17. This authorizes development **only**, not a `dev` merge, beta promotion, stable release, or production deployment.

## Verified baseline and selection evidence

- The experimental source is `experiment/runtime-os-comparison`; **do not merge it wholesale**. It contains independent candidate Dockerfiles, synthetic benchmarks, and an experimental database transaction offload not suitable for automatic production inclusion.
- Experimental run [50012626190](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/50012626190) at commit `7152ae9f63249a400a18cdcfb3ee8a885ca35891` passed Tumbleweed on both amd64 and arm64. This is **experiment-only** evidence; no deployed Debian-to-Tumbleweed migration or stable release was tested.
- Both platforms resolved base image `registry.opensuse.org/opensuse/tumbleweed@sha256:0892fa3e7b6d12f1d9ac0331083c2f4a8723ec69dc64620e95b14c83cc8577b7` during that run. Revalidate this manifest on any production candidate update.
- Experimental native RPMs included Python 3.15.3, PostgreSQL client 17.12, age 1.4.0, **krb5 1.22.3-2.1** on both platforms. Those package versions are **not** release proof for subsequent rebuilds.
- Tumbleweed experimental minimized image sizes: amd64 385.9 MB, arm64 403.3 MB (Docker Inspect Size; decimal). Idle Docker memory: 99.58 MiB and 108.9 MiB. Mean concurrency-25 throughput from two runs: static 62.39/61.00 req/s, rotation 51.41/48.68 req/s, large 54.80/52.90 req/s (amd64/arm64). 0/2400 timed request failures for each. Different runners prevent attributing differences to OS alone.
- Experimental validation covered a synthetic app stack, native HTTPS, classic age interoperability, and native ODBC manager/pyodbc import. It **did not** prove live Active Directory, OIDC/Authentik, SMTP/Rspamd, SQL Server, hybrid-age rollback to an older binary, or a full published-image upgrade.

## Security blocker: CVE-2026-137717

The independent [SUSE record](https://www.suse.com/security/cve/CVE-2026-137717.html) describes a krb5 KDC denial of service for upstream versions earlier than 1.22.4 and is currently `Pending`. The experiment installed `krb5 1.22.3-2.1` on both architectures. Do **not** mark this CVE resolved from the zero-findings Trivy result. A vendor-verified patched RPM or a newer upstream version and complete scanner inventory are required before release. If an applicable fix is unavailable, the build/release must remain blocked; never allowlist the CVE merely to pass CI.

## Migration inventory

| Area | `dev` baseline | Required migration action |
| --- | --- | --- |
| Root Dockerfile | Python 3.15.2 on Debian Trixie with Sid package mixing | Replace with signed Tumbleweed image and native RPMs, pinned multi-arch digest; use independent builder/runtime stages; retain exact app startup order |
| Frontend | Node/Alpine builder, pinned CKEditor assets | Keep unchanged |
| Python | Pinned `requirements.txt`, `PYTHONPATH=/app:/app/src` | Install in isolated Python 3.15 venv, validate imports, no pip/compiler in runtime |
| Compose | Stable services `opensigweave`, `postgres`, named volumes, read-only root, dropped capabilities, no-new-privileges | Preserve unchanged; extend runtime verification, seccomp evidence |
| Host lifecycle | Root `install.sh`, `update.sh`, `generate_config.sh` call managed Python scripts | Preserve host-side OS checks and recovery; audit published-image migration and rollback |
| `osw.sh` | Not present on the inspected `dev` tree; host entrypoints use existing script names | Do not invent a replacement or silently change the installation contract |
| Database | PostgreSQL 17 in separate pinned container; Alembic startup guard | No schema changes; test existing databases and downgrade/rollback compatibility |
| Backup | age, `pg_dump`/`pg_restore`, persistent identities, optional hybrid age keys | Test both key types and encrypted archives across versions; older age binaries may not read hybrid files |
| Security CI | OS package mapping assumes `dpkg-query`; Trivy & source-based reviewed-CVE baseline | Adapt to RPM without losing SBOM/license/package data or relaxing any gate; validate each arch |
| Publication | Existing `release.yml` uses one self-hosted x64 build | Native arm64 manifest publishing and exact digest audits require a separately verified change |
| Runtime tests | Main CI builds app on AMD64 and uses Debian/Ubuntu host utilities | Preserve host-only apt use; add native arm64 and RPM-specific evidence |
| Experimental materials | Dedicated diagnostics matrix and synthetic fixtures | Keep historical records in experimental branch, not in production image |

## Required pre-merge evidence

- [ ] Production build successfully completes on AMD64 and ARM64 from the same commit, with digest-pinned base and signed official RPMs.
- [ ] Every installed package is inventoried and the exact built image on both architectures has an SBOM, OS/Python scan and CVE-2026-137717 proof.
- [ ] All existing test/security gates pass at the final PR SHA without waivers.
- [ ] Existing Debian-based published installation can update in-place, preserving volumes, keys, settings and backend data.
- [ ] Old-backup/new-runtime and new-backup/new-runtime restore work; rollback uses compatible backup formats and known-good image.
- [ ] Real integrations not available in disposable CI are listed as pending, not passed.
- [ ] PR is reviewed and explicitly approved before Rebase and merge.

## Evaluation weights

| Criterion | Weight |
| --- | ---: |
| Security and patch speed | 20% |
| Development flexibility | 20% |
| Stability and maintainability | 23% |
| Architecture compatibility | 16% |
| Performance | 16% |
| Image size | 5% |

Maintain the complete experimental comparison in its existing branch. Missing comparable evidence is *unknown*, not zero or a pass. These weighted preferences cannot override independent security and restore requirements.
