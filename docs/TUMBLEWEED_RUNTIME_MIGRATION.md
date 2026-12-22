# Issue #79 — openSUSE Tumbleweed runtime migration

**Status:** Work in progress, not release-approved. Branch `refactor/79-tumbleweed-runtime` starts at `dev` commit `8f5224078152838a2430be75d382860398693c86` (2026-12-17). No direct modifications to `beta` or `main`.

## Decision and scope

The maintainer selected **openSUSE Tumbleweed as the only intended standard application container runtime**, with no Alpine edition in this change. Debian/Ubuntu **Docker hosts remain supported**. Preserve existing published image names/tags, Compose service and volume names, URLs, environment variables, PostgreSQL schema, data and recovery keys. The external Mailcow adapter continues to run on its own host and is not being migrated.

Issue #79's earlier statement that no production candidate was authorized is superseded by the explicit maintainer migration request on 2026-12-17. This authorizes development **only**, not a `dev` merge, beta promotion, stable release, or production deployment.

## Verified baseline and selection evidence

- The experimental source is `experiment/runtime-os-comparison`; **do not merge it wholesale**. It contains independent candidate Dockerfiles, synthetic benchmarks, and an experimental database transaction offload not suitable for automatic production inclusion.
- Experimental run [50012626190](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/50012626190) at commit `7152ae9f63249a400a18cdcfb3ee8a885ca35891` passed Tumbleweed on both amd64 and arm64. This is **experiment-only** evidence; no deployed Debian-to-Tumbleweed migration or stable release was tested.
- Both platforms resolved base image `registry.opensuse.org/opensuse/tumbleweed@sha256:0892fa3e7b6d12f1d9ac0331083c2f4a8723ec69dc64620e95b14c83cc8577b7` during that historical run. That upstream digest is not a production pin; current builds use the retained, provenance-verified mirror in [TUMBLEWEED_BASE_IMAGE_MIRROR.md](TUMBLEWEED_BASE_IMAGE_MIRROR.md).
- Experimental native RPMs included Python 3.15.3, PostgreSQL client 17.12, age 1.4.0, **krb5 1.22.3-2.1** on both platforms. Those package versions are **not** release proof for subsequent rebuilds.
- Tumbleweed experimental minimized image sizes: amd64 385.9 MB, arm64 403.3 MB (Docker Inspect Size; decimal). Idle Docker memory: 99.58 MiB and 108.9 MiB. Mean concurrency-25 throughput from two runs: static 62.39/61.00 req/s, rotation 51.41/48.68 req/s, large 54.80/52.90 req/s (amd64/arm64). 0/2400 timed request failures for each. Different runners prevent attributing differences to OS alone.
- Experimental validation covered a synthetic app stack, native HTTPS, classic age interoperability, and native ODBC manager/pyodbc import. It **did not** prove live Active Directory, OIDC/Authentik, SMTP/Rspamd, SQL Server, hybrid-age rollback to an older binary, or a full published-image upgrade.

## CVE-2026-137717: confirmed KDC-specific non-applicability (not patched)

The [SUSE record](https://www.suse.com/security/cve/CVE-2026-137717.html) describes a KDC server denial of service in upstream krb5 before 1.22.4; its vendor assessment was still `Pending` at the time of review. The Tumbleweed OSW image installs **krb5 1.22.3-2.1** on both architectures. This package is **not** advertised as patched or silently allowlisted. Instead, the **independent exact-image security gate** verifies no KDC server binary or `krb5-server` RPM is present. If a server component is ever introduced, the gate fails closed until an actual fixed version or independently verified signed vendor backport is installed. It does not claim that a separately hosted AD/Kerberos KDC is safe. For all other reported vulnerabilities, the original CI gates remain mandatory.

**Observed security evidence:** [run 50030188404](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/50030188404) and [run 50030667227](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/50030667227) both passed native AMD64 and ARM64 RPM/OS/Python scans, signing-key-aware RPM inventory, KDC applicability checks, CycloneDX and other security audits. Trivy recognized 142 operating system packages per architecture, inventory included 147 RPM records and the SBOM included 202 components. The **OS snapshot identity differed across architectures**: AMD64 `20261215`, ARM64 `20261214`, despite sharing the pinned multiarch base manifest. This is expected to be treated as **separate architecture evidence**, not as identical package snapshots.

**Digest maintenance:** Dependabot checks pinned base image digests on `dev` daily and proposes pull requests; no rolling Tumbleweed snapshot may be published automatically. A digest update must revalidate both architecture package inventories, advisories, compatibility and the exact built-image digest. This checks for new image manifests, but it does not by itself guarantee a security patch lands within the two-hour target; that independent release train is tracked in [#82](https://github.com/VeiglbergTech/OpenSigWeave/issues/82) and implemented on the development branch in [SECURITY_RELEASE_TRAIN.md](SECURITY_RELEASE_TRAIN.md) (live `main` rehearsal remains pending).

### Kerberos KDC-specific applicability evidence — December 2026

**CVE-2026-137717 is a KDC server vulnerability**, where unauthenticated AS-REQ messages can exhaust the Kerberos Key Distribution Center stack. MIT fixed upstream `krb5` 1.22.4; openSUSE Tumbleweed's experimental image still had the older `krb5` 1.22.3. The `krb5` *client* RPM is not equivalent to `krb5-server`: openSUSE publishes KDC as a separate server RPM.

For **each final image and CPU architecture**, CI now requires the RPM inventory, Trivy OS and Python scans, CycloneDX SBOM, and an independent file-existence/command-path scan performed inside that exact non-root read-only image. The gate refuses a pre-1.22.4 package unless there is **no** `krb5-server`, `krb5-mini`, or Heimdal server RPM, **no** executable `krb5kdc` on PATH, and no server binaries at the explicit KDC installation paths. If every check passes, this specific KDC vulnerability is **not applicable** to the OSW application container because the affected KDC server code is not present; it is **not** called patched. If verification fails or the server component is added later, the gate blocks. Every reported vulnerability remains in the raw scan; no global allowlist, scanner skip or security-policy weakening is permitted. The preferable long-term remediation remains a verified signed upstream 1.22.4/vendor-backport update.

This does **not** assess other krb5 1.22.4 security changes affecting client libraries, nor a separately hosted Samba Active Directory KDC: they have their own security exposure and must be patched independently.

Sources: [MIT krb5 1.22.4 release](https://www.mit.edu/~kerberos/krb5-latest/), [SUSE CVE](https://www.suse.com/security/cve/CVE-2026-137717.html), [openSUSE krb5-server packaging](https://www.rpmfind.net/linux/RPM/opensuse/tumbleweed/x86_64/krb5-server-1.22.3-1.1.x86_64.html).

## Migration inventory

| Area | `dev` baseline | Required migration action |
| --- | --- | --- |
| Root Dockerfile | Python 3.15.2 on Debian Trixie with Sid package mixing | Replace with signed Tumbleweed image and native RPMs, pinned multi-arch digest; use independent builder/runtime stages; retain exact app startup order |
| Frontend | Node/Alpine builder, pinned CKEditor assets | Keep unchanged |
| Python | Pinned `deploy/requirements.txt`, `PYTHONPATH=/app:/app/src` | Install in isolated Python 3.15 venv, validate imports, no pip/compiler in runtime |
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
