# CVE-by-CVE reachability assessment — Issue #35

**Scope:** OpenSigWeave default Docker Compose service, Python 3.15.2, Debian 13.8,
source commit `23d6708398c1a2b6ae714b5e5dbf51166715a595`, beta Security run
[46308185712](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46308185712).
The image configuration SHA-256 ID is
`sha256:5e4d288433575ccc93b7075246ad26b66847334704d7fa41d5c238ccddbbb93a`.
This is **not** a published GHCR manifest digest. The attached Trivy and SBOM evidence
records 56 package-level HIGH occurrences / 13 distinct CVEs / zero CRITICAL.

The conclusions here concern **application attack-path prerequisites**. Binary package
presence is not itself exploitability, but absence of an obvious application call site
is not a proof of non-exploitability. All 13 CVEs are **unfixed in the scanned Debian
Trixie image** according to Trivy; no user or maintainer has accepted residual risks.

| CVE | Source | Attack prerequisite and impact | OpenSigWeave standard Compose applicability | Current disposition |
| --- | --- | --- | --- | --- |
| [CVE-2026-76642](https://security-tracker.debian.org/tracker/CVE-2026-76642) | util-linux | Privileged mount helper with failed mount and X-mount hooks; privilege escalation | User 10001, all capabilities dropped, no privileged mount exposed; `mount` binary remains in image | Low reachability in standard service, **unfixed** |
| [CVE-2026-78408](https://security-tracker.debian.org/tracker/CVE-2026-78408) | util-linux | Privileged `nsenter --join-cgroup` inherits cgroup file descriptor and can move host processes | No nsenter invocation, Docker socket or host cgroup mount in standard service; requires privileged operator | Low reachability, **unfixed** |
| [CVE-2026-78409](https://security-tracker.debian.org/tracker/CVE-2026-78409) | util-linux | Local unprivileged user with fstab-authorized X-mount.subdir mount can redirect privileged mount | No host fstab authorization or mount capability in standard service | Low reachability, **unfixed** |
| [CVE-2026-78410](https://security-tracker.debian.org/tracker/CVE-2026-78410) | util-linux | Writable fstab bind source plus privileged mount ownership hooks | No privileged mount action or application-provided fstab bind mounts | Low reachability, **unfixed** |
| [CVE-2026-54369](https://security-tracker.debian.org/tracker/CVE-2026-54369) | acl | Privileged pathname ACL getter/setter can be redirected with symlinks | No privileged ACL manipulation by OpenSigWeave; library transitively present | Low reachability; cannot assert all libraries are unaffected, **unfixed** |
| [CVE-2025-69720](https://security-tracker.debian.org/tracker/CVE-2025-69720) | ncurses | Crafted inputs to `infocmp` CLI crash/overwrite stack | `ncurses-bin` present but no application invocation of `infocmp` | Low reachability, **unfixed** |
| [CVE-2026-107494](https://security-tracker.debian.org/tracker/CVE-2026-107494) | OpenSSL | Malicious QUIC peer retransmits connection IDs; server/peer process OOM | Uvicorn/HTTP workload is not an OpenSSL QUIC endpoint; upstream TLS termination is external | No identified default QUIC entry point; library is used for other TLS operations, **unfixed** |
| [CVE-2026-124709](https://security-tracker.debian.org/tracker/CVE-2026-124709) | OpenSSL | Malicious QUIC client resets rejected streams; QUIC server process OOM | No application QUIC listener or OpenSSL QUIC server API | No identified default QUIC entry point, **unfixed** |
| [CVE-2026-9538](https://security-tracker.debian.org/tracker/CVE-2026-9538) | Perl | Perl `Archive::Tar::_read_tar` trusts attacker-controlled size and exhausts memory | Backups use Python `tarfile`, not Perl Archive::Tar; Perl present transitively | Low application reachability, **unfixed** |
| [CVE-2026-119373](https://security-tracker.debian.org/tracker/CVE-2026-119373) | SQLite | Corrupted/attacker-populated FTS5 detail=none prefix table + MATCH query, heap overflow | Standard Compose uses PostgreSQL; SQLite optional configuration is supported, so do **not** claim all modes unaffected | Standard PostgreSQL path unlikely; optional SQLite needs scope review, **unfixed** |
| [CVE-2026-119374](https://security-tracker.debian.org/tracker/CVE-2026-119374) | SQLite | Malformed FTS5 secure-delete index and deletion, heap overflow | No OpenSigWeave FTS5 interface; optional SQLite backend and imported database are not exhaustively assessed | Residual risk pending, **unfixed** |
| [CVE-2026-119379](https://security-tracker.debian.org/tracker/CVE-2026-119379) | SQLite | Attacker-crafted SQLite session changeset via `sqlite3changeset_apply` | No application changeset API; optional SQLite and third-party code not fully excluded | Residual risk pending, **unfixed** |
| [CVE-2026-16742](https://security-tracker.debian.org/tracker/CVE-2026-16742) | systemd | Local logged-in `systemd-homed` user can escalate group memberships | Container includes `libsystemd0`/`libudev1`, not a running `systemd-homed` daemon | No identified default homed path, **unfixed** |

## Evidence from the deployment and code

- Standard `compose.yaml` uses non-privileged container, read-only root filesystem,
  `cap_drop: [ALL]`, `no-new-privileges`, no Docker socket or host PID/mount namespace.
  Dockerfile sets `USER 10001:10001`.
- Effective rendered Compose config is now checked inside the full Docker CI smoke
  test using `scripts/verify_runtime_hardening.py`; a drift to privileged, writable,
  host-namespaced or Docker-socket-mounted execution fails CI.
- The application accesses PostgreSQL via `postgresql+psycopg` in default Compose.
  `database.py` intentionally supports SQLite as an alternate database backend,
  hence a blanket VEX `not_affected` assertion is not warranted.
- `backup_archive.py` uses Python `tarfile`; `backup_engine.py` uses `pg_dump`
  and `age`. No application Perl tar parser is used.
- OpenSigWeave's HTTP server is Uvicorn, behind an external TLS reverse proxy for
  common deployments; the server does not implement QUIC. External proxy
  vulnerabilities are **outside this application image assessment**.
- OpenSSL is retained for TLS-related dependencies; removing it to suppress
  QUIC CVEs without proving compatibility would be unsafe.

## Release gate and residual risk

**No CVE in this document is declared fixed, accepted, or categorically
non-exploitable.** OS package fixes should be applied when Debian ships
compatible Trixie updates; `apt-get update && apt-get upgrade` is already
part of building the image. Backporting Debian Unstable/Forky libraries into
Trixie without ABI and integration testing is not a suitable remediation.

Issue #35 must stay **open** until the maintainer decides whether a
PostgreSQL-only supported deployment scope is acceptable, assesses any
remaining library/CLI reachability with reproducible tests, explicitly
accepts applicable unfixed risks or waits for fixes, and scans the **actual
published Release 2 image manifest digest**. Production deployments must
not assume that a CI-built local image digest authenticates a future
registry-published image.

Sources: [Debian Security Tracker](https://security-tracker.debian.org/),
[CI evidence](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46308185712).
