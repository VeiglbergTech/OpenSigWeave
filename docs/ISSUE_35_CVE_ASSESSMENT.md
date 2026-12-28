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

## Additional CVE review: SQLite recovery and dpkg quilt extraction

The December 2026 image scan reported two new Debian-source findings. The image
build now installs Debian's fixed `libsqlite3-0` **3.55.0-1** and `dpkg`
**1.23.12** packages from the signed Sid repository, after applying normal
Trixie updates. The Sid source is removed from the image after those exact
package updates; no other Sid packages are selected. Debian's Security Tracker
lists those versions as fixed in unstable while leaving the Trixie entries
without a backport. The scan immediately after the package update still
reported both CVEs; the subsequent scan with the refreshed Trivy database did
not report either pair for the installed fixed versions. The 15-pair baseline
retains them as reviewed entries to detect regressions. The current report
contains 13 reviewed pairs and records these two as absent; no CVE is
suppressed, and the normal Trivy fixable-CVE gate remains enabled.

| CVE | Source | Attack prerequisite and impact | Image update and remaining evidence |
| --- | --- | --- | --- |
| [CVE-2026-119586](https://security-tracker.debian.org/tracker/CVE-2026-119586) | sqlite3 | A victim runs the `.recover` output of an attacker-crafted database through the SQLite shell; planted dot-commands can execute shell commands. | Runtime `libsqlite3-0` is updated to fixed 3.55.0-1. Absent from the current Trivy report; the reviewed baseline detects recurrence. |
| [CVE-2026-91094](https://security-tracker.debian.org/tracker/CVE-2026-91094) | dpkg | An attacker-controlled quilt source package with symlinks in `.pc`, combined with a failed patch, can redirect restoration writes or removals. | Runtime `dpkg` is updated to fixed 1.23.12. Absent from the current Trivy report; the reviewed baseline detects recurrence. |

These package upgrades are version-based remediation evidence, not a blanket
claim that every possible SQLite or dpkg caller is unreachable. The image uses
SQLite through Python's database module; the `.recover` shell workflow is not
an application feature. OpenSigWeave does not unpack untrusted quilt source
packages. Recheck Debian's tracker and the exact installed versions whenever
the base suite or Trivy database changes. No risk acceptance or VEX
`not_affected` assertion is made for either finding.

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

Issue #35 concerns the **risk classification of the standard, isolated
PostgreSQL-based Compose deployment**. After review and successful CI testing,
it may be closed as triaged with a **limited scope**, not as "all OS CVEs
fixed". The scanned libraries are still known vulnerable in Debian Trixie,
but their specific attacker-controlled preconditions are not exposed through
the standard supported application endpoints. No formal VEX `not_affected`
claim is made for all deployment modes, and no blanket acceptance of
unassessed CVEs is granted. If a custom SQLite database, extra privileges,
new QUIC functionality, local untrusted shell access, or other affected
library code path becomes relevant, reopen the triage immediately.

The **actual published Release 2 GHCR image manifest digest**, which cannot be
checked before its image exists, must be independently scanned and approved
under [Issue #36](https://github.com/VeiglbergTech/OpenSigWeave/issues/36).
Closing #35 is not approval to publish Release 2 and is not an assertion that
the base image contains no vulnerabilities.

Sources: [Debian Security Tracker](https://security-tracker.debian.org/),
[CI evidence](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/46308185712).

## Final scope and severity interpretation (post-review)

The 13 HIGH severities are **inventory-level scanner severities**, not claims
that OpenSigWeave exposes a corresponding remotely exploitable API. CVE details
were rechecked with the Debian Security Tracker on 2026-11-29. No currently
available Trixie fixes were identified for these 13 in the scanned image.

The remaining scenarios are limited by these *explicit and tested* defaults:

- Linux privileges: `docker compose config --format json` must resolve to
  `cap_drop: [ALL]`, `no-new-privileges`, read-only root filesystem, no host
  namespaces or Docker socket, and no explicit root user. The built image's
  `Config.User` must be `10001:10001`, validated through an actual non-root
  Python process inside the built image. The mount/nsenter/ACL/homed local
  privilege escalation primitives therefore lack their required operator
  privilege or daemon in the supported deployment.
- Database: Compose must resolve `DATABASE_URL` to PostgreSQL. SQLite is
  still available as a **legacy or custom configuration**, not included in
  the default Compose security assurance. SQLite exploitation requires
  specifically constructed FTS5 indexes/prefix MATCH activity or an
  attacker-controlled session changeset, which the OpenSigWeave HTTP API does
  not offer. **Do not describe custom/SQLite deployment as formally cleared.**
- Network: the OpenSigWeave app runs Uvicorn/HTTP over TCP. It does not expose
  an OpenSSL QUIC client/server endpoint; reverse proxies are out of scope.
- File parsers: the application uses Python `tarfile`, not Perl
  `Archive::Tar`; the vulnerable `infocmp` CLI is not used by the app.

None of these facts imply patched Debian library versions. The intended issue
closure, if approved, is a **scoped risk disposition for the supported Compose
deployment**, not a claim that Trivy has zero HIGH findings. Never use blanket
Trivy exceptions. Reopen this triage if an upstream advisory changes, new
interfaces use the affected library APIs, a supported deployment uses SQLite,
or the container is given host privileges.

**Release artifact validation is a separate hard prerequisite:** before
publishing Release 2, the GHCR manifest digest actually published must be
scanned and the report reconciled against this baseline. That cannot be
demonstrated before a real release image exists and must not be retroactively
claimed complete by a local CI image scan.

## Continuous security review

New HIGH/CRITICAL CVEs, even if Debian has not yet published a patch, are no
longer silently accepted by a green CI result. `scripts/check_image_cve_baseline.py`
blocks any CVE/source-package pair outside the 15 reviewed entries. This is
**not** a vulnerability suppression: all results remain in uploaded Trivy JSON.
Any changes to the deployment model, binary reachability, SQLite-backed
deployments or an advisory's actual exploitability require reopening this
scope assessment and updating the baseline only after documented triage.
