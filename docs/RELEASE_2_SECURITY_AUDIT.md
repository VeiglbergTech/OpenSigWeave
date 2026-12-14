# OpenSigWeave Release 2 — security review and hard blockers (Prompt 18)

> **Release 2 Prompt 21:** [verified source/CI versus pending real acceptance and P1 gates](RELEASE_2_DOCUMENTATION_STATUS.md) · [numbered test matrix](RELEASE_2_ACCEPTANCE_MATRIX.md). An earlier prompt's CI or alpha observation is not a current final production sign-off; #14/#34/#36 stay open.


**Reviewed source baseline:** `4d0755ee747f77f6714465a794fe4338ee663c63`
(5 December 2026). **Implementation branch:** `dev`. This file describes
source and automated CI evidence, **not** release security approval and
**not** a production or live Mailcow penetration test.

**Prompt-21 evidence update:** on 2026-12-05, `dev`, `beta` and `main` reported `protected: true`, with six active GitHub rulesets; dev source checks and nonforced beta promotion passed at `0f8bc29c928e83355436c8be3e5b8d5e769fc96f`. This is not the required independent ruleset bypass/review and historical exposed-key rotation evidence for #34. The final **GHCR registry manifest digest** still needs its own complete scan/SBOM/provenance and CVE triage (#36). Self-signed native-HTTPS portal TLS is independent of adapter mTLS and does not authorize bypassing TLS checks.

## Scope and reproducible evidence

Review follows the original Release-2 Prompt 18, retaining FastAPI,
PostgreSQL, Docker Compose and the native Mailcow Rspamd engine path. The
optional standalone Postfix Milter/Submission Gate remains experimental,
not a mandatory new SMTP enforcement service. Tests and scans are
restricted to disposable local/CI environments; `main`, WAL-TEST-01 and
production mailboxes are untouched.

| Trust boundary | Source / controls reviewed | Automated security evidence | Residual risk / limit |
| --- | --- | --- | --- |
| Browser session and CSRF | `main.py` session, CSRF, managed-session validation, trusted hosts and security headers; `core/access_control.py` | `tests/test_portal_session.py`, `tests/test_release2_authorization.py`, `tests/test_management_api_auth.py`, `tests/test_security_regressions.py` | Do not disable Secure cookies outside documented disposable HTTP tests; user IdP revocation follows internal policy |
| Admin and domain RBAC | Domain scoping, role mapping and service key boundaries in `main.py` | `tests/test_release2_authorization.py`, `tests/test_domain_identity_settings.py` | Public SMTP acceptance and sender ownership remain distinct Mailcow policy checks |
| LDAP and OIDC identity | `identity/providers/ldap.py`, `identity/providers/authentik.py`, `identity/registry.py`; HTTPS / verified LDAPS; private file storage; URL restrictions | `tests/test_identity_provider.py`, `tests/test_identity_registry_security.py`, `tests/test_identity_management.py` | **Corrected P1:** legacy explicitly-disabled LDAP peer-certificate verification now fails closed. Admin must install trusted CA and deliberately save; real certificate-chain/hostname handshake not reproduced in CI |
| Files, symlinks, archive manifests | `identity/registry.py`, `signature_catalog.py`, `backup_archive.py`, `scripts/release_bundle.py` | `tests/test_signature_storage.py`, `tests/test_identity_registry_security.py`, `tests/test_backup_archive.py`, `tests/test_release_bundle.py` | Filesystem permissions on deployment hosts must be verified; upload/restore paths cannot be substituted with symlinks |
| HTML/CID/MIME/attachments | Sanitization, signature rendering and `core/inline_mime.py`; Rspamd Lua protected mutation | `tests/test_signature_renderer.py`, `tests/test_release2_mailclient_mime.py`, `tests/test_inline_cid_adapters.py`, Lua MIME fixtures | Email-client rendering, DKIM and received-message integrity still require controlled real mailflow checks |
| Request limits and API credentials | `main.py` request-size/CSRF checks, `core/access_control.py`, `auth_config.py` and Engine-key separation | `tests/test_request_body_limit.py`, `tests/test_rate_limiter.py`, `tests/test_auth_config.py`, `tests/test_engine_contract.py` | Correct rate limits under actual reverse proxies must be confirmed in deployment |
| Backup confidentiality/integrity | Encrypted age archive, manifest checksums, protected recovery files; backup restore/rollback code | `tests/test_backup_archive.py`, `tests/test_backup_encryption.py`, `tests/test_backup_engine.py`, `tests/test_release2_backup_recovery.py` and disposable encrypted application-profile staging recovery | Only application-profile extraction is CI-tested; a running-instance cold restore is still an untested acceptance step |
| Upgrade provenance | `scripts/deploy_common.py`, `scripts/update_manager.py`, `scripts/release_bundle.py`, `scripts/migration_integrity.py` | `tests/test_release2_upgrade.py`, `tests/test_release_bundle.py`, `tests/test_migration_compatibility.py` | Local OCI image-config ID is not a registry manifest digest; old-state migrations require real separate acceptance |
| Adapter TLS and SSRF boundary | `core/adapter_monitor.py` private literal-IP controller restriction, no environment proxy, redirects forbidden; optional timeout | `tests/test_adapter_monitor.py`, `tests/test_monitor_scheduler.py`, `tests/test_operations_diagnostics.py` | Controller must not be exposed; module registration never proves mail was actually signed |
| Docker / PostgreSQL boundary | `Dockerfile` non-root UID:GID 10001, `compose.yaml` default PostgreSQL, read-only app, dropped capabilities, no Docker socket; effective `docker compose config` plus real built image user | `scripts/verify_runtime_hardening.py`, `tests/test_runtime_hardening.py`, `.github/workflows/tests.yml` Docker smoke, `.github/workflows/security.yml` image execution | **Corrected P1:** effective Compose gate now also detects `cap_add`, numeric root identity, devices and extra host namespaces; custom overlays and SQLite are outside assessed default scope |
| Pipeline / software supply chain | `.github/workflows/security.yml`: CodeQL (Python/JS), Gitleaks (SHA-256-pinned download), Bandit, pip-audit, Trivy full image JSON and CycloneDX SBOM; pinned GitHub Actions | Per-commit Security scan including CodeQL open alert gate; uploaded `image-security-evidence-<sha>` artifact | Trivy `ignore-unfixed` fixability gate alone is not full vulnerability clearance. Registry artifact at exact GHCR manifest digest is a later release gate |
| Debian HIGH/CRITICAL triage | `docs/ISSUE_35_CVE_ASSESSMENT.md`, `scripts/summarize_trivy_image.py`, `scripts/check_image_cve_baseline.py` | `tests/test_trivy_summary.py`, `tests/test_image_cve_baseline.py`, Trivy report incl. unfixed findings | **Corrected P1:** known HIGH→CRITICAL escalation, newly available fix or incomplete fix status now blocks without suppressing results |
| Experimental integrations | `adapters/postfix_milter.py`, `adapters/stalwart.py`, `scripts/opensigweave_submission_gate.py` | `tests/test_postfix_milter_adapter.py`, `tests/test_stalwart_adapter.py`, `tests/test_submission_gate.py`, conditional Postfix CI | These are not the required native Mailcow delivery/failure enforcement path |

All cited test names are existing repository tests; **their presence does not
by itself prove every edge case passes on the current commit**. Exact-SHA
results must be read from GitHub Actions before any beta acceptance.

## Reproducible negative regression focus

```bash
python -m unittest tests.test_runtime_hardening -v
python -m unittest tests.test_image_cve_baseline tests.test_trivy_summary -v
python -m unittest tests.test_identity_provider tests.test_identity_registry_security -v
python -m unittest tests.test_backup_archive tests.test_backup_encryption -v
python -m unittest tests.test_release_bundle tests.test_release2_upgrade -v
python -m unittest tests.test_adapter_monitor tests.test_release2_authorization -v
```

These cover privilege/namespace escalation, CVE baseline manipulation,
incomplete or escalated vulnerability evidence, insecure LDAP certificate
configuration, symlink/path traversal, corrupted backup/archive or release
artifacts, unauthorized API actions, and bounded controller access. The
source CI also runs authenticated PostgreSQL-backed Compose, disposable
container restore, and browser tests. Negative LDAP certificate checks
assert `ssl.CERT_REQUIRED` on all three entry points; they are not a
substitute for a live untrusted-certificate LDAPS handshake.

## Reviewed CVEs and mandatory re-triage

Issue [#35](https://github.com/VeiglbergTech/OpenSigWeave/issues/35) reviewed
13 distinct source CVEs, initially HIGH and unfixed in a Debian Trixie
image. Its closure means **limited reachability analysis** for the supported
unprivileged PostgreSQL deployment, not patched libraries or formal
`not_affected` declarations.

For every new image run:

1. Generate full Trivy HIGH/CRITICAL JSON **including unfixed** findings,
   map Debian binary packages to source packages and record the exact local
   image configuration ID and source SHA.
2. Refuse any new CVE/source pair, an escalation of a previously reviewed
   HIGH to CRITICAL, or a now-available fixed version. Missing fix-status
   evidence is not silently trusted. No broad ignore rules or risk-accepted
   defaults are introduced.
3. Reassess changed application privileges, PostgreSQL/SQLite mode,
   QUIC/TLS exposure, included file parsers and upstream advisories before
   updating a reviewed baseline.

A successful CI scan of a **locally built** image is only source candidate
evidence. Issue [#36](https://github.com/VeiglbergTech/OpenSigWeave/issues/36)
remains a **hard release blocker**: build the real published/staged GHCR
candidate from the exact promoted and tested SHA, resolve its immutable
**registry manifest digest**, verify build provenance, run Trivy and SBOM
against that **digest**, reconcile every finding, rebuild/retest if a fix
is available and attach digest-specific evidence before Stable publication.
No such release artifact is asserted to exist here.

## Explicit non-code hard blockers

- Issue [#14](https://github.com/VeiglbergTech/OpenSigWeave/issues/14):
  genuine isolated Mailcow SMTP/failure-policy, client, update and rollback
  acceptance remains outstanding. When both Rspamd enforcement Lua modules
  are completely absent, full fail-closed is **not** proven.
- Issue [#34](https://github.com/VeiglbergTech/OpenSigWeave/issues/34):
  GitHub API now reports `protected: true` for dev, beta and main. This
  alone does **not** verify all required restrictions, ruleset bypass lists,
  protection against untrusted PR secrets or historical leaked Engine-key
  rotation across all installations. Prompt 19 must check these controls
  with administrator-level evidence; the issue remains open.
- Insecure legacy LDAP configuration: `LDAP_VERIFY_CERTIFICATE=false`
  is rejected even when it was previously saved; the administrator must
  provision CA trust before using this provider for sign-in/provisioning.
- Deliberately nonstandard deployments (custom privileged/host-access
  overlays, SQLite, other local execution modes) are not cleared by the
  standard Compose/CVE assessment and require their own review.

No change to the live SMTP path, production hosts, `main`, experimental
service requirements or actual GHCR release publishing is authorized by
this security audit.

## CI path-filter promotion gap — P1 release hold

**Discovered on 5 December 2026 (Prompt 18); implementation reviewed under Prompt 19.** The previous beta gate's
`changed_files(repo, github.event.before, github.sha)` analyzes only the
last push's immediate parent, while the actual promotion may carry several
previous unpromoted dev commits. For example, beta at
`4d0755ee747f77f6714465a794fe4338ee663c63` and dev later changed
`identity/providers/ldap.py` / `identity/registry.py`, followed by
documentation and frontend-only commits. The backend benchmark's path
filter therefore need not trigger on the final candidate SHA, even though
the cumulative beta→dev diff includes benchmark-relevant identity changes.
An earlier green benchmark from a **different SHA** does not establish
performance acceptance for the eventual target.

This is a **conditional CI quality-gate bypass**, not an assertion that
an exploit has been performed. The exact-SHA Tests and Security scan
remain mandatory and the main application isn't published, but the
relevant optional workflow has not been guaranteed for the accumulated
change set. The same issue can affect the path-filtered experimental
Postfix compatibility workflow if those files changed in an earlier
unpromoted commit.

**Fail-closed interim policy:** This Prompt-18 candidate explicitly opts out
of beta promotion via the existing recognized commit-message marker
`[no-beta-promotion]`. No manual beta ref update is permitted. Prompt 19
must implement a cumulative beta→target change assessment and ensure
every required conditional workflow actually runs on that **exact SHA**
(or provide an equivalent unskippable check), with regression tests for
a multi-commit pending backlog, canceled/pending workflows and policy
bypass. Only then resume automated fast-forward promotion. Security
scan success by itself does not waive this hold.


### Prompt-19 remediation (source-level; still requires live evidence)

`scripts/auto_promote_beta.py` now computes the cumulative `beta...dev`
diff instead of `github.event.before...dev` and independently refuses
missing, non-successful or skipped required heavyweight jobs on the exact
candidate dev-push SHA. `scripts/ci_scope.py` runs as a lightweight job
on every dev push in the backend and Postfix compatibility workflows and
only dispatches their heavy jobs if the entire pending change set requires
them. The changes do **not** affect the native Mailcow SMTP path.

The development fixes do **not** configure GitHub Rulesets, review
requirements, App secrets, publishing environments, self-hosted runner
trust or rotate historically published Engine keys. Do not remove the
beta-automation hold until the new candidate's exact-SHA Tests, Security,
scope/conditional CI and real automatic nonforced promotion have been
observed. See `docs/RELEASE_2_BRANCH_PROTECTION_AUDIT.md`.
