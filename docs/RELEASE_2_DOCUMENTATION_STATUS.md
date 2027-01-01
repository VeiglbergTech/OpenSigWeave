# Release 2 — verified documentation status and evidence boundaries

**Prompt 21, 2026-12-05.** The original scope is `OpenSigWeave_Release2_Prompts_Gesamt.md`, Prompt 21; this status reconciles the actual Release-2 source and the later native HTTPS P1 installation requirement.

**Verified pre-documentation source baseline:** `0f8bc29c928e83355436c8be3e5b8d5e769fc96f`. `dev` and automatically promoted `beta` were identical. [Tests](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/47520097021), [Security scan](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/47520097039), [Postfix compatibility](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/47520097072), and [backend performance](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/47520097081) passed. [Automatic non-forced beta promotion](https://github.com/VeiglbergTech/OpenSigWeave/actions/runs/47520097047) succeeded, and beta-push Tests/Security/Postfix passed. `dev`, `beta`, `main` reported `protected: true`, with six active rulesets. These are **historical exact-SHA facts, not a pass claim for later documentation commits**.

**NO-GO for production.** Issues [#14](https://github.com/VeiglbergTech/OpenSigWeave/issues/14), [#34](https://github.com/VeiglbergTech/OpenSigWeave/issues/34) and [#36](https://github.com/VeiglbergTech/OpenSigWeave/issues/36) remain open. No stable release, real Mailcow testing or `main` change is authorized.

## Four evidence states

1. **Implemented** — inspected source/installer and its stated boundary at a pinned SHA; not proof of actual outbound delivery.
2. **CI-tested** — successful automated job and artifacts linked to *that same SHA*; synthetic Mailcow and disposable Docker are not the real mailserver.
3. **Isolated actual Mailcow tested** — separately authorized version-pinned environment, authenticated SMTP transcript (including DATA/EOM response), queue IDs, redacted final recipient `.eml`, attachment SHA-256, independent DKIM result and verified recovery. Comprehensive Release-2 proof **pending**.
4. **Production approved** — explicit maintainer sign-off after all P1 acceptance cases, ruleset enforcement/key rotation, final immutable image provenance gate and restore drill. **No Release-2 production approval.**

Historical isolated `2026.11-alpha` observations are not new Release-2 candidate evidence. Every R2-01…R2-26 case in the [numbered matrix](RELEASE_2_ACCEPTANCE_MATRIX.md) remains subject to explicit acceptance, even when related CI passed.

## Current implementation versus remaining proof

| Area | Implemented source and baseline CI | Pending actual acceptance / constraint |
|---|---|---|
| Core, rules, signatures | FastAPI, PostgreSQL, `core/engine_service.py`, catalog, groups, schedules; unit, PostgreSQL and concurrency tests | SMTP end-to-end multi-domain selection and idempotence |
| Native Mailcow | Authenticated Submission → Postfix → Rspamd → OpenSigWeave Lua → Engine API. Rspamd Lua, managed setup, guard, MIME/parser and synthetic host policy tests | Real Mailcow listeners, SMTP result, delivery/DKIM, failures, update and recovery |
| Failure Policy | Global Enabled/Disabled; domain Signature required; durable offline policy snapshot; CI negatives | True DATA/EOM 4xx, authenticated listener and incoming port-25 isolation |
| System-generated mail | Source-aware authenticated service account opt-in and exclusion logic | Exact real SOGo/calendar, internal Mailcow routes; no universal systemmail support |
| MIME and clients | Plain/HTML, nested multipart, protected-message skip, CID opt-in and binary attachment fixtures | SOGo/Thunderbird/Outlook final raw MIME, screenshots, hashes, DKIM |
| Identity/security | Local recovery admin, OIDC/Authentik/LDAP, domain roles, CSRF, secure cookies, certificate verification; CI auth/security checks | Real directory/IdP certificate, outages, revocation and role tests |
| UI / editor | Alpine.js, pinned self-hosted CKEditor, Jinja/branding/schedules, browser Playwright; CSP **report-only** | Manual UI and email-client rendering review |
| Deployment | One non-root application container plus PostgreSQL; read-only rootfs and managed updates; disposable Docker smoke and migrations | Real host fresh/upgrade/rollback and cold cross-host restore |
| Native portal HTTPS | `scripts/native_ports.py`, `scripts/web_runtime.py`, `compose.native-https.yaml`; persistent SAN self-signed X.509 cert, redirect; unit + real disposable TLS Docker/restart smoke | Interactive real host 80/443 or fallback ports, IPv6/firewall, trust/renewal, existing proxy migration |
| Backup/restore | Encrypted age archive, manifest, backup rules, disposable Docker restore | Independent cross-host restore. **Native `opensigweave-tls` volume separately preserved** |
| Performance | Bounded single-instance backend and app benchmarks | Actual load SLA/hardware limits; no released multi-instance guarantee |
| Adapter boundary | `core/adapter_contract.py` internal capability/outcome types and tests | NO public stable adapter SDK. Postfix Milter/Submission Gate and Stalwart remain experimental |

**Accepted residual risk:** if Rspamd is healthy but all OpenSigWeave Lua enforcement modules are absent, it can accept unsigned email even under Enabled + Signature required; a module health probe or alert cannot enforce SMTP rejection.

**Optional IMAP Sent Items:** [#33](https://github.com/VeiglbergTech/OpenSigWeave/issues/33) is separately scoped; SMTP signing does not replace a client-saved IMAP Sent Items copy. It is not automatically a Release-2 gate.

## Verified paths and safe example commands

| Task | Command | Caveat |
|---|---|---|
| Validate existing configuration | `./generate_config.sh --check` | Read-only; never print protected `.env` |
| Inspect effective Compose | `docker compose config --quiet`; `docker compose ps` | Read-only; avoid expanding secrets with unredacted `docker compose config` |
| Fresh native HTTPS test install | `./install.sh --native-https` | **State-changing**, only on a separately authorized disposable host; explicit interactive port choice and confirmation |
| Fresh proxy-mode test install | `./install.sh --proxy-mode` | **State-changing**; preserves external HTTPS termination and loopback bind |
| Read certificate fingerprint | `docker compose exec -T opensigweave python scripts/web_runtime.py --certificate-status` | Requires running native HTTPS container; prints only public certificate SHA-256 and expiry |
| Review update eligibility | `./update.sh --check` | Check pinned installed version and recovery journal |
| Stage, plan | `./update.sh --prefetch`; `./update.sh --dry-run` | Prefetch changes local cache; verify source SHA, image, volume ownership and backup |
| Activate, restore, rollback | `./update.sh` or installed version-matched managed rollback | **State-changing; not authorized here**; require separate backup, approval and isolated drill |

Never run historical full-stack Submission-Gate rollback scripts merely because older docs mention them. Distinguish Mailcow `status` (read) from `sync`, `prepare`, `activate` and service restarts (change). Review actual installed paths and service names for the pinned version; do not copy credentials/tokens or unredacted SMTP data into CI.

**Native HTTPS:** existing proxy installations retain their HTTP loopback upstream and `APP_PORT` when `APP_WEB_MODE` is absent. Fresh native installs validate separate host HTTP/HTTPS ports, map internally to 8085/8443 and persist certificate and private key in `opensigweave-tls` (`/app/tls/server.crt`, `server.key`). Do not assume normal app backup includes this TLS volume or reuse its key for separately planned adapter mTLS. Self-signed certificates require deliberate trust and have no automatic renewal. The native HTTP redirect only preserves fixed safe paths (`/login`/`/setup`; otherwise `/`) and deliberately discards query strings; an initial HTTP request is **not encrypted** and must not contain credentials.

**Future isolated acceptance, only after separate authorization:** pin exact SHA and final image digest; run read-only host and port inventory; verify encrypted backups and recovery key; inspect dry-run diffs, migration journal and ownership; prepare disposable sender/recipient accounts; obtain explicit approval before any changes; collect redacted SMTP/MIME/UI/DB/DKIM artifacts; rehearse rollback and restore. No production release without final published immutable GHCR **registry manifest digest**, full Trivy HIGH/CRITICAL including unfixed CVEs, CycloneDX SBOM and provenance review (#36). A successful local image scan is not this gate.

See [MAILCOW_RSPAMD_INTEGRATION.md](MAILCOW_RSPAMD_INTEGRATION.md), [MAILCOW_SYSTEM_MAILS.md](MAILCOW_SYSTEM_MAILS.md), [MAILCOW_FAILURE_POLICIES.md](MAILCOW_FAILURE_POLICIES.md), [CLIENT_COMPATIBILITY.md](CLIENT_COMPATIBILITY.md), [NATIVE_HTTPS.md](NATIVE_HTTPS.md), [UPGRADE.md](UPGRADE.md), [CROSS_HOST_RESTORE_DRILL.md](CROSS_HOST_RESTORE_DRILL.md), and [RELEASE_2_ACCEPTANCE_MATRIX.md](RELEASE_2_ACCEPTANCE_MATRIX.md).

**Next:** Prompt 22 is read-only candidate freeze/preflight. It may return NO-GO if P1 issues remain; it cannot authorize Mailcow modifications or stable release.
