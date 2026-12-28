# OpenSigWeave documentation

The repository keeps release-, security-, and operationally significant
documents rather than deleting them just because they are historical.
This is the navigation index; source paths referenced by tests and installers
remain stable until an independently tested migration is available.

- [openSUSE Tumbleweed standard runtime migration (Issue #79, draft)](TUMBLEWEED_RUNTIME_MIGRATION.md) — architecture boundary, risk analysis, native CPU architectures, CI and release blockers.

## Install, update and operate
- [Installation and managed updates](INSTALL_UPDATE.md)
- [Minimal published release installation](MINIMAL_RELEASE_INSTALL.md)
- [Minimal host package and verified Beta source (Issue #49)](MINIMAL_HOST_AND_BETA_BUILD.md)
- [Upgrade and rollback](UPGRADE.md)
- [Installation contract](PROJECT_INSTALLATION_CONTRACT.md)
- [Native HTTPS](NATIVE_HTTPS.md)
- [Backup and restore design](BACKUP_RESTORE_DESIGN.md)
- [Backup rule management](BACKUP_RULE_MANAGEMENT.md)
- [Cross-host restore drill](CROSS_HOST_RESTORE_DRILL.md)

- [Python source layout and compatibility](SOURCE_LAYOUT.md)

## Architecture and integrations
- [Application architecture](ARCHITECTURE.md)
- [Engine service](ENGINE_SERVICE.md)
- [Internal adapter contract](INTERNAL_ADAPTER_CONTRACT.md)
- [Mailcow / Rspamd integration](MAILCOW_RSPAMD_INTEGRATION.md)
- [Mail adapter architecture](MAIL_ADAPTER_ARCHITECTURE.md)
- [Universal adapter lifecycle architecture (historical proposal)](UNIVERSAL_ADAPTER_LIFECYCLE.md)
- [Other adapters](ADAPTERS.md)
- [Client compatibility](CLIENT_COMPATIBILITY.md)
- [Mail usage acceptance matrix](MAIL_USAGE_ACCEPTANCE_MATRIX.md)
- [API reference](API.md)
- [Error-code catalog](ERROR_CODES.md)
- [Adapter setup and migration error guide](ADAPTER_ERROR_CODES.md)

## Identity, security and development
- [Identity management](IDENTITY_MANAGEMENT.md)
- [RBAC and provisioning](RBAC_AND_PROVISIONING.md)
- [OIDC roles, per-IdP browser sessions and Stay signed in](OIDC_GROUPS_AND_BROWSER_SESSIONS.md)
- [CodeQL findings triage](CODEQL_TRIAGE.md)
- [Repository security audit](REPOSITORY_AUDIT.md)
- [Branch strategy](BRANCH_STRATEGY.md)
- [CI workflows](CI_WORKFLOWS.md)
- [CI architecture and promotion guarantees](CI_ARCHITECTURE.md)
- [Release process](RELEASE_PROCESS.md)
- [Security-only release train (Issue #82)](SECURITY_RELEASE_TRAIN.md)
- [Mailcow setup repair and OSW-TEST-01 acceptance](MAILCOW_SETUP_ACCEPTANCE.md)
- [Engine-owned adapter distribution transition](ADAPTER_DISTRIBUTION_TRANSITION.md)
- [Mailcow shell adapter lifecycle (acceptance only)](MAILCOW_SHELL_LIFECYCLE.md)
- [Former independent adapter release procedure (historical)](ADAPTER_RELEASE_PROCESS.md)
- [Verified adapter bootstrap (historical)](ADAPTER_BOOTSTRAP_CHECKPOINT.md)

## Release status and evidence
- [Current Release-2 documentation status and blockers](RELEASE_2_DOCUMENTATION_STATUS.md)
- [Numbered release acceptance matrix](RELEASE_2_ACCEPTANCE_MATRIX.md)
- [Rspamd beta live acceptance](RSPAMD_BETA_LIVE_ACCEPTANCE_2026-12-13.md)
- [Implementation progress](IMPLEMENTATION_PROGRESS.md)

The [retired Vue experiment decision](FRONTEND_ARCHITECTURE_EVALUATION.md)
retains historical comparison evidence, not runnable Vue source.

Further design notes, UI audits, performance baselines, and historical
release evidence remain in this directory. They are not all current
implementation instructions: read their dated caveats before relying on them.
