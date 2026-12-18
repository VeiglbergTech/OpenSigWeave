# Root layout review — issue #49

## PR #72 after dev integration

The checkout at `f98735c` had 534 files, 24 at root. The layout change
keeps all 534 and moves 12. CI counts the Git index including dotfiles
and symlinks with `python -m scripts.check_root_layout --max-files 12`.

| Destination | Files |
| --- | --- |
| `src/` | main.py, models.py, database.py, auth_config.py |
| `deploy/` | requirements.txt, alembic.ini, .env.example |
| `security/` | .gitleaks.toml, .gitleaksignore |
| `deploy/legacy/` | install.sh, update.sh (release archive inputs) |
| `scripts/` | export_backup_key.sh (invoke as `./scripts/export_backup_key.sh`) |

The archive retains both legacy wrappers, auth_config.py and .env.example
at root. Source installations use [osw.sh](UNIFIED_LIFECYCLE.md).
Existing updaters may load the build overlay after checkout. All Compose
paths, the project directory and volume names therefore stay unchanged.

## Historical review

Snapshot: `220672d8ac150d2ca73fe5973470d48bde048cf6` (dev, 16 December 2026).
Git tree inspection returned a complete, non-truncated listing.

| Metric | Issue #49 baseline | Current snapshot |
| --- | ---: | ---: |
| Tracked file entries | 433 | 477 |
| Directory entries (recursive Git tree) | 22 | 19 |
| Root file entries | 45 | 23 |
| Documentation files | 74 | 86 |
| Workflow files | 7 | 8 (seven regular and one manual screenshot workflow) |

These are snapshot counts, not a claim that all growth or reductions were caused by PR #48. Baseline directory counting methodology was not independently reproduced.

## Root file classification

| Paths | Classification / keep rationale |
| --- | --- |
| `install.sh`, `update.sh`, `generate_config.sh`, `export_backup_key.sh` | Stable shell entrypoints. Each resolves its checkout root, sets root/src PYTHONPATH and delegates to a scripts/ implementation. |
| `main.py`, `models.py`, `database.py`, `auth_config.py` | Runtime import/startup compatibility; retain until a tested package migration. |
| `Dockerfile`, `compose.yaml`, `compose.build.yaml`, `compose.native-https.yaml`, `requirements.txt`, `.env.example` | Deployment/build interfaces. Dockerfile copies requirements and source tree, configures PYTHONPATH, invokes migration and runtime scripts. |
| `alembic.ini` | Migration tool configuration; preserve revision history and lookup behavior. |
| `.dockerignore`, `.gitignore`, `.gitattributes` | Tool configuration with root-relative behavior. |
| `.gitleaks.toml`, `.gitleaksignore` | Security configuration and historical scan evidence. |
| `README.md`, `LICENSE`, `AGENTS.md` | Repository entry documentation, license and contributor instructions. |

All 23 root files have identified roles; no additional root deletion is justified by this inventory alone.

## Remaining work

- Inspect static and dynamic references throughout Python, shell, Compose, workflow filters, release manifests, installer/updater and documentation before any further moves.
- Map and validate public documentation links before reorganizing the 86 documentation files.
- Prove fresh install, existing installation update, rollback, migrations, backup/recovery and release packaging on the exact candidate commit.
- Verify isolated live Mailcow/SOGo SMTP, recipient DKIM and cross-host restore separately from CI.
- Preserve the approved seven regular workflows and one manual screenshot workflow.

This review does not certify full dependency coverage or complete issue #49.
No source paths were moved or deleted by this phase.
