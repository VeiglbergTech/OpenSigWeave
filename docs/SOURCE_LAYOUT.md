# Python source layout and compatibility

The active runtime stays a FastAPI application using the existing
top-level Python import names (for example `backup_engine` and
`signature_storage`). This refactor **moves the helper implementation
files** from the repository root to `src/`, but intentionally does **not**
rename their modules, rearrange Alembic migrations or change API contracts.

## Files deliberately left in the root

`main.py`, `models.py`, `database.py` and `auth_config.py`
are kept at their previous paths for application startup and existing
references. `Dockerfile`, `requirements.txt`, `alembic.ini`,
`compose*.yaml`, `.env.example` and the public shell scripts stay
in place because deployment, update tooling and existing installation
contracts refer to those names and locations.

## Python import path

For a standalone local shell, from a checked-out repository:

```bash
PYTHONPATH="$PWD:$PWD/src" python -m unittest discover -s tests -v
```

For manual scripts that import helper modules, export
`PYTHONPATH="$PWD:$PWD/src"` first.

The Docker image sets `PYTHONPATH=/app:/app/src`; GitHub Actions
jobs set the checkout and `src` directories; root installer, updater,
configuration generator and backup-key exporter set it before invoking
their Python entrypoints.

Because module names are unchanged, imports such as
`import backup_engine`, `from signature_renderer import ...`,
and `mock.patch("backup_engine.function")` continue to resolve to
the same logical modules.

## Deployment and safety

- The source move does not alter root public shell commands.
- The root Compose files and image/release-bundle manifests remain stable.
- Existing Alembic migration history and encryption / rollback semantics
  are unchanged. `backup_locations.local_root` preserves its previous
  fallback relative to the repository root.
- A live SMTP/DKIM proof or a real existing-install update still requires
  a separately authorized isolated test environment; CI simulation is not
  that evidence.
- Do not continue moving import-sensitive files without verifying Python,
  shell, Docker, database migration, backup/restore and SOGo/Rspamd tests
  on the exact same Git commit SHA.

## Current root inventory

See [root layout review](SOURCE_LAYOUT_AUDIT.md) for the dated issue #49 inventory,
classification and remaining verification requirements.
