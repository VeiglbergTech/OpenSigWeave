# OpenSigWeave – agent instructions

This file is the starting point for AI coding assistants and contributors.
Read `README.md`, `docs/README.md`, `docs/BRANCH_STRATEGY.md` and
`docs/CI_WORKFLOWS.md` before making changes. Verify instructions against
the live source and GitHub rulesets; documentation may describe historical releases.

## Branches and collaboration

- `dev` is the only integration target for development changes. Use a short-lived
  task branch and a pull request to `dev` when appropriate.
- Merge all feature, bugfix and refactoring pull requests targeting `dev`
  using GitHub **Rebase and merge** (`merge_method: rebase`). Preserve the
  individual, meaningful commits in linear history; do not squash or create
  a merge commit for these pull requests. If rebase is blocked, resolve the
  conflict and revalidate the updated head; do not switch merge methods without
  explicit maintainer approval. This rule does not change release promotion.
- NEVER push directly to `beta` or `main`. Verified `dev` -> `beta` promotion
  is performed solely by the existing GitHub App workflow, as a non-forced
  fast-forward after exact-SHA checks. `main` requires a separate manually
  authorized release PR from `beta`.
- Do not disable checks, change branch protection, force-push, or modify release
  publishing permissions as a workaround. Keep the maximum of seven regular GitHub Actions workflows plus one
  manually dispatched documentation screenshot workflow.
- Coordinate shared files and open pull requests before starting broad
  refactors. Keep feature work isolated so another contributor can review it.
- Recheck current GitHub branch heads before merging; never assume a previously
  observed successful CI run applies to a different commit.
- A green CI run does not mean real Mailcow/SOGo acceptance, successful DKIM,
  production readiness or release approval.

## Runtime architecture and stable paths

- FastAPI/Python and PostgreSQL/Alembic form the application.
- Mailcow uses the Rspamd Lua integration; Postfix Milter and Stalwart adapters
  are experimental. Preserve MIME/CID, signed/encrypted-message and attachment
  safety boundaries and correct fail-closed behavior.
- The helper modules moved from the repository root into `src/` retain their
  original Python import names through the configured Python module path.
  Preserve that compatibility for Docker, CI, root wrappers, and local development.
  Do not silently drop or rename these public-to-the-runtime import names.
- Keep `install.sh`, `update.sh` and `generate_config.sh` usable from the
  repository root. They delegate to managed implementations under `scripts/`.
- Treat root `compose*.yaml`, `Dockerfile`, `requirements.txt`,
  `alembic.ini` and environment example as deployment interfaces.
  Any move requires audited migration and release-bundle compatibility.
- Never delete, squash or reorder applied Alembic migrations.
- Do not discard historic security allowlist records needed to scan complete
  Git history, or historical acceptance evidence.

## Security and verification

- Preserve deny-by-default role enforcement, OIDC/LDAP safety, local emergency
  admin, CSRF, trusted hosts, secrets validation, key and backup handling,
  update integrity, and rollback gates.
- Do not commit credentials, private keys, live mail, user attributes,
  unredacted logs or other sensitive material.
- Run targeted tests for each changed component and the available full
  regression suite. The primary Python entry point is
  `PYTHONPATH="$PWD:$PWD/src" python -m unittest discover -s tests -v`. Review the exact commands in
  `.github/workflows/tests.yml` for Lua, JavaScript, Docker and browser checks.
- Do not mark live SMTP, DKIM, cross-host recovery or production integration
  as tested solely because synthetic CI passes.
- Do not delete tests or reduce security assertions to make CI green.

## Repository cleanup policy

- Audit the real users of a file before moving or deleting it, including
  dynamically built paths, CI filters, shell entry points, release bundles,
  Docker COPY, docs links and installed checkouts.
- Prefer moves and narrow edits over speculative deletions.
- Preserve external documented paths or supply a tested compatibility
  migration. Treat old released versions and existing installations as clients.
- Document what was moved, removed or left untouched and why, with CI results.
- Release `beta` through its existing promotion path only; never perform a
  manual "catch-up" merge or ref update.

### Infrastructure Privacy

- Never publish private infrastructure identifiers, including internal hostnames, 
  FQDNs, IP addresses, usernames, or environment-specific identifiers.
- Sanitize issues, pull requests, comments, commit messages, documentation, 
  test fixtures, logs, screenshots, and CI artifacts before publication.
- Use neutral placeholders such as `test-host`, `example.com`, or
  `affected Beta deployment`.
- Perform a privacy review before publishing or pushing changes.
  If uncertain, redact the information.

- Before publishing any issue, PR, review or comment, pass the proposed text
  through `python3 -m scripts.privacy_check --text` on standard input and
  review it manually. Before pushing, check the outgoing commits and enable
  the local pre-push hook where available. Never pass private identifiers as
  command-line arguments or publish the local denylist. The CI check cannot
  prevent the first publication; follow [the privacy runbook](docs/INFRASTRUCTURE_PRIVACY.md).
- Agents MUST preflight the complete exact outgoing text, including issue edits,
  PR titles/bodies, review replies, comments and release notes, before calling
  any GitHub publication tool. Preflight every distinct edit or submission; a
  previous successful scan does not authorize later generated text. Check attached
  files, logs, screenshots and artifacts separately before uploading. Sanitized
  summaries must never embed raw sensitive evidence.
- A GitHub connector, browser upload or cloud agent does NOT run the local hook.
  Use a private draft and the same scanner before API writes; review the final
  payload and never use an API write to bypass a failed scan. CI happens after
  GitHub receives the content and cannot prevent disclosure.
