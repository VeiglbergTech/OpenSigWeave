# OpenSigWeave CI architecture and promotion guarantees

For the **current seven workflow files**, their job names, dispatch inputs,
test coverage and runtime expectations, see [CI_WORKFLOWS.md](CI_WORKFLOWS.md).
The older lists of standalone `promotion-policy.yml`, `benchmark.yml` and
`web-benchmark.yml` workflows were superseded during consolidation.

## Source and release boundaries

The only development integration branch is `dev`. Source tests and security
audits run on pushes and pull requests to `dev`, `beta` and `main`.
A source check succeeds for **one exact commit SHA**, not for an earlier
SHA, a related branch or the workflow's displayed name alone.

`beta` advances only by verified automatic non-forced fast-forward;
`.github/workflows/auto-promote-beta.yml` performs verified fast-forward
promotion from `dev` to `beta`. It must not create commits, use force, merge,
rebase, or promote an unrelated tree. `scripts/auto_promote_beta.py` checks
the current `beta...dev` range, ancestry, and successful exact-SHA source
push checks. When that cumulative range requires standalone Postfix Milter
compatibility or backend benchmarks, the real (not merely skipped)
conditional jobs must pass on the same SHA.

A `[no-beta-promotion]` commit intentionally opts out of automatic
promotion; it does not authorize an operator to update `beta` manually.
The GitHub App token for promotion is scoped to the required repository
permissions and must never be exposed to untrusted pull requests.

`main` is updated only by a manually authorized `beta` pull request.
The promotion-policy job resides in `tests.yml`, not in a separate
workflow. Passing source CI does not authorize a release, a tag or image
publication. See [BRANCH_STRATEGY.md](BRANCH_STRATEGY.md) and
[RELEASE_PROCESS.md](RELEASE_PROCESS.md).

## Current workflow inventory

| File | Purpose |
| --- | --- |
| `tests.yml` | Full application, migrations, backup/restore, browser, release and protected-main promotion-policy tests |
| `security.yml` | Dependency, static, CodeQL, secrets-history and container/file audits |
| `postfix-milter-compat.yml` | Scoped standalone Postfix/Milter integration |
| `backend-benchmark.yml` | Scoped disposable PostgreSQL backend benchmark |
| `auto-promote-beta.yml` | Verified exact-SHA dev-to-beta fast-forward |
| `diagnostics.yml` | Rspamd integrity and opt-in load/performance diagnostics |
| `release.yml` | Explicitly gated container publishing and verified installer attachment |

## Verification, failure handling and limits

- A workflow containing a skipped **required** heavyweight job is not
  successful proof for a change that requires that job.
- Check GitHub live Rulesets and required job names before changing
  protection. Repository text cannot certify server-side protection.
- Do not remove the exact-SHA security gate or downgrade CodeQL findings.
- Full-history Gitleaks and documented migration compatibility are required.
- The intended fast dev/beta turnaround is an optimization goal, never a
  reason to skip required checks or loosen failure behavior.
- Tests use disposable Docker/PostgreSQL where indicated. This does **not**
  prove live Mailcow/SOGo MIME, sender authorization, SMTP or final DKIM.
- Document non-runnable acceptance gates accurately; do not report them as
  passed from synthetic fixtures or unit tests.

The [seven-workflow reference](CI_WORKFLOWS.md) documents how to run
the available CI jobs without relying on removed workflow filenames.
