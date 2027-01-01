# OpenSigWeave branch and release policy

**Verified: 5 December 2026.** The active development/release branches are
`dev`, `beta`, `main`. An old archive ref is not a release channel.
GitHub Rulesets, not this file alone, enforce write restrictions.

## Allowed branch flow

| Branch | How it may advance | Preconditions |
| --- | --- | --- |
| `dev` | Maintainer or explicitly authorized development integration; feature, bugfix and refactoring PRs use **Squash and merge** | All code, documentation and dependency changes start here; Tests and Security scan run on the committed SHA |
| `beta` | **Only the scoped GitHub App** used by `auto-promote-beta.yml` | Successful exact-`dev`-SHA Tests, Security scan and relevant conditional CI; fast-forward without force, rebase or merge commit |
| `main` | **Manual, explicitly approved PR from `beta`** (or a verified cherry-picked `security/YYYY.MM-secN` PR per [SECURITY_RELEASE_TRAIN.md](SECURITY_RELEASE_TRAIN.md)) | Green `beta` (or cherry-picked `dev`) push CI, real-world acceptance where applicable, passing promotion-policy gate and required checks, maintainer sign-off |

For security-only CVE releases without unrelated `beta` features, short-lived `security/YYYY.MM-secN` / `security/YYYY.MM.N` branches start from approved `main`, cherry-pick reviewed `dev` security commits (`-x`), forbid schema migrations, and propagate fixes independently into `dev` and `beta`; see [SECURITY_RELEASE_TRAIN.md](SECURITY_RELEASE_TRAIN.md).

### Development pull request merge method

Feature, bugfix and refactoring pull requests into `dev` must use GitHub
**Squash and merge** (`merge_method: squash`). Each merged PR becomes one
commit on `dev`. Do not use Rebase and merge or Create a merge commit for these
PRs. Existing CI and authorization gates remain mandatory. This policy applies
only to PRs into `dev`; it does not alter the exact-SHA, non-forced `dev` ->
`beta` promotion or the manually approved `beta` -> `main` release PR.

`dev` commits containing `[no-beta-promotion]` deliberately skip the
automatic promotion job. A green check on such a commit is **not**
authorization to move `beta` manually. Only a later normally eligible,
fully checked `dev` SHA can be promoted via the existing GitHub App.
Recheck separate `beta` push CI for the exact promoted SHA.

`main` cannot be changed by automatic beta promotion. No automatic release
tags, releases or deployment from development branches are authorized.
The human approval and actual Mailcow/beta testing are mandatory even when
GitHub shows every technical required check as green.

## Repository automation

- `.github/workflows/tests.yml`: tests on pushes and PRs to all three branches.
- `.github/workflows/security.yml`: Python/JS analysis, full-history secrets,
  dependency, filesystem, container-image and CodeQL alert checks.
- `.github/workflows/auto-promote-beta.yml`: exact-SHA, non-forced
  `dev` -> `beta` fast-forward using a short-lived repository-scoped GitHub App token.
- `.github/workflows/tests.yml` includes the `promotion-policy` job:
  validates only `beta` -> `main` pull requests and their source SHA/CI.
- `.github/workflows/postfix-milter-compat.yml`: always has a dev-push
  scope run; real **standalone Postfix** compatibility jobs execute only for
  cumulative relevant beta-to-dev changes. Pull requests retain path filtering.
  It is not a second Mailcow enforcement requirement or a globally mandatory
  heavyweight workflow.
- `.github/workflows/backend-benchmark.yml`: always has a lightweight
  dev-push scope run; disposable backend load jobs execute only when the
  cumulative beta-to-dev changes affect the benchmarked backend. For those
  commits, the gate requires the actual benchmark job to have succeeded.
- `.github/dependabot.yml`: updates target `dev` only.

## Actual GitHub protections (5 December 2026)

All three branches currently report `protected: true`, with six active
repository Rulesets:

- `OSW-Branch-Integrity`: no deletion or non-fast-forward for
  `dev`, `beta`, `main`.
- `OSW-Dev-Access`: the development integration **and organization
  administrators** have bypass rights. The latter is a privileged operating
  exception and requires a separate administrative review.
- `OSW-Beta-Automation`: only the authorized integration can update `beta`
  (no routine PR merge path for `dev` -> `beta`).
- `OSW-Main-Release`: PR and required status checks for `main`; no
  broad bypass. Its configured required-approving-review count is currently
  **zero**. Explicit maintainer approval is therefore an additional process
  requirement, not a falsely claimed GitHub-enforced approving review.
  A reviewer-count change requires GitHub administrator rights and must not
  be silently inferred from `protected: true`.
- `OSW-Tag-Creation` and `OSW-Tag-Integrity`: controlled release tags.

Check Rulesets live before release; older files that described unprotected
branches are obsolete. Do not weaken rules to pass CI.
The 5 December API inspection returned HTTP 403 for classic branch protection
details and denied access to Actions settings/secret/runner inventory.
See [full live audit](RELEASE_2_BRANCH_PROTECTION_AUDIT.md).

## Main release approval

As of this verification, `main` still uses the **older self-hosted GHCR
publisher**. The hardened GitHub-hosted and environment-gated release
workflows are present on `dev`/`beta`, but have not reached `main`.
Draft PR #37 is not an approval to merge or release. Issue #34 remains open,
and Issue #36 separately requires a security scan of the exact **GHCR
registry manifest digest**, not merely a development Docker image.

When real beta acceptance is complete, the maintainer may approve the
`beta` -> `main` PR manually; then validate `main` push CI, sign off
the release, and explicitly authorize release tag/image publication.
Never merge `dev` into `beta` manually, bypass the publishing environment,
or close Release-2 blocker issues based on green source CI alone.

## Verification

1. Read current SHA/Rulesets for all three refs.
2. Match exact SHA to `dev` push Tests and Security scan and the successful
   non-forced promotion job; verify separate `beta` push checks.
3. Investigate skipped or failed promotion without manually advancing `beta`.
4. Keep `main` PRs draft until real test evidence and maintainer approval.
5. Verify protections with safe existing Ruleset Insights or recorded denied
   actions; avoid force-pushes, temporary branches and destructive test writes.
