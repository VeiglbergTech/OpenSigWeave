# Release 2 — GitHub Rulesets, CI privileges and promotion audit (Prompt 19)

**Read-only inspection:** 5 December 2026, repository
`VeiglbergTech/OpenSigWeave`. The branch metadata at inspection:
`dev=aaef5db0678a267b58042aecce38deb95e7ee893`,
`beta=4d0755ee747f77f6714465a794fe4338ee663c63`,
`main=33dc846915adb7d27e7993e162612590c35b962f`.
Later development-only commits do not change these recorded audit inputs.
GitHub endpoints `GET /branches/{branch}` report `protected: true`
on all three. No actual user permissions or denied push were exercised.

## Active repository Rulesets (verified, not guessed)

| ID | Name / scope | Rules and actors observed |
| --- | --- | --- |
| [28353927](https://github.com/VeiglbergTech/OpenSigWeave/rules/28353927) | OSW-Branch-Integrity: dev, beta, main | `deletion`, `non_fast_forward` prohibited; no bypass actors |
| [28353952](https://github.com/VeiglbergTech/OpenSigWeave/rules/28353952) | OSW-Dev-Access: dev | `update` restriction, bypass: organization administrators, integration 1144995 |
| [28353982](https://github.com/VeiglbergTech/OpenSigWeave/rules/28353982) | OSW-Beta-Automation: beta | `update` restriction; **only integration 5878386** may bypass (must validate installed App identity against token workflow) |
| [28354103](https://github.com/VeiglbergTech/OpenSigWeave/rules/28354103) | OSW-Main-Release: main | PR, strict required status checks, no bypass, non-FF/deletion; `required_approving_review_count: 0` (**not** an enforced human approval) |
| [28356256](https://github.com/VeiglbergTech/OpenSigWeave/rules/28356256) | OSW-Tag-Creation: all tags | `creation` restriction with organization-admin bypass |
| [28356108](https://github.com/VeiglbergTech/OpenSigWeave/rules/28356108) | OSW-Tag-Integrity: all tags | `update`, `deletion` prohibited, no bypass |

The `main` required checks currently include:
`Promotion source and CI gate`, `unit`,
`Python dependency and source audit`,
`Audit production CKEditor JavaScript dependency tree`,
`Gitleaks full history secret scan`,
`Filesystem vulnerabilities, misconfiguration and secrets`,
`CodeQL (python)`, `CodeQL (javascript-typescript)`,
`Scan built application Docker image`. Check apps are pinned to integration
15368. These are configuration observations, **not** an independent proof
that every required job actually ran.

Classic branch protection details returned HTTP 403
(`Resource not accessible by integration`). The connected GitHub fetch
interface also does not permit reading Actions global permissions, secret
*names*, self-hosted runner inventory or environment protection settings.
**Do not claim these settings verified.** Only workflow source and
historical Actions outcomes were accessible.

## Source and event trust review

- `tests.yml` and `security.yml`: push and PR for dev/beta/main,
  read-only default `GITHUB_TOKEN`, GitHub-hosted `ubuntu-latest`.
  CodeQL security-events write is job-scoped; the dev-only CodeQL alert
  gate needs security-events read and blocks unreviewed open alerts.
- `auto-promote-beta.yml`: **dev push only** (never PR), reads App ID
  and App private key only in the promotion workflow. The token is minted
  using `actions/create-github-app-token` with `Contents: write` and
  `Actions: read`, restricted to this repository. Promotion uses the
  GitHub API `force=false`, no merge/rebase/squash, no main writes.
- Prompt-19 source repair: cumulative `beta...target` compare,
  merge-base ancestry, rename and truncation checks; unconditional
  exact-SHA dev-push scope jobs in conditional Postfix/backend CI.
  Relevant heavy job conclusions must be `success`; a skipped
  or missing job is **not** CI evidence. If beta moves mid-flight,
  the policy must be recomputed; a newer dev SHA cannot use old results.
- `promotion-policy.yml`: PR to `main` only, checks out **protected
  main's verifier**, not the proposed PR code; denies forks and arbitrary
  source refs. The strengthened source-verifier in dev only takes effect
  after the explicit reviewed merge into main; do not claim it controls
  an existing main PR before that.
- `publish-ghcr.yml` currently deployed on **main** still has
  `runs-on: [self-hosted, linux, x64]` with `packages: write` on
  a protected stable-tag push. Its `dev` successor runs on GitHub-hosted
  runners and uses an environment `ghcr-release`, but is **not** yet in
  `main`. Do not authorize stable tags or production publication based on
  the new dev workflow alone.
- `publish-release-installer.yml` exists on dev but not on main.
  It uses a protected publishing environment in the source reviewed;
  actual environment reviewers and bypass policy remain unverified.
- `benchmark.yml` (Engine) and `web-benchmark.yml` run disposable,
  informative benchmarks; they are not hard latency SLAs.
  Experimental standalone Postfix compatibility is required **only**
  if that source changed cumulatively, never as an extra Mailcow Milter
  installation requirement.

## Mandatory administrator follow-up before Issue #34 closure

1. **Rules -> Rulesets -> OSW-Main-Release:** review and enforce human
   release approval, preferably at least **one independent approving
   review** and most-recent-pusher restrictions if a reviewer is
   available. Current required approval count is **0**. A sole
   maintainer cannot approve their own PR; decide how independent
   approvals are staffed rather than silently making `main` unmergeable.
   Keep mandatory status checks strict and require the source-policy
   check, not a check from an untrusted workflow identity.
2. **Rules -> Rulesets -> OSW-Branch-Integrity/Beta/Dev:** confirm
   no force pushes/deletion; verify beta integration **5878386** is the
   actual dedicated App used by automation. Reject manual beta writes;
   preserve only the specific App bypass and dev's explicitly authorized
   development integration. Reassess the broad **OrganizationAdmin**
   bypass on dev and all superuser abilities.
3. **Settings -> Actions -> General:** verify default GITHUB_TOKEN
   read-only, `workflow permissions` not globally write, no fork
   pull-request secret forwarding, no write tokens on fork PRs,
   approval required for untrusted contributors, and no
   `pull_request_target`/privileged workflow that checks out PR code.
4. **Settings -> Actions -> Secrets and variables:** verify App ID and
   App private key exist and are accessible **only** by trusted
   dev-push promotion, and are protected from untrusted PR events.
   Confirm any release/package/signing credentials are isolated in
   `ghcr-release` or a similarly restricted environment. Do **not**
   record or print secret values.
5. **Settings -> Actions -> Runner groups:** list actual available
   self-hosted runners and scope them to trusted repositories and
   workflows only, with no untrusted PR code. Audit credentials and
   workspace isolation. `main` still uses a self-hosted tag publisher;
   block stable tags until the hardened replacement and
   environment approval can be reviewed and moved to main by a
   separately authorized manual PR.
6. **Settings -> Environments -> ghcr-release:** enforce required
   reviewers / deployment branch and tag constraints, disallow
   bypass if feasible, and validate scoped release-only credentials.
   This configuration was **not** accessible through the connector.
7. **Historical Engine keys:** the repository secret-history exceptions
   and green Gitleaks reports do **not** prove remediation.
   Inventory all installations where previously published Engine keys
   could have been used; rotate them via supported process, revoke
   old keys, verify adapters reconnect without outputting values,
   and record the completion (operator, timestamp, affected hosts).
   This cannot be done from a repository-only source review.
8. **Non-destructive protection validation:** use Ruleset Insights /
   organization audit logs to confirm denies for an unapproved
   identity and successful documented fast-forward by the authorized
   promotion App, with actor and exact SHA evidence. A local
   `git push --dry-run` does **not** validate server enforcement.
   **Do not** weaken rules or try destructive pushes against
   beta/main/production just to create proof.

## Acceptance checks

On every proposed target dev SHA, verify four things before `beta` moves:
the beta-to-target **cumulative diff and ancestry** are valid; source
Tests and Security scan are exact-SHA successful; if any relevant
Postfix/backend file changed in that cumulative diff, **all named
heavy job conclusions** on that exact SHA are successful; and the
beta ref is still the originally assessed beta tip. A missing,
canceled, truncated or skipped required result blocks.
`beta` may advance only via the scoped App with `force=false`;
a later read of both branches must match the verified SHA. No
direct write to `main` or stable release is involved.

CI test commands:

```bash
python -m unittest tests.test_auto_promote_beta tests.test_ci_scope -v
python -m unittest tests.test_verify_promotion -v
python -m unittest discover -s tests -v
```

**Status:** source changes on dev are testable; external administrator
settings, authorized bypass validation, exact-SHA automated beta
fast-forward and Engine credential rotation are independent release
acceptance tasks. Keep Issues #14, #34 and #36 open.
