# OpenSigWeave GitHub CI

The development/release branches are `dev`, `beta`, `main`; a historical archive is not a release channel. Changes land on `dev`. Tests and Security scan must pass for the exact `dev` push SHA. Cumulative `beta...target` changes additionally require actual, successful Postfix compatibility jobs or the disposable backend benchmark **on that same SHA** when relevant. The Engine/Web performance measurements remain informative, not release thresholds. `beta` advances **only by verified automatic non-forced fast-forward**; `main` only by a manually authorized `beta` pull request after real beta testing. See [branch policy](BRANCH_STRATEGY.md).

## Workflows

| Workflow | Purpose |
| --- | --- |
| tests.yml | Python, JavaScript, shell, actionlint, migrations, Docker, browser and backup/restore regression |
| security.yml | Dependency audit, Bandit, Gitleaks history scan, Trivy filesystem/image, CodeQL and exact-SHA open CodeQL finding gate |
| postfix-milter-compat.yml | Always emitted on dev pushes: fast read-only beta-to-dev scope, expensive Postfix/PyMilter compatibility jobs only for cumulative relevant changes; PRs still use path filters |
| promotion-policy.yml | Manual beta to main PR proof: beta ancestry in dev, exact beta commit dev CI, and matching PR preview tree |
| auto-promote-beta.yml | Force-free fast-forward from verified dev SHA to beta, with zero merge/squash/rebase commits |
| backend-benchmark.yml | Always emitted on dev pushes: fast cumulative scope, real disposable PostgreSQL backend benchmark only when relevant; exact-SHA job-success required for beta |
| benchmark.yml | Informative filtered Engine performance benchmark; manually requested stress run |
| web-benchmark.yml | Informative filtered browser performance baseline; no fixed latency release SLA |

Beta is advanced by Git refs PATCH with force=false, only if its previous commit is an ancestor of the exact successfully tested dev commit and the head commit does not contain `[no-beta-promotion]`. An opted-out commit intentionally leaves beta behind; manual catch-up is forbidden. No PR merges, new commit objects or history rewrites occur during routine promotion. An installed GitHub App mints a short-lived, repository-scoped installation token for the fast-forward ref update. Unlike GITHUB_TOKEN updates, this triggers beta push CI. Exact-SHA dev push Tests + Security scan are mandatory; beta CI does not replace them.

To prevent a multi-commit bypass, `scripts/auto_promote_beta.py` compares the **current beta tip** with the candidate dev SHA, verifies merge-base ancestry and rejects ambiguous or truncated (300-file) comparisons. Both optional workflows create a fast, read-only scope run on **every dev push**, not only file-filtered pushes; only relevant cumulative changes run expensive jobs. The promotion gate independently recalculates the cumulative scope, requires complete exact-SHA `push` runs and checks the **actual heavyweight job conclusions**, not merely the overall workflow success. A green workflow containing skipped relevant jobs fails closed. If beta changes between scope and promotion, the decision is invalid and must be recomputed. The protected-main `scripts/verify_promotion.py` is similarly tightened once reviewed and merged to main; until then the old main verifier remains active. Engine/Web benchmarks are informational, not unconditional release blockers.

## Required administrative setup

1. Install the **GitHub App on VeiglbergTech/OpenSigWeave** (creating an App and its secrets alone is insufficient). App repository permissions: **Contents read/write**, **Actions read-only**; no Pull requests or Administration permission is needed. Store both Actions secrets `CI_PROMOTION_APP_ID` and `CI_PROMOTION_APP_PRIVATE_KEY` (complete PEM key). The workflow requires both and fails closed if token creation or installation is missing; it never moves main.
2. Repository Settings -> Actions -> General: keep default GITHUB_TOKEN read-only (the workflow uses a separate short-lived App token for beta writes); check organization restrictions. No automatic beta pull request creation or approval is needed. Keep fork PR tokens read-only, without secrets, and approval for untrusted contributors.
3. Repository Settings -> Rules -> Rulesets (or Branches): protect **main** with a PR from beta, required human review, and passing Tests, Security scan, and Promotion source and CI gate checks. Disallow direct pushes, bot bypasses, force pushes and deletion. Protect **beta** against force push and deletion; if restricting direct writes, allow the dedicated installed App to fast-forward beta as the only approved actor. A mandatory PR rule on beta without an explicit App bypass will block the direct fast-forward automation. Check real check names and do not require path-filtered jobs that can be skipped.
4. Repository Security -> Advanced Security / Code scanning: verify whether default CodeQL setup duplicates Advanced Setup from security.yml. Keep Advanced Setup and its security-extended queries; only remove duplicate default setup after Advanced Setup has a working analysis. Do not treat a green CodeQL job as proof of zero security alerts.
5. Repository Settings -> Environments: no deployment approval gates on ordinary CI; keep explicit manual approval for any production release/publishing environment. The current `main` publishing workflow **still runs on a self-hosted runner**; its replacement on `dev` cannot be assumed active until an explicit, reviewed `beta -> main` PR lands. Restrict self-hosted runner groups to trusted workflows only, remove repository access for untrusted PRs, and keep production signing/publish credentials off ordinary CI.

## Troubleshooting

Inspect workflow event, branch, exact SHA, failed step, and merge preview tree. A 403 means missing permissions or a ruleset denial, not a reason to bypass security. Use the code scanning alerts page to individually review findings by rule, severity, file, line and exploitability; compare huge PRs against the base branch to separate old and new findings. Full benchmark artifacts are generated only for relevant changes or explicit manual runs.

**Not managed by repository code:** branch rulesets, required checks, and access restrictions are GitHub settings. **Live verified state (5 December 2026):** `dev`, `beta`, `main` all report `protected: true`, with six active branch/tag Rulesets. Old API checks from 22 November describing unprotected branches are historical. The beta ruleset permits the dedicated automation integration, **not** normal manual PR merges. The main ruleset requires a PR/CI with zero mandatory approving reviews; explicit maintainer approval and live beta evidence remain separate requirements. See [Prompt-19 branch protection audit](RELEASE_2_BRANCH_PROTECTION_AUDIT.md) for precise rules, admin follow-up, and prohibited claims.

## CodeQL warning gate

Security scan has a dev-push-only CodeQL findings gate. It requires fresh CodeQL analyses for the exact commit and checks open medium/high/critical security alerts on dev using GitHub's code-scanning API. Any unresolved alert or API/ingestion failure blocks automatic beta promotion. An administrator must investigate and fix or individually justify the findings; do not disable analysis to make the gate pass. The gate needs GITHUB_TOKEN security-events:read. When CodeQL Default Setup duplicates Advanced Setup, keep only one verified active scanning configuration.

## Normal Mailcow versus experimental Postfix research

The normal Mailcow path uses Postfix's existing Rspamd Milter and the
OpenSigWeave Lua adapter. The optional standalone proof-gate/Milter research
and its path-scoped heavyweight compatibility tests must not be required by
the normal Mailcow installer or unrelated promotions. Every dev push gets
a lightweight cumulative-scope check, but real experimental Postfix jobs
only run and gate beta when Postfix-specific source changed in the
unpromoted beta-to-dev history. Do not turn a second Mailcow enforcement
layer into a Release-2 prerequisite.

`main` still carries an older publishing workflow; draft PR #37 has not
reached `main` and is not release approval. Keep #14, #34 and #36 open until
their independent acceptance conditions have actually passed.


## Release-2 quality gate and evidence (Prompt 20)

The Release-2 test pyramid, P1 negative cases and still-pending live
acceptances are cataloged in [RELEASE_2_QUALITY_GATES.md](RELEASE_2_QUALITY_GATES.md).
The **machine-readable** requirement/test/expected-failure matrix is
[release2_test_coverage.json](release2_test_coverage.json).

`tests.yml` validates that matrix **before** expensive Docker jobs, runs
the coverage self-tests and SMTP/MIME corruption checks early, and after
the full Docker/backup/browser/regression suite emits a
`release2-quality-<exact-SHA>` artifact. It includes a SHA-256 of the
matrix, per-test-ID job ownership and explicit pending live states.
This artifact confirms the Tests workflow stage reached its successful
reporting step, **not** that `security.yml`, conditional experimental
Postfix or backend benchmarks, real SMTP delivery or DKIM passed.
The existing automatic beta gate must separately verify exact-SHA CI
run and actual job conclusions for every cumulatively relevant workflow.
Missing, canceled or skipped **required** checks are never successes.
