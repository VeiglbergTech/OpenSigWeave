# Infrastructure privacy before publication

The repository is public. Do not copy real hostnames, FQDNs, IP addresses,
usernames, personal mail, raw configuration or unredacted logs into it.
Prefer `test-host`, `example.com`, `example.test` and documentation IP ranges.

## Before publishing

Run the following from the repository root. Prepare proposed issue/PR titles,
bodies, review comments and other text in a **private, non-tracked** file,
then scan it without putting its contents on the command line:

```sh
python3 -m scripts.privacy_check --text < /path/to/private-draft.txt
python3 -m scripts.privacy_check --staged
git fetch origin dev
python3 -m scripts.privacy_check --range origin/dev HEAD
```

A passing result is not approval to publish: manually review the sanitized
text, attachments, screenshots, logs and artifact contents before posting.
Do not paste raw evidence into an issue or PR and rely on CI to clean it up.

### Agent and API publication

Agents must preflight the complete **final text payload** before every
GitHub create or update call for issues, PRs, reviews, review replies,
comments and release notes. The scan must be run in a private checkout with
the local denylist when present. Keep the drafts outside the tracked tree
and tool arguments. A successful scan of an earlier draft does not authorize
later generated edits. On a scan error or detection, stop publication.

Check staged changes and outgoing commits before git pushes or direct
contents-API writes. For API uploads, inspect the proposed path and contents
privately before the tool call. Sanitize generated logs and capture artifacts
at their source, then review the actual files (including screenshots).
The text scanner cannot certify binary or rendered content.

CI sees new commits and edited PR metadata only after GitHub has received
them. It cannot preflight issue submissions, issue comments, PR review
comments, later comment edits, or external deployment logs. API writes,
browser uploads and cloud agents do not invoke local Git hooks. Agents
must explicitly perform pre-publication checks for these paths.


### Local pre-push protection

Check whether a custom hook path is already configured:

```sh
git config --get core.hooksPath
```

If none is configured and there are no existing hooks to preserve, enable
the versioned hook for this checkout:

```sh
git config --local core.hooksPath scripts/git-hooks
```

If existing hooks are in use, integrate the privacy check into them instead
of replacing them.

Confirm the hook is active and executable in each checkout:

    test -x scripts/git-hooks/pre-push
    git config --show-origin --get core.hooksPath

For the packaged setup the configured hooks directory should be
`scripts/git-hooks`. Existing hooks must explicitly chain the
privacy check; Git uses one hooks directory. A Git command can disable local
hooks, so do not treat them as an unbypassable security boundary.

The hook checks outgoing branch/ref names, every outgoing
commit message, added lines and changed paths. New branches are checked
against the locally fetched remote development ref; if a comparison cannot
be established, the hook refuses the push. GitHub API/browser writes and
other checkouts do not execute this local hook. Do not bypass it.

### Private denylist (optional, recommended)

Enter deployment-specific identifiers, one literal per line, in the file
`osw-privacy-denylist` inside the directory returned by
`git rev-parse --git-common-dir`. Use a private editor and restrict access to
the file (mode 0600 on Linux). The scanner reads this file automatically if
present, including from linked worktrees. Matching is case-insensitive.
The scanner refuses symlinks or group/world-readable private denylist
files (on POSIX systems) instead of silently using an unsafe file.

Never track this file, upload it, or copy its contents into command arguments,
CI settings exposed to untrusted PR code, or public diagnostics.

## CI enforcement and limits

The existing Tests workflow runs the scanner as a prerequisite for its required
jobs on pushes and pull requests, including PR title/body edits. It inspects
each introduced commit (including later-removed content), net changes,
commit messages, changed paths and PR metadata. A recognized pattern exits
with status 1; input errors or unsafe denylist files exit 2. Diagnostics show
only fixed rule names and counts, never matching text, paths or private values.
No private denylist is supplied to untrusted CI code.

### Line-fingerprint allowances

Only six previously reviewed, synthetic source lines in
`tests/test_privacy_check.py` and `scripts/privacy_check.py` have exact
SHA-256 line fingerprints scoped to their corresponding paths. GitHub's
**Squash and merge** creates a new commit SHA, so commit IDs cannot be used to
recognize the same historical lines during a subsequent `dev` push.
The check uses the complete normalized line (after trimming leading/trailing
whitespace) and its specific file path as the allowance key, in both individual
commit diffs and the cumulative diff. It leaves that line in every scan and
suppresses only the `ip-address` finding for its one known synthetic IP token.
The private denylist and every other rule still evaluate the original content,
including joined adjacent-line and decoded views. No file-wide, directory-wide,
IP-range, commit-range or new-identifier exemptions are granted. A different
line, changed address or different path still fails. `--text` and `--staged`
never use these Git-history-only exceptions.

These fixed, already-public examples are not approval to add real deployment
details to source files. Updating the fingerprints requires separate review
of the literal source in private and fresh adversarial regression tests.

A recovery PR may contain `[no-beta-promotion]` in its final commit
message. After a rebase merge, that marker prevents automatic Beta
promotion for that `dev` push. Required exact-SHA push CI still must pass;
any later release promotion requires a separately approved eligible commit
and the existing unmodified promotion workflow.

The scanner flags common private DNS suffixes, inventory-style hostnames,
shell prompts, explicit hostname/FQDN and account fields, home-directory
accounts, likely IPv4/IPv6 addresses and configured private literals. It also
checks adjacent line wraps, selected URL-percent/HTML/Unicode escapes and
explicitly marked short Base64 text. Unscannable binary Git diffs are blocked.
Public upstream URLs and standards-based placeholders are not blanket-blocked.

It is a heuristic text filter, not an anonymization certificate. Arbitrary
unmarked FQDNs, isolated user names, ordinary public IPv4 strings, arbitrary
Base64 payloads, complex obfuscation, split identifiers across separate edits,
encrypted files, screenshots and rendered artifacts require private review.
An introduced binary diff is rejected, but its contents are not understood.
The local denylist is optional and is never included in public CI.

GitHub publishes pushed commits and issue/PR contents before GitHub Actions
runs. CI can block integration and promotion; it cannot reverse publication.
It does not inspect existing comments, comment edits, unrelated historical
commits or external logs and caches. A failed scan must be corrected before
the next publication attempt; do not disable the gate or publish raw evidence.

If sensitive material was already posted, sanitize visible content and
investigate revision history, retained Git objects, uploaded artifacts, forks
and caches privately. Do not reproduce the identifier in a remediation report.
