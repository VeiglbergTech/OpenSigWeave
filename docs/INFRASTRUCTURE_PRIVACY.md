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

The existing Tests workflow runs the same scanner as a lightweight prerequisite
for its required test jobs on pushes and pull requests (including PR title/body
edits), before installing dependencies. It checks each introduced commit, including content removed
by a later commit, and the net change. The scanner exits 1 on a recognized
pattern, 2 when the scan cannot be completed, and 0 otherwise. Its output
contains only fixed category names and counts; no matching values, paths,
raw lines or PR text. No private denylist is passed to CI.

Generic rules flag inventory-style host labels, non-placeholder shell prompts,
The guard additionally checks explicit hostname/FQDN fields, account/login
fields, and decodes bounded percent, HTML and Unicode escapes and explicitly
tagged short Base64 text. It checks adjacent wrapped lines and rejects
unscannable binary diffs. These are heuristic detections; arbitrary private
FQDNs in ordinary prose can still resemble public URLs.

common internal DNS suffixes, non-generic home-directory account names, likely
IP addresses and configured private literals. Public upstream URLs and synthetic
examples are not blanket-blocked. Arbitrary real domains/account names and
ambiguous public IPv4 strings cannot always be recognized without a private
denylist. Review false positives against the actual data privately; never print
the matched text in a public log. Use standards-based synthetic fixtures or a
narrow, reviewed rule correction rather than disabling the check.

This is a defense-in-depth text check, not a proof of anonymization:
Unmarked Base64, encrypted archives, arbitrary obfuscation, splits
across unrelated changes, screenshots, rendered attachments and old GitHub
comments remain outside guaranteed coverage. Review every externally
published artifact separately; no scan implies a privacy certification.
 binary
files, screenshots, encoded/obfuscated identifiers, rendered output, unrelated
historical commits, existing issue/comment revisions and external caches are
not covered. GitHub receives pushed commits and issue/PR submissions before
any Actions run, so CI can stop integration but cannot undo disclosure. The
local hook and pre-publication review are essential. If a disclosure occurs,
redact visible content and separately investigate GitHub revision history,
Git objects, artifacts, forks and caches; do not repeat the disclosed value
in the remediation report.
