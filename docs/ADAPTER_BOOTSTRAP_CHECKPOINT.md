# Universal signed adapter bootstrap — phase 05 checkpoint

> Historical checkpoint: the independent publication workflow is retired.
> The legacy reader remains temporarily for migration and regression tests;
> see [the transition](ADAPTER_DISTRIBUTION_TRANSITION.md). Do not publish
> or provision a publisher for the new architecture.

The bootstrap is generated as a deterministic, self-contained Python
release asset from the exact reviewed management modules and pinned
publisher public key. The caller must independently verify its SHA-256
before execution, using isolated system Python (-IB). No curl pipe, Git
checkout, user-controlled import path or secret command-line argument.

The bootstrap chooses install for absent/explicitly adopted legacy,
update for managed/migration-required, refuses conflicts, and requires
explicit repair or recovery for damaged/interrupted installations. An
existing root, release channel and publisher pin cannot silently change.
First-time publisher trust initialization requires an independent pin and
explicit consent, before package acquisition. It remains configured if
the later install is cancelled; no mailserver settings change on that
cancellation. Runtime modules are extracted into a root-private temporary
directory and removed after execution. The manager uses the same host lock.

A new Engine key is obtained only by masked TTY or an explicitly supplied
protected root-owned 0600 file, kept in memory through authenticated
compatibility and package verification, then stored after the recovery
journal is written. Existing keys are reused, not overwritten. A failed
prepare restores prior secret presence/absence. No secret is passed in
argv or output. Old manual installers retain their legacy behavior before
publisher trust is provisioned.

The release job builds the bootstrap from the same exact approved source,
binds its SHA-256 and size to the signed manifest, and publishes it as
the fourth verified asset. It reports the bootstrap hash and publisher
pin for independent administrator approval. The command builder in
adapter_bootstrap_command.py generates one shell-quoted sudo command,
with a bounded standard-library downloader, fixed HTTPS origins,
independent SHA-256 check, private temporary staging and an inherited
terminal for masked key entry. The command contains no Engine key and
does not implicitly approve installation or adoption.

Phase 06 originally integrated manual approval of the bootstrap identity.
The automatic release-selection follow-up supersedes this input flow: the
Engine derives the channel from its own release identity and verifies signed
compatibility metadata using independently provisioned publisher trust.
The administration API saves only host settings, and never executes the
command. The copy action requires current verification and saved settings.
See ADAPTER_RELEASE_PROCESS.md for the current publisher trust configuration.
No release published, no live host changes, no beta promotion.

## Security CI false-positive correction

The full-history Gitleaks scan of commit dd7e03f reported one finding in
commit 5585f51, tests/test_adapter_bootstrap.py line 38. The source is a
negative assertion checking that the bootstrap help output contains no
Engine credential assignment, not a credential. The current assertion
retains its exact semantics with a split literal. The single historical
finding is suppressed by its exact fingerprint in .gitleaksignore, not
by excluding a test file, rule, directory or entire commit. All other
history findings remain subject to the existing scanner and failure gate.


## Phase 07: authenticated host status and controlled updates

The existing five-minute policy timer sends bounded JSON status to
`POST /api/v1/engine/adapter-status` over the configured HTTPS Engine origin,
authenticated using the existing Engine key. No new daemon or incoming host
connection is required. Failure of the status API never changes policy-sync
success or failure. Dry runs, interrupted transactions and inherited lifecycle
sync calls do not report intermediate activation state. Use the canonical real
Mailcow directory, as the report binds to its SHA-256 rather than exposing it.

The Engine stores one configured installation's self-reported state, last
contact, installed release receipt, local integrity, policy digest and last
successful sync. The host clock is checked within five minutes; out-of-order
reports are refused and reports become stale after 15 minutes. A different
installation ID invalidates the summary until an administrator explicitly
resets the binding after review. The shared Engine credential does not
provide cryptographically unique host identity; this is deliberately not
multi-host attestation, and no status proves SMTP injection or delivery.

Run `sudo /usr/local/bin/osw-adapter check --report-status --json` on an
installed signed host to check the newest signed release in its existing
channel without installing it. For an exact approved target, add
`--release-version <adapter-SemVer>`. The host verifies publisher signature,
release ordering, current compatibility and package integrity. The check is
explicit; without the reporting flag the check remains read-only. Reported
candidate evidence expires after 15 minutes or at manifest expiry and is
invalidated by a different installation receipt, channel or publisher.
A local check never authorizes or installs a release. Current host profile
facts can narrow automatic Engine-side release selection, but do not grant
publisher trust. To apply an update, save the host configuration and execute
the automatically selected verified bootstrap command on the host. The
manager requires local approval, preflight, signed compatibility revalidation,
transactional backup/rollback and final verification. No automatic update,
remote shell, automatic channel switch or implicit downgrade is introduced.

Live Mailcow acceptance remains required before publication. Test clean
installation, explicit legacy adoption, managed update, rollback, crash
recovery, timer heartbeat and same/changed policy synchronization, plus
received SOGo mail, MIME/CID attachments and recipient-side DKIM. CI evidence
alone is not live mailflow proof.
