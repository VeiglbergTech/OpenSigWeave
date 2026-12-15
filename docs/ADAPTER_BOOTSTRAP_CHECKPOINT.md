# Universal signed adapter bootstrap — phase 05 checkpoint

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

Phase 06 integrates the approved bootstrap identity and command generation
into Configure Mailserver. The administration API stores only non-secret
settings, requires independent pin confirmation, and never executes the
command. The clipboard action is available only for saved settings. The approved bootstrap hash must come from an
independent trusted release approval, not solely from the download origin.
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
