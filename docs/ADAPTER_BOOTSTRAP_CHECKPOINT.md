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

Remaining: attach the generated bootstrap to the gated adapter release,
bind its digest to the signed manifest and produce the short verified
download command. Phase 06 will integrate approved bootstrap identity
and command generation into Configure Mailserver. No release published,
no live host changes, no beta promotion.
