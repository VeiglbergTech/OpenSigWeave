# Universal adapter manager — phase 03 implementation checkpoint

The generic CLI is implemented in scripts/osw_adapter.py and delegates to
the explicit MailcowLifecycle implementation in scripts/mailcow_lifecycle.py.
The flat scripts layout is intentional for the existing Git-free distribution:
the installed files can later be siblings in a protected runtime directory.
The public mail data-plane adapters remain separate.

Commands: install, update, check, status, verify, repair, rollback, backup,
uninstall, sync, doctor, version, recover. Local sources must be independently
verified by the administrator and supplied with a pinned revision and the
existing source manifest. No arbitrary download, publisher signature claim,
automatic upgrade, or assertion that a different commit is newer. A different
revision requires explicit unordered-revision acknowledgement. Signed
package metadata, version ordering and online acquisition belong to phase 04.

Generic layer: root-only private configuration (adapter/root/channel),
explicit consent, one-to-one binding, local nonblocking lifecycle lock,
bounded/redacted JSON for read commands, stable exit codes, protected local
backup envelope with digest. Mailcow layer delegates to the existing
prepare/activate, state, policy, transaction, rollback and recovery routines.
Repair restores missing immutable files only when their original recorded
hashes match the verified source; modified or untracked files are refused.

Current checkpoint invocation from a protected, independently verified
source tree: sudo python3 scripts/osw_adapter.py version
and sudo python3 scripts/osw_adapter.py status --mailserver-root /opt/mailcow-dockerized.
The shared adapter_lock.py now participates in the pinned eight-file
installer distribution. The current legacy CLI, generic CLI and managed
policy synchronization use the same host lock; nested synchronization
inherits a verified descriptor rather than deadlocking. Old installed
timer/installer releases predating this lock still need an explicit
quiescence/migration procedure. The manager does not yet publish the
global osw-adapter entry point or its runtime. These are remaining
phase-03 gates. No live server changes or beta promotion.
