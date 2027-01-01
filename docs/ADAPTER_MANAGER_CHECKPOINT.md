# Universal adapter manager — phase 03 implementation checkpoint

The generic CLI is implemented in scripts/osw_adapter.py and delegates to
the explicit MailcowLifecycle implementation in adapters/mailcow/mailcow_lifecycle.py.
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
The shared adapter_lock.py, generic manager and Mailcow lifecycle backend
now participate in the pinned ten-file installer distribution. A journaled
root-owned launcher at /usr/local/bin/osw-adapter uses isolated Python,
checks runtime ownership before imports, and refuses a foreign launcher.
The existing Mailcow runtime/secret/state paths remain in place for
backward compatibility; relocation to versioned package directories is
deferred to phase 04. Old tracked policy timers without the common lock
are journaled, disabled and stopped before the runtime changes, then
restored after prepare or recovery. Untracked old units require manual
review. The ordinary timer defers while a transaction journal exists.
A rollback to a pre-manager revision retains compatible management code.
Legacy UI commands explicitly persist the stable/beta channel. No live
server changes or beta promotion.

Limitations: externally run legacy installer versions predating the lock
must not be invoked concurrently. If recovering an interrupted initial
migration before the new launcher is installed, invoke recover using the
same verified source installer. The local package ordering is not trusted
yet; phase 04 implements signed package metadata and distribution.
The disposable root-run CI smoke also executes the actual generated launcher
with real runtime files and a hostile PYTHONPATH, then verifies rejection of
an unsafe writable runtime module. CI and real Mailcow acceptance remain
separate gates.
