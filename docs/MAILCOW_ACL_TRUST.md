# Mailcow ACL trust-boundary diagnostics (Issue #66)

The adapter bootstrap operates with root privileges. Existing Mailcow ownership,
mode bits and ACLs are **never** modified by the installer. A root-owned directory
is not automatically safe merely because the owner is root: an access or
inherited default POSIX ACL may let a non-root identity replace descendants,
including code, Compose overrides, and sensitive adapter state.

The protected-path preflight checks each ancestor, refuses symlinks/non-directories
and group/other writable mode bits, and inspects Linux POSIX access/default ACLs.
It reports the **specific failing path**, whether the failure comes from a mode
bit, access ACL or inherited default ACL, and the offending UID/GID category.
Only root itself is automatically trusted. A group called `root` or an empty
supplementary group membership list does not prove that no other process can
hold that GID. Arbitrary administrator acknowledgement is insufficient.

For the reported WAL-TEST-01 ACL layout (mode 0775 and a named user granted rwx),
**the existing Mailcow tree cannot safely be treated as a protected root
execution/storage boundary**. Do not remove its ACLs or chmod it as a hidden
installer side effect. Do not bypass this gate with `--yes` or an undocumented
allowlist. A future complete repair must first isolate all root-executed code,
secrets, checkpoints, and activation metadata in root-only storage **outside
replaceable Mailcow ancestors**, then verify reference/activation races and
migration/rollback semantics with install/update/repair regression tests.

This diagnostic patch does not claim that relocation or beta live verification
is complete. Treat an OSW-BST-002 refusal as a safety failure, not an instruction
to weaken the Mailcow permissions.
