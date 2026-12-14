# External policy mount — implementation checkpoint (Prompt 02)

See [universal adapter lifecycle](UNIVERSAL_ADAPTER_LIFECYCLE.md).

The mount helper now participates in the pinned seven-file distribution.
The existing prepare stage checks the default Compose project and conflicts,
retains the old policy layout, and records the helper hash. Activation
fetches an authenticated policy into the external root-owned directory,
journals the existing timer state, stops the old units, creates the
OSW-owned canonical override, updates only the managed Rspamd block and
timer, and recreates only rspamd-mailcow. It checks the actual mounted
directory, project identity, Rspamd configuration and worker read-only
access. Repeated activation with intact state refreshes policy without
container recreation. Old Mailcow policy bytes are retained. Owner drift
is not treated as evidence of policy validity.

The new journal records runtime recreation intent and recover restores
the prior files, reconciles the container and reinstates timer state.
An old untrusted policy is neither copied nor chowned. The original
snapshot schema remains readable. New same-layout update rollback retains
the active external policy instead of restoring stale policy bytes.

**Remaining gates:** complete migration-aware explicit uninstall and
rollback from external to legacy layout; currently these operations
refuse rather than perform an unsafe rollback. Same-layout rollback
runtime recovery also needs full fault-injection coverage. Confirm the
default override on a real Mailcow update/recreation, directory atomic
visibility and runtime ownership, and actual fail-open/fail-closed
SMTP. These are not established by fixture tests. No live server changes
or release publication have been performed. Existing foreign overrides
are refused, not overwritten.
