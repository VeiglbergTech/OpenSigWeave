# External policy mount — implementation checkpoint (Prompt 02)

See [universal adapter lifecycle](UNIVERSAL_ADAPTER_LIFECYCLE.md).

The mount helper participates in the pinned seven-file distribution.
Prepare checks the default Compose project and conflicts, retains the
old policy layout, and records the helper hash. Activation fetches an
authenticated policy into the external root-owned directory, journals
the existing timer state, stops the old units, creates the OSW-owned
canonical override, updates only the managed Rspamd block and timer,
and recreates only rspamd-mailcow. It checks the actual mounted directory,
project identity, Rspamd configuration and worker read-only access.
Repeated activation with intact state refreshes policy without recreation.
Old Mailcow policy bytes are retained. Owner drift is not proof of validity.

The new journal records runtime recreation intent; recover restores
prior files, reconciles the container and reinstates timer state.
An old untrusted policy is neither copied nor chowned. The original
snapshot schema remains readable. Same-layout rollback retains the
latest external policy. Cross-layout rollback is permitted only to an
activated prior layout for the same Engine, with an independently
validated legacy snapshot equivalent to the active external policy,
including after container recreation. If ownership drifts again or
policy differs, refuse or retain the recovery journal. Keep the
mount-aware management runtime across a successful cross-layout rollback
so the old management code cannot strand the new recovery journal.
Explicit uninstall removes only proven managed resources and restores
reviewed manual configuration; if legacy policy is involved it must
be equivalent and trusted. Keys and historical backups remain local.

CI also includes a disposable real Docker Compose mount smoke using the
already-pinned PostgreSQL Alpine image with a simulated legacy ownership
rewrite. It exercises worker access, root write refusal, restart, recreation,
and atomic policy replacement without a restart; it is not actual Rspamd.

Remaining acceptance: GitHub CI on exact commit, actual default override
inclusion during real Mailcow update/recreation, directory atomic
visibility and runtime ownership, and fail-open/fail-closed SMTP on
an authorized staging host. No live server changes or release
publication have been performed. Existing foreign overrides are refused,
not overwritten. The initial legacy layout has the known ownership
defect; reverting to it is deliberately not allowed if the safety
checks fail. These fixture tests do not certify Mailcow production.
