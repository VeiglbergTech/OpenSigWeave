# External policy mount — implementation checkpoint (Prompt 02)

This is the first implementation checkpoint, not a completed migration.
See [universal adapter lifecycle](UNIVERSAL_ADAPTER_LIFECYCLE.md).

The new scripts/mailcow_policy_mount.py provides root-owned directory checks,
an exclusive canonical docker-compose.override.yml creation, effective Compose
JSON validation, conflict detection, managed override hash verification,
and running-container mount verification. It does not modify original
Mailcow files, auto-adopt existing overrides or log interpolated Compose
configuration. The policy mount is a directory bind with read_only true
and create_host_path false.

Only the canonical docker-compose.yml layout without a foreign override
is supported by this primitive. Any other layout is refused rather than
overwritten. Mailcow documents this override name; its current upstream
update.sh uses ordinary Compose config/down/pull/up calls. This is source
evidence, not a real update/recreate acceptance test.

No existing installer path has been switched yet. Before activating this
feature, the existing prepare/activate/rollback/recover transaction must
incorporate the override and its ownership digest, legacy/current policy
paths, durable migration journal, timer stop/start coordination, authenticated
fetch of the new policy, and actual container recreation and verification.
An old Mailcow-owned policy must not be reclassified as trusted simply by
copying or chowning it. Use a fresh authenticated fetch when prior ownership
is not trusted. Preserve the old policy and rollback compatibility.

Next implementation checkpoint: wire these primitives into the pinned
installer distribution and installer state/transaction schema with backward
compatibility; extend test_mailcow_setup.py and perform isolated Compose
fixture checks. No live acceptance or production readiness is claimed.
