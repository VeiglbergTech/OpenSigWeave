# Engine-owned adapter distribution (transition)

This is a non-installable intermediate state for PR #57. The draft and
automation exclusions remain mandatory. No adapter publication is authorized
by this document.

The new core/adapter_manifest.py inventories only the four existing Mailcow
Lua sources in the trusted Engine tree. It derives Engine identity from the
existing release environment and emits exact-commit raw.githubusercontent.com
URLs, per-file SHA-256 and size, and a content hash independent of commit
and channel. A changed Engine commit alone is not an update requirement;
the channel must remain unchanged and compatibility must still be checked.

The authenticated Engine manifest endpoint is intended for the new host
lifecycle only. The inventory is explicitly installable=false until the
verified shell bootstrap, build-time integrity binding, and host compatibility
checks are implemented. It is not a production release or acceptance proof.

## Transition inventory

- Keep structured validation, save/discovery separation, Engine identity,
  authenticated status, domain policy and MIME handling.
- Replace package selection and bootstrap command generation with a
  manifest-backed selection and a hash-verified shell script.
- Migrate local configuration and status fields without losing valid host
  preferences. Distinguish desired and applied configuration revisions.
- Preserve safe file ownership, mount checks, rollback and transaction recovery.
- Remove independent signing, publication jobs, package archives, publisher
  keys, SemVer and discovery once their callers are replaced. Existing
  legacy components remain operational in this intermediate commit.
- Remove global launcher, Python host lifecycle and systemd integration
  only with the replacement lifecycle and migration in place.
- Retain generic Engine release, promotion and security gates unchanged.

## Remaining interface work

Use authenticated GET /api/v1/engine/adapter-manifest (source inventory),
GET /api/v1/engine/adapter-config (desired settings and revision),
POST /api/v1/engine/adapter-status (reported applied revision and state),
and the existing domain-policy endpoint (dynamic policies). Configuration
and status schema changes require coordinated host and backend tests.
No automatic software update or channel switch is permitted.

The inventory alone does not establish host compatibility, SMTP/DKIM
acceptance, immutable build provenance or successful installation.
