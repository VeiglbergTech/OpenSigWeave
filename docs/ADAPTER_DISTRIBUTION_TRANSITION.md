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
verified shell bootstrap and host compatibility checks are implemented. It is not a production release or acceptance proof.

## Build-time integrity

The Docker build writes the canonical inventory to the root-owned, read-only
/usr/local/share/opensigweave/adapter-manifest.json outside the application's
writable tree. Supported stable and beta builds must have an exact source
revision. Alpha and unversioned builds do not generate release inventory.
The authenticated endpoint checks the frozen record against current Engine
identity and local source bytes, and returns HTTP 503 on missing or inconsistent
metadata. It never regenerates the trusted record at runtime. The existing
protected Engine build provenance remains the trust boundary; this record
does not independently attest the checkout or claim host compatibility.

## Transition inventory

- Keep structured validation, save/discovery separation, Engine identity,
  authenticated status, domain policy and MIME handling.
- Production target selection now reads only the verified build manifest;
  it does not contact GitHub Releases, require a publisher, or select a
  separate adapter version. Installation commands remain disabled until
  the replacement shell lifecycle is implemented. Historical signed-release
  discovery is retained only as an explicit test fixture.
- Migrate local configuration and status fields without losing valid host
  preferences. Distinguish desired and applied configuration revisions.
- Preserve safe file ownership, mount checks, rollback and transaction recovery.
- Independent adapter publication and signing jobs, their publication CLI
  and publication-only tests have been removed. Engine releases no longer
  require a separate publisher key. Existing Engine release approval and
  provenance checks remain in place.
- Keep the old signed-package reader, publisher validation, bootstrap and
  host manager temporarily for existing installations and explicit legacy
  regression fixtures. The Engine no longer selects their releases. Remove those remaining callers together with their replacements.
  No independent adapter release can be published by the current workflow.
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
