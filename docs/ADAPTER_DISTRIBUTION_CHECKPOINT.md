# Independent adapter distribution — phase 04 checkpoint

The first implementation introduces a separate signed package format in
`scripts/adapter_package.py`. No release is published by this change.

- Independent SemVer identities, e.g. adapter-mailcow-rspamd-0.1.0-beta.
  The example is not an existing release. Stable and beta are separate.
- Canonical JSON, deterministic tar/gzip, exact ten-file inventory,
  bounded reads, sizes, SHA-256, modes and source commit.
- Detached Ed25519 signature via system OpenSSL; initial trust is the
  independently pinned SHA-256 of Ed25519 SubjectPublicKeyInfo DER.
  A public key supplied by a release is never trusted by itself.
- Monotonic sequence and bounded issued/expiry timestamps are signed.
  Exact compatibility profiles include engine/API, policy contract,
  host components and a source-commit-specific test run ID. No default
  production profile is invented; the evidence references still require
  validation by the release gate.
- No tar.extractall; files are verified in memory against a strict
  allowlist. Reject duplicate JSON/member names, traversal, links,
  devices, extra entries, oversized/decompression payloads and tampering.
- Offline tests generate temporary Ed25519 keys; no production key is
  generated or stored in Git.

The distribution module adds fixed-origin bounded anonymous GitHub downloads,
published channel and exact tag/commit checks, asset digests, versioned protected
staging, and persistent per-channel monotonic acceptance. A retry of the exact
accepted manifest is permitted; a lower sequence, lower or reused version, or
changed bytes under the same identity is refused. No execution occurs in these
helpers.

Publisher trust is implemented in adapter_trust.py: a one-time independently
pinned Ed25519 public key, protected atomic local record, and old-key-signed
rotation with strictly increasing generation and bounded expiry. Rotation
never resets release history. Lost-root recovery is deliberately not automatic.

Remaining phase 04 work: integration of these helpers into the installed
manager, actual compatibility detection
and evidence validation, stable/main and beta/beta publication gate in the
existing release workflow. The manager
still uses the existing local pinned source path until these are wired.
Production signer and independent root approval are operator prerequisites.
No live tests, release publication, or beta promotion.
