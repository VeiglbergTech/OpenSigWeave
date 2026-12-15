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

Remaining phase 04 work: bounded GitHub release downloads and tag
provenance; persistent high-water marks and trusted key provisioning/
rotation; protected versioned staging and manager integration; actual
compatibility detection and evidence validation; stable/main and
beta/beta publication gate in the existing release workflow. The manager
still uses the existing local pinned source path until these are wired.
Production signer and independent root approval are operator prerequisites.
No live tests, release publication, or beta promotion.
