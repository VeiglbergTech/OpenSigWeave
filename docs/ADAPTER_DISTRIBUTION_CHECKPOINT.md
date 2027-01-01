# Independent adapter distribution — phase 04 checkpoint

The first implementation introduces a separate signed package format in
`scripts/adapter_package.py`. No release is published by this change.

- Independent SemVer identities, e.g. adapter-mailcow-rspamd-0.1.0-beta.
  The example is not an existing release. Stable and beta are separate.
- Canonical JSON, deterministic tar/gzip, exact thirteen-file inventory,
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

The installed manager includes these modules and accepts an exact signed
release through --release-version. trust-init requires an independently
obtained key fingerprint; trust-rotate requires the prior key's signature.
After trust is configured, hash-only install/update/repair and the old
installer prepare entry point are refused. Compatibility is collected from
local OS/Python/systemd/Compose/Mailcow/Rspamd probes and an authenticated
Engine compatibility endpoint. A signed exact profile is mandatory. The
current implementation needs an existing protected Engine key for this
probe; initial key provisioning and first signed install UX are phase 05.
The existing launcher's bytes are retained for rollback compatibility;
the new siblings are checked before importing. A rollback predating the
signed manager retains its compatible management runtime.

The existing release.yml now has a manual independent adapter gate and a
separate signing/publication job. The immutable adapter tag must already
exist at the exact current protected main (stable) or beta (beta) commit;
exact push CI and all mandatory test jobs must be successful. The signer
rechecks those gates after environment approval, compares the independently
built archive digest and requires an approved live acceptance receipt. Assets
are uploaded into a draft, verified by digest, then published without
changing the Engine's latest release. No automated tag creation or release
from PRs. See ADAPTER_RELEASE_PROCESS.md for operator prerequisites.

Exact release selection and bounded automatic channel-head discovery are
supported. With publisher trust configured, check and update select the
highest SemVer published in the configured channel unless an exact
--release-version is supplied. No fallback on a failed newest release.
A separate local installed-release receipt is written only after verified
activation; acceptance history alone cannot claim installation. Local
rollback/uninstall discard the receipt but retain the high-water mark.
Production signer and independent root approval are operator prerequisites.
No live tests, release publication, or beta promotion.
