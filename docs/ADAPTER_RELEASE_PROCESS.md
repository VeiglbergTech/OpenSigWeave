# Independent adapter release procedure

Do not publish from dev or a feature branch. This is separate from Engine
calendar releases and does not change the existing GHCR release process.

## Required protected environment

An authorized maintainer must configure the GitHub environment
`adapter-release` with required reviewers, prevention of self-review,
deployment branches restricted to main and beta, and no administrator
bypass. Store the signing private key **only** as environment secret
`OSW_ADAPTER_SIGNING_KEY`. Never place it in Git, an artifact, a mailserver,
a dispatch input, or a chat. Set environment variable
`OSW_ADAPTER_PUBLISHER_KEY_ID` to the independently verified SHA-256 of
the Ed25519 public key's DER SubjectPublicKeyInfo. Distribute that public
key and fingerprint independently to administrators. Set
`OSW_ADAPTER_RELEASE_ENABLED=true` only after review. The workflow fails
closed if these values are missing. This change does not create or alter
the GitHub environment, keys, or tag rules.

## Live acceptance

A real isolated Mailcow/SOGo acceptance test of the exact source SHA and
each claimed host/Engine combination is mandatory. Archive sanitized
evidence securely and have an operator review it. Do not copy fixture
profiles or mark synthetic CI as live acceptance. Set the environment
variable `OSW_ADAPTER_LIVE_ACCEPTANCE` to the JSON receipt with:

- schema_version: 1; kind: operator-reviewed-live-mailcow
- release_id: the exact adapter tag; source_commit: tested exact SHA
- tests_run_id and security_run_id: successful protected-branch push runs
  for that SHA; accepted_at: UTC Unix seconds (at most 30 days old)
- profiles: one or more objects with facts (exact os_id, os_version,
  architecture, python, systemd, compose, mailcow commit, rspamd,
  engine_version), checks (all required tests with value "pass"), and
  evidence_sha256 (SHA-256 of the archived sanitized live-test evidence).

The required checks are clean_install, legacy_migration, managed_update,
rollback, interrupted_recovery, systemd_lock, policy_mount_recreate,
policy_failure_behavior, sogo_smtp, mime_cid_attachments, recipient_dkim.
The report is an operator attestation, not independently measured live
evidence from GitHub. Reviewers must inspect the real evidence, not merely
the receipt. CI validates the exact push runs and the receipt provenance,
completeness, age, digest and profile structure. The receipt digest is
included in the signed compatibility metadata.

Calculate the receipt pin using canonical JSON (sort keys, no spaces,
ASCII escaping, one trailing newline), e.g. locally:

    python3 -c 'import json,hashlib,sys; print(hashlib.sha256((json.dumps(json.load(sys.stdin),sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")).hexdigest())' < reviewed-receipt.json

## Publish

1. Confirm real acceptance and both successful push workflows on the exact
   current beta or main HEAD. Choose an independent SemVer, with each
   component below 100000; the channel sequence is derived monotonically
   from SemVer, not reset when a key is rotated.
2. An authorized tag maintainer creates the immutable tag at that exact
   SHA: adapter-mailcow-rspamd-<version>-beta for beta or
   adapter-mailcow-rspamd-<version>-stable for main. Do not move a tag.
3. Manually dispatch the existing Release - Publish Container and Installer
   workflow on the matching branch with release_tag and
   adapter_acceptance_sha256. No new workflow is needed.
4. The read-only gate verifies branch, tag, CI and deterministic archive.
   The protected signing job rechecks them, signs with the pinned key,
   uploads all four assets to a draft, checks their GitHub SHA-256
   digests and publishes the draft. It never uses --clobber and sets
   latest=false, so Engine releases retain their existing latest behavior.
5. On a partial upload or failed post-upload gate, leave the draft
   unpublished for an authorized human review. The normal workflow refuses
   an existing draft or release rather than replacing it. Do not
   circumvent tag immutability or reset high-water marks.

No production signer, live receipt or public adapter release is provisioned
by development CI. Expired metadata cannot authorize a new installation;
an already-installed adapter is not disabled just because metadata expires.

## Host-side selection

With independently pinned publisher trust and an existing protected Engine
key, `sudo osw-adapter check --json` selects the newest adapter release in
the configured channel. `sudo osw-adapter update` performs the explicit
review/approval flow; no unattended installation is scheduled. An exact
`--release-version` remains supported and is required for repair. The
latest selection is not GitHub's Engine latest alias. A failure to verify
the selected package never falls back to an older one. The installed
release receipt is distinct from the anti-downgrade acceptance history;
older installations or a local rollback may correctly report an unknown
installed adapter version until a new signed install is verified.

The fourth asset is the generated `<adapter-release-id>.bootstrap.py`.
The signed manifest binds its size and SHA-256. The release job reports
the independently approved bootstrap digest and publisher key fingerprint.
Use those pins from trusted release approval to generate the copy command;
do not obtain a bootstrap and its only trust pin from the same untrusted
response. No private signing key is contained in the bootstrap.
