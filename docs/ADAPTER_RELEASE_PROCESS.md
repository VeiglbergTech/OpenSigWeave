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
key and fingerprint independently to administrators and Engine deployments. Set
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
the configured channel that matches its exact authenticated host and Engine
profile. `sudo osw-adapter update` performs the explicit
review/approval flow; no unattended installation is scheduled. An exact
`--release-version` remains supported and is required for repair. The
latest selection is not GitHub's Engine latest alias. Only a successfully
authenticated but incompatible release may be skipped. A signature, metadata,
expiry, download or other integrity failure never authorizes an older release. The installed
release receipt is distinct from the anti-downgrade acceptance history;
older installations or a local rollback may correctly report an unknown
installed adapter version until a new signed install is verified.

## Engine-side automatic selection

The Engine obtains its release version and source revision from the deployed
image's OSW_RELEASE_TAG and OSW_RELEASE_SHA. Calendar beta releases select
beta adapter releases; stable releases select stable adapters. Unversioned
or alpha builds are not eligible. The administrator saves the Mailcow
directory and HTTPS Engine endpoint; release versions and fingerprints are
not editable in Configure Mailserver.

Provision the release publisher **public** key and its independently
verified DER SPKI SHA-256 once in the protected Engine deployment .env
(or equivalent environment):

- OSW_ADAPTER_PUBLISHER_PUBLIC_KEY_B64: base64 of the independently obtained
  Ed25519 public PEM file, on a single line.
- OSW_ADAPTER_PUBLISHER_KEY_ID: the independently verified lowercase SHA-256
  of that public key's DER SubjectPublicKeyInfo.

These are public trust anchors, not the release signing private key. Never
download an unknown key and accept its own claimed fingerprint. Recreate
the Engine container after provisioned trust changes. Do not copy test keys.
The official publisher has not been provisioned by this development change.

The Engine verifies each candidate's signed, unexpired manifest, immutable
tag/source identity, live-acceptance digest and bound asset metadata before
selecting the highest compatible SemVer. Only verified incompatible releases
can be skipped, with a bounded discovery limit. A fresh, bound host profile
from an explicit local check can narrow selection; without one only Engine
compatibility is established. Host reports cannot establish publisher trust.
Release metadata is cached for up to five minutes, never beyond its expiry;
negative results are cached briefly. The regular system-status endpoint does
not fetch release assets. The copy action rechecks saved settings and current
selection. Missing trust, no published compatible version or invalid
metadata blocks generation rather than using legacy manual pins.

The fourth asset is the generated `<adapter-release-id>.bootstrap.py`.
The signed manifest binds its size and SHA-256. The Engine derives the copy
command's bootstrap hash from that independently authenticated manifest.
On the target host the bootstrap still checks the exact pinned digest before
execution; the manager validates the full signed package, actual compatibility
and persistent anti-downgrade state. No private signing key is contained in
the bootstrap. Do not equate Engine-only compatibility with SMTP acceptance.
