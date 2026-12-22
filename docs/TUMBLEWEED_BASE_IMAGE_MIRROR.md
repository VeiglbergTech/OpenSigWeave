# Retained openSUSE Tumbleweed base image

## Why the mirror is required

The upstream `registry.opensuse.org/opensuse/tumbleweed` registry still serves
its mutable `latest` tag, while several previously recorded immutable digest
references returned HTTP 404. This explains the repeated build failures: the
image bytes were no longer addressable by the old digest. The observations do
not establish the registry's exact garbage-collection policy.

Production Docker builds use the private, digest-pinned GHCR mirror recorded in
[`security/tumbleweed-base-image.json`](../security/tumbleweed-base-image.json).
The mirror copy must preserve the official OCI index and its AMD64 and ARM64
child digests exactly. No build or release uses a floating base-image tag.

## Registry and workflow requirements

Before enabling image builds, a registry administrator must provision
`ghcr.io/veiglbergtech/opensigweave-tumbleweed-base` as a **private** package and
grant `VeiglbergTech/OpenSigWeave` package read access. Configure the
`tumbleweed-base-mirror` Actions environment with required maintainer review
and two secrets: `OSW_TUMBLEWEED_MIRROR_WRITE_TOKEN` and
`OSW_TUMBLEWEED_MIRROR_WRITER`. The first must be authorized to write only the
mirror package and the second is its matching registry username. The
refresh job's workflow token remains read-only; the protected environment
credential is used only for the mirror copy. Configure the base package's
repository access as read-only for `OpenSigWeave`, so release jobs that can
publish the application image cannot push to the base package. Test and build
jobs receive read access only.

GHCR package administration is outside the repository. Administrators must
disable automatic cleanup for this package and restrict package deletion to
the smallest trusted administrator group. The lock catalog is append-only:
pin updates retain all previously adopted digests. CI checks every digest in
that catalog on each multi-architecture image build and fails if any manifest
or platform child is missing or changed. The repository cannot inspect or
enforce GHCR package ACL, cleanup, token scope, or administrator settings, so
those settings must be established and reviewed before the mirror can be called
durable.

## Verified refresh procedure

1. A maintainer selects the exact digest currently returned by the official
   openSUSE `latest` reference and dispatches **CI - Security Audits** from the
   protected `dev` branch with that digest. The protected environment approval
   is required before the write job starts.
2. The workflow re-reads the official tag and exact digest over TLS, verifies
   the index body hash and both Linux architecture child manifests, then copies
   every platform with `skopeo copy --all --preserve-digests` to a new
   digest-derived tag. Existing tags with conflicting content are rejected.
3. The trusted workflow signs an in-toto provenance statement with GitHub
   Actions OIDC and Cosign. The statement records the official source digest,
   mirror digest, and both platform digests. The workflow verifies its own
   signature and uploads a redacted receipt.
4. A reviewed source change updates `Dockerfile` and the lock catalog together,
   keeps prior digest records, and points the build to the new mirror digest.
   AMD64, ARM64, SBOM, vulnerability, RPM signature, and image hardening gates
   must all pass before promotion.

The scheduled upstream watch reports digest drift but cannot pin a new upstream
digest automatically. An unmirrored or unattested candidate is not an allowed
base for a security PR. Use `scripts/tumbleweed_base_mirror.py refresh` only
from the protected workflow path; never copy directly from a mutable tag into
a production Dockerfile.

## Checks and failure handling

`scripts/verify_tumbleweed_base_mirror.sh` authenticates with the job's
read-only token, verifies every retained index and platform digest, and checks
the current Cosign attestation against the exact trusted workflow identity.
Failures include the registry operation and digest context without exposing
credentials. The check runs before Docker builds in tests, security scans, and
release image jobs. Existing Zypper repository signature checks, SBOM
generation, vulnerability scans, non-root image checks, and release manifest
verification remain required.

If the mirror is missing or inaccessible, do not fall back to upstream or a
floating tag. Provision the private package and its read policy, then run the
reviewed refresh procedure. If a retained digest is missing, preserve the lock
and package state. Re-run the exact-digest copy only if the official source
still serves that digest; otherwise restore the exact index and layers from an
independent approved registry backup. The provenance receipt is verification
evidence and does not contain image data.
