# Minimal host deployment and isolated Beta build sources (Issue #49)

**Status:** Source-bundle proof of concept in PR #72. The existing managed
Beta host installer and updater still require a verified Git checkout.
Do **not** substitute a downloaded archive for the current host install
or claim that Beta-to-Stable changes are enabled.

## Installed host files

Stable should receive only the versioned, SHA-256-verified host management
bundle (`osw.sh`, `compose.yaml`, optional native-HTTPS Compose overlay,
`.env.example`, host-side manager modules and manifest). The installed
configuration `.env`, private lifecycle journal and metadata, PostgreSQL,
signature, backup, IdP and native HTTPS TLS Docker volumes must survive
updates, repairs and release-channel changes. No app Python source,
migrations, editor dependencies or development Git history is needed on
the host to run a published, digest-pinned Stable application image.

**All new installations require native HTTPS** with confirmed HTTP/HTTPS
port choices. The interactive wizard asks for trusted upstream proxy
IPs/CIDRs (blank for none); trusted proxies are not a substitute for portal
TLS. Unattended first installation fails closed rather than selecting an
HTTP-only mode. Existing proxy-based installations must not be changed
implicitly. HTTPS certificate UI administration is tracked in Issue #87.

## Beta build context (new, not yet deployed)

The experimental `scripts/beta_build_bundle.py` builder packages a
**clean, exact Git checkout revision** without `.git/`, CI workflows,
documentation, tests, local backups or secrets. It admits only a vetted
set of root build inputs and the implementation directories `adapters/`,
`branding/`, `core/`, `identity/`, `migrations/`, `rspamd/`,
`scripts/`, `src/`, `static/`, `templates/`. Retired host-only
mailserver bootstrap tools and excluded branding assets are omitted.

The artifact is deterministic: an exact Git SHA, a strict file inventory
and per-file SHA-256 hashes are included in the manifest. The staging
command requires the **entire archive digest obtained independently**
and the expected revision. It rejects traversal, symlinks, extra files,
duplicates, unapproved paths, unverified hashes and existing destinations,
then stages in an empty private directory; it cannot start containers,
change channels, migrate schemas or clean up anything by itself.

Example CI/release-engineering invocation for a previously approved Beta
commit (the archive digest MUST be published and verified independently
before it is accepted on an installed server):

```bash
revision="$(git rev-parse HEAD)"
python3 -m scripts.beta_build_bundle build \
  --revision "$revision" --output /tmp/opensigweave-beta-source.tar.gz

# Only after independent artifact-digest approval:
python3 -m scripts.beta_build_bundle stage \
  --archive /tmp/opensigweave-beta-source.tar.gz \
  --sha256 APPROVED_ARCHIVE_SHA256 \
  --revision "$revision" \
  --destination /private/osw-staging/beta-build
```

The `Dockerfile` needs the Python application, Alembic migration history,
the CKEditor frontend build inputs, branding, the build-time adapter source
inventory and runtime startup scripts. The Beta host build-context package
must be tested as a real isolated Docker build on amd64 and arm64 before
the installer consumes it. At a channel switch, the old build directory
may only be deleted if a verified successful Stable cutover and backed-up,
journaled, reversible database/filesystem migration prove the Beta
source is no longer needed for repair/recovery. Never delete untracked
user files or foreign directories.

## Next implementation gates

- Release and transport a **signed/approved Beta archive digest**, binding
  the exact promoted source SHA to the immutable artifact.
- Separate common host-tooling and Beta build-only payloads in the installer
  while preserving existing `osw.sh` entrypoints and native HTTPS setup.
- Reconcile no-Git Beta version verification, recovery and rollback with the
  existing Git-based trusted source checks; do not silently weaken either.
- Verify identical image identity, startup, migrations, adapter inventory,
  native HTTPS and source package content on both architectures.
- Only after a verified Stable release exists, test reversible Beta → latest
  Stable → Beta migrations with data written on each channel. Cleanup only
  locally owned, manifest-listed files after final durable cutover.

## Real Docker image proof in CI

The existing two-architecture release/backup CI job now builds an exact-revision
Beta source archive from the checked-out Git commit, stages it only after the
SHA-256 and per-file manifest are checked, and performs a **real Docker build**
from the staged source directory—not from the full repository. The smoke check
verifies in-container imports, Alembic/runtime sources, frontend branding,
Rspamd adapter inventory and the absence of Git history, CI files, tests,
manual secrets and documentation. No release is published or promoted. Docker
reuses existing builder layers where valid; no registry authentication is used.

This test is an intermediate build equivalence check. The separate Gitless
installer and authenticated artifact publication path remain blocked until the
approved manifest and recovery workflow are independently implemented.

## CI source package candidate

After the existing two-architecture integration jobs succeed, the quality
evidence job creates a minimal build-source archive for the exact checked-out
commit, writes a SHA-256 checksum, verifies the archive by staging it, then
uploads both files together as a short-lived GitHub Actions artifact named
`beta-source-candidate-<COMMIT_SHA>`. It is **not** a signed or published
Beta installer, does not authorize an install or channel switch and must not
be treated as independent release attestation. The currently supported host
Beta installation and repair still require an approved Git checkout until
source verification, recovery and update semantics are migrated safely.
