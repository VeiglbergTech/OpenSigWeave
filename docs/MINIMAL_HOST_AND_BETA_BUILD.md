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
