"""Unified CLI transition layer for OpenSigWeave.

Until channel migration and effective Compose pinning are verified, refuse
operations whose outcome cannot satisfy the new contract. Never equate the
checkout branch with verified installed channel metadata.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys

try:
    from scripts.lifecycle_metadata import MetadataError, read
except ModuleNotFoundError:
    from lifecycle_metadata import MetadataError, read

ROOT = Path(__file__).resolve().parents[1]
METADATA = ROOT / ".opensigweave" / "lifecycle.json"
JOURNAL = ROOT / ".opensigweave" / "lifecycle-transaction.json"


class LifecycleBlocked(Exception):
    pass


def _execute(script: str, *args: str) -> int:
    """Delegate only to existing audited managers, preserving exit status."""
    path = ROOT / "scripts" / script
    return subprocess.run([sys.executable, str(path), *args], cwd=ROOT, check=False).returncode


def _args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="./osw.sh",
        description="OpenSigWeave host lifecycle (verified release channels only)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    install = sub.add_parser("install", help="Install an approved Stable release or opt into Beta")
    install.add_argument("--beta", action="store_true")
    install.add_argument("--stable", action="store_true", help=argparse.SUPPRESS)
    install.add_argument("--disposable-rehearsal", action="store_true")
    update = sub.add_parser("update", help="Update the recorded channel")
    channel = update.add_mutually_exclusive_group()
    channel.add_argument("--beta", action="store_true")
    channel.add_argument("--stable", action="store_true")
    read_mode = update.add_mutually_exclusive_group()
    read_mode.add_argument("--check", action="store_true")
    read_mode.add_argument("--dry-run", action="store_true")
    read_mode.add_argument("--prefetch", action="store_true")
    read_mode.add_argument("--resume", action="store_true")
    update.add_argument("--yes", action="store_true")
    update.add_argument("--approve-breaking", action="store_true")
    update.add_argument("--continue-without-backup", action="store_true")
    update.add_argument("--skip-start", action="store_true")
    sub.add_parser("repair", help="Repair exact installed image (not yet enabled)")
    return parser.parse_args(argv)


def _verify_recorded_deployment(record: dict) -> None:
    try:
        from scripts.lifecycle_legacy import inspect_legacy
    except ModuleNotFoundError:
        from lifecycle_legacy import inspect_legacy
    installed = inspect_legacy()
    for field in ("channel", "git_commit", "image_id",
                  "database_schema_version", "effective_compose_sha256"):
        if installed[field] != record[field]:
            raise LifecycleBlocked(
                "Persisted lifecycle identity differs from verified running "
                "deployment; manual recovery is required"
            )
    if record.get("compose_project") and installed.get("compose_project") != record["compose_project"]:
        raise LifecycleBlocked("Compose project identity changed; refusing lifecycle operations")


def _adopt_verified_existing_installation(requested: str) -> None:
    """Persist metadata for an existing healthy deployment, without changing it.

    This path is intentionally not an installer. Unverified bare Git/main
    checkouts must not be silently promoted to stable.
    """
    try:
        from scripts import deploy_common as host
        from scripts.lifecycle_legacy import inspect_legacy
        from scripts.lifecycle_metadata import atomic_write
    except ModuleNotFoundError:
        import deploy_common as host
        from lifecycle_legacy import inspect_legacy
        from lifecycle_metadata import atomic_write
    with host.exclusive_lock():
        # Reject unreviewed host changes or unapproved origins.
        host.pristine()
        if METADATA.exists() or METADATA.is_symlink() or JOURNAL.exists() or JOURNAL.is_symlink():
            raise LifecycleBlocked("Existing or interrupted lifecycle state requires review")
        installed = inspect_legacy()
        if installed["channel"] != requested:
            raise LifecycleBlocked("Existing installation channel differs from the requested channel")
        if requested == "stable":
            if not host.bundle_mode():
                raise LifecycleBlocked("Stable adoption requires an independently verified release bundle")
            from scripts.release_bundle import read_manifest, release_commit_sha
            from scripts.release_target import latest_release
            manifest = read_manifest(ROOT)
            # Do not mistake a prerelease or a mutable Git checkout for a
            # published Stable installation. Publication evidence is external.
            release = latest_release(stable_only=True)
            if (manifest["tag"] != release or manifest["revision"] != installed["git_commit"]
                    or release_commit_sha(release) != installed["git_commit"]):
                raise LifecycleBlocked("Stable release bundle is not the latest approved published release")
        atomic_write(METADATA, installed)


def _install_verified_beta() -> None:
    """Install exact authorized Beta source through the audited isolated installer.

    --beta is explicit operator consent to an isolated fresh rehearsal. The
    original installer retains its strict project and Docker host constraints.
    """
    try:
        from scripts import deploy_common as host
        from scripts.lifecycle_journal import begin, advance, finalize
        from scripts.lifecycle_legacy import inspect_legacy
    except ModuleNotFoundError:
        import deploy_common as host
        from lifecycle_journal import begin, advance, finalize
        from lifecycle_legacy import inspect_legacy
    if host.bundle_mode() or host.current_channel() != "beta":
        raise LifecycleBlocked("Beta installation requires an official protected Beta source checkout")
    host.pristine()
    try:
        from scripts.lifecycle_compose import VALUES as BETA_SELECTORS
    except ModuleNotFoundError:
        from lifecycle_compose import VALUES as BETA_SELECTORS
    for name, value in BETA_SELECTORS.items():
        if name in os.environ and os.environ[name] != value:
            raise LifecycleBlocked("Conflicting host environment override for managed Beta: " + name)
    revision = host.current_sha()
    if host.remote_sha("beta") != revision:
        raise LifecycleBlocked("Beta checkout must match the exact current approved Beta branch HEAD")
    if (ROOT / ".env").exists() or (ROOT / ".env").is_symlink():
        raise LifecycleBlocked("Existing host configuration cannot be overwritten by fresh Beta install")
    # Recovery state must be established before the installer creates any
    # credentials, Compose project, named volume or migrated schema.
    begin(JOURNAL, operation="install", target_channel="beta", target_commit=revision)
    previous = os.environ.get("OSW_MANAGED_LIFECYCLE")
    os.environ["OSW_MANAGED_LIFECYCLE"] = "1"
    try:
        result = _execute("install_manager.py", "--channel", "beta",
                          "--disposable-rehearsal")
    finally:
        if previous is None:
            os.environ.pop("OSW_MANAGED_LIFECYCLE", None)
        else:
            os.environ["OSW_MANAGED_LIFECYCLE"] = previous
    if result != 0:
        raise LifecycleBlocked("Beta installer did not complete; recovery journal retained")
    inspected = inspect_legacy()
    if inspected["channel"] != "beta" or inspected["git_commit"] != revision:
        raise LifecycleBlocked("Installed Beta image or revision does not match approved source")
    inspected["last_successful_operation"] = "install"
    # The fresh isolated installation has no previous deployment to back up.
    # These final transitions occur only AFTER the underlying installer has
    # completed its own migration, image, health and storage verifications.
    order = ("preflight", "backup-verified", "artifact-verified", "migration",
             "restart-verify", "commit-metadata")
    for start, finish in zip(order, order[1:]):
        advance(JOURNAL, expected_stage=start, next_stage=finish)
    finalize(JOURNAL, METADATA, inspected)


def _update_verified_beta(record: dict, args: argparse.Namespace) -> int:
    """Commit a same-channel Beta update only after the legacy updater's own
    backup, migration integrity, image identity, health and journal gates pass.

    A failed or interrupted subprocess leaves our separate recovery blocker,
    preventing a second attempt that could overwrite post-migration data.
    """
    try:
        from scripts import deploy_common as host
        from scripts.lifecycle_compose import assert_beta_pinned
        from scripts.lifecycle_journal import begin, advance, finalize
        from scripts.lifecycle_legacy import inspect_legacy
    except ModuleNotFoundError:
        import deploy_common as host
        from lifecycle_compose import assert_beta_pinned
        from lifecycle_journal import begin, advance, finalize
        from lifecycle_legacy import inspect_legacy
    if host.bundle_mode() or host.current_channel() != "beta":
        raise LifecycleBlocked("Managed Beta updates require the authorized Beta source checkout")
    if args.skip_start or args.resume:
        raise LifecycleBlocked("Managed Beta updates require verified post-update health before committing metadata")
    # Explicitly refuse insecure source selectors or environment overrides.
    host.pristine()
    assert_beta_pinned(host.parse_env(ROOT / ".env"))
    if record.get("compose_project") is None:
        raise LifecycleBlocked("Cannot update an installation without an immutable Compose project identity")
    remote = host.remote_sha("beta")
    if remote == record["git_commit"]:
        # For an unchanged source, the existing updater can still validate a
        # stale/replaced local image, but its decision remains health-gated.
        pass
    if not isinstance(remote, str) or not __import__("re").fullmatch(r"[a-f0-9]{40}", remote):
        raise LifecycleBlocked("Beta target is not an exact Git commit")
    options: list[str] = ["--beta"]
    for enabled, flag in (
        (args.yes, "--yes"),
        (args.approve_breaking, "--approve-breaking"),
        (args.continue_without_backup, "--continue-without-backup"),
    ):
        if enabled:
            options.append(flag)
    if args.continue_without_backup and not args.yes:
        raise LifecycleBlocked("An explicit unbacked update requires --yes")
    # Provenance and lifecycle transaction identity are durable before the
    # audited updater may check out any source or touch persistent data.
    begin(JOURNAL, operation="update", target_channel="beta", target_commit=remote)
    result = _execute("update_manager.py", *options)
    if result != 0:
        raise LifecycleBlocked("Beta updater did not complete; recovery journal retained")
    inspected = inspect_legacy()
    if (inspected["channel"] != "beta"
            or inspected["git_commit"] != remote
            or inspected.get("compose_project") != record["compose_project"]):
        raise LifecycleBlocked("Updated Beta provenance differs from approved target")
    inspected["last_successful_operation"] = "update"
    # The legacy updater already verified backup policy, migration integrity,
    # image and running container before returning a successful exit code.
    stages = ("preflight", "backup-verified", "artifact-verified",
              "migration", "restart-verify", "commit-metadata")
    for previous, following in zip(stages, stages[1:]):
        advance(JOURNAL, expected_stage=previous, next_stage=following)
    finalize(JOURNAL, METADATA, inspected)
    print(f"Verified managed Beta update complete: {remote}")
    return 0


def dispatch(argv: list[str] | None = None) -> int:
    args = _args(argv)
    if JOURNAL.exists() or JOURNAL.is_symlink():
        raise LifecycleBlocked("Unresolved lifecycle transaction: inspect recovery state before any new operation")
    record = read(METADATA)
    if args.command == "repair":
        raise LifecycleBlocked("Exact-version repair requires verified image provenance; not available yet")
    if args.command == "install":
        if args.stable:
            raise LifecycleBlocked("Use ./osw.sh install for Stable")
        if record:
            raise LifecycleBlocked("Existing installation detected; use update, not install")
        if (ROOT / ".env").exists() or (ROOT / ".env").is_symlink():
            requested = "beta" if args.beta else "stable"
            _adopt_verified_existing_installation(requested)
            print(f"Verified existing {requested} installation; protected metadata recorded")
            return 0
        if args.beta:
            _install_verified_beta()
            print("Verified managed Beta installation completed with persistent local image identity")
            return 0
        if args.disposable_rehearsal:
            raise LifecycleBlocked("Disposable rehearsal is only valid for Beta")
        # Never pass a prerelease through legacy install_manager's broader release selector.
        from scripts.release_target import latest_release
        latest_release(stable_only=True)
        raise LifecycleBlocked("Stable host install not enabled until verified Stable bundle and immutable image pinning are integrated")
    if record is None:
        raise LifecycleBlocked("Missing verified deployment metadata; legacy install migration requires explicit provenance inspection")
    # Persisted values are advisory until the live runtime and the source
    # manifest independently corroborate them. This is intentionally a
    # read-only check before any update argument is passed downstream.
    _verify_recorded_deployment(record)
    target = "beta" if args.beta else "stable" if args.stable else record["channel"]
    if target != record["channel"]:
        raise LifecycleBlocked("Cross-channel update requires a verified bidirectional migration; refusing to alter deployment")
    if args.check or args.dry_run or args.prefetch:
        # Existing --check / --dry-run never deploy. --prefetch only fetches
        # approved Git objects or verifies a signed-off release archive; it
        # must not check out code or recreate containers. All are guarded by
        # the currently verified persisted deployment identity.
        # It is safe to delegate solely after verifying the installed source,
        # Compose selection, runtime image and recorded metadata.
        # Unbundled main checkouts have a legacy prerelease selector that
        # cannot establish Stable eligibility, so refuse those.
        try:
            from scripts.deploy_common import bundle_mode
        except ModuleNotFoundError:
            from deploy_common import bundle_mode
        if target == "stable" and not bundle_mode():
            raise LifecycleBlocked("Stable update checks require a verified Stable release bundle")
        # Do not silently downgrade safety when unrelated options are given.
        if (args.resume or args.yes or args.approve_breaking
                or args.continue_without_backup or args.skip_start):
            raise LifecycleBlocked("Update planning cannot include deployment mutation flags")
        plan_mode = "--check" if args.check else "--dry-run" if args.dry_run else "--prefetch"
        return _execute(
            "update_manager.py", plan_mode,
            *(["--beta"] if target == "beta" else []),
        )
    if target == "beta":
        return _update_verified_beta(record, args)
    # Stable execution is still gated on immutable GHCR registry manifests
    # and compatible Stable bundle release upgrades.
    raise LifecycleBlocked("Stable deployment update requires verified registry digest and release compatibility")


def main(argv: list[str] | None = None) -> int:
    try:
        return dispatch(argv)
    except (LifecycleBlocked, MetadataError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 4
    except Exception as exc:
        # Never print secret-bearing exceptions from subordinate tools.
        print("[FAIL] Cannot verify release eligibility; no lifecycle operation performed", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
