"""Unified CLI transition layer for OpenSigWeave.

Until channel migration and effective Compose pinning are verified, refuse
operations whose outcome cannot satisfy the new contract. Never equate the
checkout branch with verified installed channel metadata.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

try:
    from scripts.lifecycle_metadata import MetadataError, read
except ModuleNotFoundError:
    from lifecycle_metadata import MetadataError, read

try:
    from scripts.deploy_common import _runtime_root
except ModuleNotFoundError:
    from deploy_common import _runtime_root

ROOT = _runtime_root()
METADATA = ROOT / ".opensigweave" / "lifecycle.json"
JOURNAL = ROOT / ".opensigweave" / "lifecycle-transaction.json"


class LifecycleBlocked(Exception):
    pass


def _osw_docker_resources_present(host) -> bool:
    """Read-only bounded inventory for resources created by a fresh Beta install.

    A disposable rehearsal's Compose project is named ``osw-beta-<random>``.
    Any matching object makes cleanup unsafe. Inventory/inspect errors are
    allowed to propagate so callers retain the journal when absence cannot be
    proved.
    """
    commands = (
        ("container", ("container", "ls", "--all", "--quiet", "--no-trunc")),
        ("volume", ("volume", "ls", "--quiet")),
        ("network", ("network", "ls", "--quiet")),
    )
    for kind, command in commands:
        raw_ids = host.docker(*command)
        ids = [line.strip() for line in raw_ids.splitlines() if line.strip()]
        if len(ids) > 1024:
            raise LifecycleBlocked("Cannot prove fresh-install Docker inventory is empty")
        for object_id in ids:
            if kind in ("container", "network"):
                if not re.fullmatch(r"[a-f0-9]{12,64}", object_id):
                    raise LifecycleBlocked("Cannot verify fresh-install Docker inventory")
            elif not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", object_id):
                raise LifecycleBlocked("Cannot verify fresh-install Docker volume inventory")

            if kind == "container":
                template = "{{.Name}}|{{.Config.Image}}|{{json .Config.Labels}}"
                fields = host.docker("container", "inspect", "--format", template, object_id)
                name, separator, remainder = fields.partition("|")
                image, separator2, labels_raw = remainder.partition("|")
                if not separator or not separator2:
                    raise LifecycleBlocked("Cannot verify fresh-install container metadata")
            elif kind == "volume":
                template = "{{.Name}}|{{json .Labels}}"
                fields = host.docker("volume", "inspect", "--format", template, object_id)
                name, separator, labels_raw = fields.partition("|")
                image = ""
                if not separator:
                    raise LifecycleBlocked("Cannot verify fresh-install volume metadata")
            else:
                template = "{{.Name}}|{{json .Labels}}"
                fields = host.docker("network", "inspect", "--format", template, object_id)
                name, separator, labels_raw = fields.partition("|")
                image = ""
                if not separator:
                    raise LifecycleBlocked("Cannot verify fresh-install network metadata")
            try:
                labels = json.loads(labels_raw)
            except (TypeError, ValueError) as exc:
                raise LifecycleBlocked("Cannot verify fresh-install Docker labels") from exc
            if labels is None:
                labels = {}
            if (not isinstance(labels, dict)
                    or any(not isinstance(key, str) or not isinstance(value, str)
                           for key, value in labels.items())):
                raise LifecycleBlocked("Cannot verify fresh-install Docker labels")

            project = labels.get("com.docker.compose.project", "")
            if not isinstance(project, str):
                raise LifecycleBlocked("Cannot verify fresh-install Compose project")
            normalized_name = name.lstrip("/")
            if (project.startswith(("osw-beta-", "opensigweave"))
                    or normalized_name.startswith(("osw-beta-", "opensigweave"))
                    or image.startswith("opensigweave-beta:")
                    or image.startswith("ghcr.io/veiglbergtech/opensigweave")):
                return True
    return False


def _discard_failed_fresh_preflight_install(revision: str | None = None) -> bool:
    """Clear a failed preflight journal only after proving no install effects.

    Fresh installation credentials are created only after proxy/host/port
    validation. A later failure may already have written them or started
    Docker, so the journal is retained unless every relevant absence is
    independently verified.
    """
    try:
        from scripts import deploy_common as host
        from scripts.lifecycle_journal import read_transaction
    except ModuleNotFoundError:
        import deploy_common as host
        from lifecycle_journal import read_transaction

    try:
        if any(os.environ.get(key) for key in (
                "COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_CONTEXT")):
            return False
        transaction = read_transaction(JOURNAL)
        if (transaction is None
                or set(transaction) != {"format", "operation", "stage", "target_channel", "target_commit"}
                or transaction.get("format") != "osw-lifecycle-journal-v1"
                or transaction.get("operation") != "install"
                or transaction.get("stage") != "preflight"
                or transaction.get("target_channel") != "beta"
                or (revision is not None and transaction.get("target_commit") != revision)):
            return False
        # These paths can contain newly generated credentials or prove that
        # install_manager progressed beyond its read-only configuration phase.
        for path in (ROOT / ".env", ROOT / ".admin-setup-token",
                     ROOT / ".admin-recovery-credentials", METADATA):
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            else:
                return False
        if _osw_docker_resources_present(host):
            return False
        # Re-read identity after the external inventory, then unlink only the
        # unchanged, validated journal. Never clean a later or foreign transaction.
        if read_transaction(JOURNAL) != transaction:
            return False
        JOURNAL.unlink()
        directory_fd = os.open(JOURNAL.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return True
    except Exception:
        return False


def _execute(script: str, *args: str) -> int:
    """Delegate only to existing audited managers, preserving exit status."""
    code_root = Path(os.environ.get("OSW_CODE_ROOT", ROOT)).resolve()
    path = code_root / "scripts" / script
    try:
        from scripts import deploy_common as host
    except ModuleNotFoundError:
        import deploy_common as host
    fd = getattr(host._LOCK_STATE, "fd", None)
    env = os.environ.copy()
    kwargs = {}
    if fd is not None:
        env[host._INHERITED_LOCK_ENV] = str(fd)
        kwargs["pass_fds"] = (fd,)
    return subprocess.run([sys.executable, str(path), *args], cwd=ROOT,
                          env=env, check=False, **kwargs).returncode


def _execute_managed(script: str, *args: str) -> int:
    previous = os.environ.get("OSW_MANAGED_LIFECYCLE")
    os.environ["OSW_MANAGED_LIFECYCLE"] = "1"
    try:
        result = _execute(script, *args)
    finally:
        if previous is None:
            os.environ.pop("OSW_MANAGED_LIFECYCLE", None)
        else:
            os.environ["OSW_MANAGED_LIFECYCLE"] = previous
    if result == 0 and (ROOT / ".env").is_file():
        try:
            from scripts import deploy_common as host
        except ModuleNotFoundError:
            import deploy_common as host
        host.note_manager_findings(host.parse_env(ROOT / ".env"))
    return result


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
    read_mode.add_argument(
        "--resume", action="store_true",
        help="Finish a verified update or clear a preflight transaction only when deployment state is unchanged",
    )
    update.add_argument("--yes", action="store_true")
    update.add_argument("--approve-breaking", action="store_true")
    update.add_argument("--continue-without-backup", action="store_true")
    update.add_argument("--skip-start", action="store_true")
    update.add_argument("--cleanup-old-image", action="store_true",
                        help="After successful verified cutover, explicitly request safe previous-image deletion")
    repair = sub.add_parser("repair", help="Repair exact installed Beta image or verify interrupted repair")
    repair.add_argument("--resume", action="store_true",
                        help="Finish only an already healthy, previously interrupted exact-image repair")
    repair.add_argument("--cleanup-old-image", action="store_true",
                        help="After successful verified repair, explicitly request safe previous-image deletion")
    return parser.parse_args(argv)


def _verify_recorded_deployment(record: dict) -> None:
    try:
        from scripts.lifecycle_legacy import inspect_legacy, migrate_legacy_beta_pin
    except ModuleNotFoundError:
        from lifecycle_legacy import inspect_legacy, migrate_legacy_beta_pin
    installed = inspect_legacy()
    for field in ("channel", "version", "git_commit", "image_id",
                  "database_schema_version", "effective_compose_sha256"):
        if installed[field] != record[field]:
            raise LifecycleBlocked(
                "Persisted lifecycle identity differs from verified running "
                "deployment; manual recovery is required"
            )
    if record.get("compose_project") and installed.get("compose_project") != record["compose_project"]:
        raise LifecycleBlocked("Compose project identity changed; refusing lifecycle operations")


def _verified_forward_beta_target(host, recorded_target: str, current_target: str) -> bool:
    """Prove a journaled target is an ancestor of the current official Beta head.

    Fetch only the protected branch into Git's object store/FETCH_HEAD, then
    re-read its exact remote head before using the commit graph. A missing,
    moving, shallow or divergent history cannot authorize recovery.
    """
    if (not re.fullmatch(r"[a-f0-9]{40}", recorded_target)
            or not re.fullmatch(r"[a-f0-9]{40}", current_target)):
        return False
    if recorded_target == current_target:
        return True
    try:
        host.git("fetch", "--no-tags", "origin", "refs/heads/beta")
        if host.remote_sha("beta") != current_target:
            return False
        return host.git("merge-base", recorded_target, current_target) == recorded_target
    except Exception:
        return False


def _discard_unchanged_preflight_update(
        record: dict, *, target_commit: str | None = None) -> str | None:
    """Clear only an update preflight proven not to have changed deployment state.

    The legacy updater's private journal is created before its first persistent
    mutation. Its absence is necessary but not sufficient: source, protected
    lifecycle metadata, live image/schema/Compose identity and repository
    cleanliness must also still match the last committed deployment.
    """
    try:
        from scripts import deploy_common as host
        from scripts.lifecycle_journal import read_transaction
        from scripts.lifecycle_legacy import read_update_journal
    except ModuleNotFoundError:
        import deploy_common as host
        from lifecycle_journal import read_transaction
        from lifecycle_legacy import read_update_journal
    try:
        with host.exclusive_lock():
            transaction = read_transaction(JOURNAL)
            if (transaction is None
                    or set(transaction) != {"format", "operation", "stage", "target_channel", "target_commit"}
                    or transaction["operation"] != "update"
                    or transaction["stage"] != "preflight"
                    or transaction["target_channel"] != "beta"
                    or (target_commit is not None and transaction["target_commit"] != target_commit)
                    or record.get("channel") != "beta"
                    or not record.get("compose_project")):
                return "journal_not_eligible"
            if any(os.environ.get(key) for key in (
                    "OSW_IMAGE_REF", "OSW_LOCAL_IMAGE", "OSW_PULL_POLICY",
                    "COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_CONTEXT")):
                return "host_override_present"
            if read(METADATA) != record:
                return "metadata_identity_changed"
            try:
                if host.bundle_mode() or host.current_channel() != "beta":
                    return "beta_source_unverified"
            except Exception:
                return "beta_source_unverified"
            try:
                host.pristine()
            except Exception:
                return "source_not_pristine"
            if host.current_sha() != record["git_commit"]:
                return "installed_source_changed"
            # A present or untrusted legacy update journal proves that the
            # child may have crossed its mutation boundary. Check it before
            # fetching any additional Beta history.
            try:
                if read_update_journal() is not None:
                    return "legacy_update_journal_present"
            except Exception:
                return "legacy_update_journal_unverified"
            try:
                current_target = host.remote_sha("beta")
            except Exception:
                return "beta_target_not_verified_forward"
            if not _verified_forward_beta_target(
                    host, transaction["target_commit"], current_target):
                return "beta_target_not_verified_forward"
            try:
                _verify_recorded_deployment(record)
            except Exception:
                return "deployment_identity_unverified"
            try:
                if (read(METADATA) != record
                        or read_update_journal() is not None
                        or read_transaction(JOURNAL) != transaction):
                    return "recovery_evidence_changed"
                if host.remote_sha("beta") != current_target:
                    return "beta_target_changed_during_recovery"
            except Exception:
                return "recovery_evidence_unavailable"
            JOURNAL.unlink()
            directory_fd = os.open(JOURNAL.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            return None
    except Exception:
        return "recovery_evidence_unavailable"


def _adopt_verified_existing_installation(requested: str) -> None:
    """Persist metadata for an existing healthy deployment, without changing it.

    This path is intentionally not an installer. Unverified bare Git/main
    checkouts must not be silently promoted to stable.
    """
    try:
        from scripts import deploy_common as host
        from scripts.lifecycle_legacy import inspect_legacy, migrate_legacy_beta_pin
        from scripts.lifecycle_metadata import atomic_write
    except ModuleNotFoundError:
        import deploy_common as host
        from lifecycle_legacy import inspect_legacy, migrate_legacy_beta_pin
        from lifecycle_metadata import atomic_write
    with host.exclusive_lock():
        # Reject unreviewed host changes or unapproved origins.
        host.pristine()
        if METADATA.exists() or METADATA.is_symlink() or JOURNAL.exists() or JOURNAL.is_symlink():
            raise LifecycleBlocked("Existing or interrupted lifecycle state requires review")
        installed = inspect_legacy()
        if installed["channel"] != requested:
            raise LifecycleBlocked("Existing installation channel differs from the requested channel")
        # Pin legacy Beta before recording metadata. The migration re-verifies
        # the running image and effective Compose target before returning.
        if requested == "beta" and installed.get("legacy_compose"):
            installed = migrate_legacy_beta_pin(ROOT)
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
        if requested == "beta":
            try:
                from scripts.lifecycle_legacy import recover_legacy_beta_pin
            except ModuleNotFoundError:
                from lifecycle_legacy import recover_legacy_beta_pin
            try:
                # Finalize the committed pin migration only after metadata is
                # durable, using the same strict live-state checks as startup
                # recovery. Then confirm adoption still describes the live
                # deployment before allowing this invocation to update it.
                recover_legacy_beta_pin(ROOT)
                verified = inspect_legacy()
                identity = ("channel", "version", "git_commit", "image_id",
                            "database_schema_version", "effective_compose_sha256",
                            "compose_project")
                if any(verified.get(field) != installed.get(field) for field in identity):
                    raise LifecycleBlocked(
                        "Lifecycle metadata does not match the finalized Beta deployment"
                    )
            except Exception:
                # This function only adopts an installation when metadata did
                # not exist at entry. Remove our tentative record if recovery
                # had to roll the pin back, leaving the verified legacy state
                # available for a safe retry.
                if (not METADATA.is_symlink() and read(METADATA) == installed):
                    METADATA.unlink(missing_ok=True)
                raise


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
    for name in ("COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_CONTEXT"):
        if os.environ.get(name):
            raise LifecycleBlocked("Fresh Beta install refuses external Docker/Compose override: " + name)
    revision = host.current_sha()
    if host.remote_sha("beta") != revision:
        raise LifecycleBlocked("Beta checkout must match the exact current approved Beta branch HEAD")
    if (ROOT / ".env").exists() or (ROOT / ".env").is_symlink():
        raise LifecycleBlocked("Existing host configuration cannot be overwritten by fresh Beta install")
    if not sys.stdin.isatty():
        raise LifecycleBlocked(
            "Native HTTPS installation requires an interactive console for explicit "
            "trusted proxy and HTTP/HTTPS port configuration; never fall back to plaintext"
        )
    # Recovery state must be established before the installer creates any
    # credentials, Compose project, named volume or migrated schema.
    begin(JOURNAL, operation="install", target_channel="beta", target_commit=revision)
    result = _execute_managed("install_manager.py", "--channel", "beta",
                              "--disposable-rehearsal", "--native-https")
    if result != 0:
        if _discard_failed_fresh_preflight_install(revision):
            raise LifecycleBlocked(
                "Beta installer failed before persistent preflight side effects; "
                "the empty install journal was cleared and a corrected install may be retried"
            )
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
    host.ok(f"OpenSigWeave Beta installation complete: version={inspected['version']} commit={revision}")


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
    result = _execute_managed("update_manager.py", *options)
    if result != 0:
        recovery_condition = _discard_unchanged_preflight_update(record, target_commit=remote)
        if recovery_condition is None:
            host.info("Beta update stopped before mutation; verified unchanged preflight state cleared")
            return result
        raise LifecycleBlocked(
            "Beta updater did not complete; recovery journal retained "
            f"(condition={recovery_condition})"
        )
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
    host.ok(f"OpenSigWeave Beta update complete: version={inspected['version']} commit={remote}")
    return 0


def _repair_verified_beta(record: dict) -> int:
    """Rebuild the exact installed Beta commit without cache, then recreate.

    No Git checkout, application registry pull, database migration or
    PostgreSQL recreation. A failed operation retains its recovery blocker.
    """
    import hashlib
    import json
    import re
    try:
        from scripts import deploy_common as host
        from scripts.lifecycle_compose import assert_beta_pinned, BETA_IMAGE
        from scripts.lifecycle_journal import begin, advance, finalize
        from scripts.lifecycle_legacy import inspect_legacy, read_update_journal
    except ModuleNotFoundError:
        import deploy_common as host
        from lifecycle_compose import assert_beta_pinned, BETA_IMAGE
        from lifecycle_journal import begin, advance, finalize
        from lifecycle_legacy import inspect_legacy, read_update_journal
    with host.exclusive_lock():
        if host.bundle_mode() or host.current_channel() != "beta":
            raise LifecycleBlocked("Beta repair requires the authorized local Beta checkout")
        if record.get("channel") != "beta" or not record.get("compose_project"):
            raise LifecycleBlocked("Repair requires persisted verified Beta and Compose project identity")
        host.pristine()
        if host.current_sha() != record["git_commit"]:
            raise LifecycleBlocked("Source revision changed; repair must not update code")
        if read_update_journal() is not None:
            raise LifecycleBlocked("Unresolved legacy update journal requires manual recovery")
        for key in ("OSW_IMAGE_REF", "OSW_LOCAL_IMAGE", "OSW_PULL_POLICY",
                    "COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_CONTEXT"):
            if key in os.environ:
                raise LifecycleBlocked("Repair refuses external Docker/Compose environment overrides: " + key)
        env = host.parse_env(ROOT / ".env")
        host.validate_config(env)
        assert_beta_pinned(env)
        effective = host.compose("config", "--format", "json")
        try:
            config = json.loads(effective)
            application = config["services"]["opensigweave"]
        except (ValueError, KeyError, TypeError) as exc:
            raise LifecycleBlocked("Unverifiable repair Compose configuration") from exc
        if (config.get("name") != record["compose_project"]
                or application.get("image") != BETA_IMAGE
                or application.get("pull_policy") != "never"
                or hashlib.sha256(effective.encode("utf-8")).hexdigest()
                    != record["effective_compose_sha256"]):
            raise LifecycleBlocked("Repair Compose identity or fingerprint differs from installed version")
        image_id = host.docker("image", "inspect", "--format", "{{.Id}}", BETA_IMAGE).strip()
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id) or image_id != record["image_id"]:
            raise LifecycleBlocked("Exact installed Beta image ID is unavailable; refusing rebuild or pull")
        revision = host.docker(
            "image", "inspect", "--format",
            '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
            BETA_IMAGE,
        ).strip()
        variables = host.docker(
            "image", "inspect", "--format",
            '{{range .Config.Env}}{{println .}}{{end}}', BETA_IMAGE,
        ).splitlines()
        from scripts.deploy_common import BETA_ENGINE_TAG
        if (record["version"] != BETA_ENGINE_TAG or revision != record["git_commit"]
                or "OSW_RELEASE_SHA=" + record["git_commit"] not in variables
                or "OSW_RELEASE_TAG=" + BETA_ENGINE_TAG not in variables):
            raise LifecycleBlocked("Installed local image lacks matching source and release provenance")
        cid = host.compose("ps", "-q", "opensigweave").strip()
        if cid:
            if not re.fullmatch(r"[a-f0-9]{12,64}", cid):
                raise LifecycleBlocked("Cannot identify the existing application container")
            running_image = host.docker(
                "container", "inspect", "--format", "{{.Image}}", cid,
            ).strip()
            if running_image != image_id:
                raise LifecycleBlocked("Existing container uses a different image; refusing repair")
        # From here onward, a power loss must require explicit recovery.
        begin(JOURNAL, operation="repair", target_channel="beta",
              target_commit=record["git_commit"])
        previous_sha = os.environ.get("OSW_BUILD_REVISION")
        previous_tag = os.environ.get("OSW_BUILD_TAG")
        try:
            # Build arguments change the rendered Compose fingerprint.
            # Restore the installed configuration before recreation and inspection.
            try:
                os.environ["OSW_BUILD_REVISION"] = record["git_commit"]
                os.environ["OSW_BUILD_TAG"] = BETA_ENGINE_TAG
                # Rebuild from the exact installed checkout; --no-cache prevents
                # stale layers being accepted as a successful repair. --pull only
                # refreshes base build dependencies, never the OSW application.
                host.compose("build", "--no-cache", "--pull", "opensigweave", timeout=3600)
            finally:
                if previous_sha is None:
                    os.environ.pop("OSW_BUILD_REVISION", None)
                else:
                    os.environ["OSW_BUILD_REVISION"] = previous_sha
                if previous_tag is None:
                    os.environ.pop("OSW_BUILD_TAG", None)
                else:
                    os.environ["OSW_BUILD_TAG"] = previous_tag
            rebuilt_id = host.docker(
                "image", "inspect", "--format", "{{.Id}}", BETA_IMAGE,
            ).strip()
            rebuilt_revision = host.docker(
                "image", "inspect", "--format",
                '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
                BETA_IMAGE,
            ).strip()
            rebuilt_env = host.docker(
                "image", "inspect", "--format",
                '{{range .Config.Env}}{{println .}}{{end}}', BETA_IMAGE,
            ).splitlines()
            if (not re.fullmatch(r"sha256:[a-f0-9]{64}", rebuilt_id)
                    or rebuilt_revision != record["git_commit"]
                    or "OSW_RELEASE_SHA=" + record["git_commit"] not in rebuilt_env
                    or "OSW_RELEASE_TAG=" + BETA_ENGINE_TAG not in rebuilt_env):
                raise LifecycleBlocked("Fresh Beta rebuild has unverified installed commit or image identity")
            # Image must be verified before touching the running container.
            host.compose(
                "up", "-d", "--no-build", "--pull", "never", "--no-deps",
                "--force-recreate", "--wait", "--wait-timeout", "240",
                "opensigweave", timeout=600,
            )
            host.healthcheck(env)
            inspected = inspect_legacy()
            for field in ("channel", "version", "git_commit", "database_schema_version",
                          "effective_compose_sha256", "compose_project"):
                if inspected.get(field) != record.get(field):
                    raise LifecycleBlocked("Repaired deployment differs from previously verified state")
            if inspected["image_id"] != rebuilt_id:
                raise LifecycleBlocked("Running repaired Beta image differs from the verified rebuild")
        except Exception as exc:
            raise LifecycleBlocked(
                "Exact-commit Beta rebuild/repair failed; recovery journal retained for manual inspection"
            ) from exc
        inspected["last_successful_operation"] = "repair"
        stages = ("preflight", "backup-verified", "artifact-verified",
                  "migration", "restart-verify", "commit-metadata")
        for previous, following in zip(stages, stages[1:]):
            advance(JOURNAL, expected_stage=previous, next_stage=following)
        finalize(JOURNAL, METADATA, inspected)
        host.ok(f"OpenSigWeave Beta repair complete: version={inspected['version']} "
                f"commit={inspected['git_commit']}; database and source unchanged")
        return 0


def _resume_verified_beta_repair(record: dict) -> int:
    """Finish an interrupted repair only when its target is already healthy.

    This does NOT recreate services, download or build anything, or repeat
    potentially unsafe migrations. Journal identity and live running image,
    schema and effective Compose identity must all agree with last committed
    deployment metadata before recovery state can be cleared.
    """
    try:
        from scripts import deploy_common as host
        from scripts.lifecycle_journal import advance, finalize, read_transaction
        from scripts.lifecycle_legacy import inspect_legacy, read_update_journal
    except ModuleNotFoundError:
        import deploy_common as host
        from lifecycle_journal import advance, finalize, read_transaction
        from lifecycle_legacy import inspect_legacy, read_update_journal
    with host.exclusive_lock():
        transaction = read_transaction(JOURNAL)
        if (transaction is None or transaction["operation"] != "repair"
                or transaction["target_channel"] != "beta"
                or transaction["target_commit"] != record["git_commit"]):
            raise LifecycleBlocked("Recovery journal does not authorize an exact-image Beta repair resume")
        if record["channel"] != "beta" or not record.get("compose_project"):
            raise LifecycleBlocked("Verified Beta deployment identity is missing")
        if read_update_journal() is not None:
            raise LifecycleBlocked("Unresolved legacy update journal forbids repair recovery")
        if host.bundle_mode() or host.current_channel() != "beta":
            raise LifecycleBlocked("Recovery cannot verify Beta source channel")
        host.pristine()
        if host.current_sha() != record["git_commit"]:
            raise LifecycleBlocked("Recovery source revision differs from installed metadata")
        for key in ("OSW_IMAGE_REF", "OSW_LOCAL_IMAGE", "OSW_PULL_POLICY",
                    "COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_CONTEXT"):
            if key in os.environ:
                raise LifecycleBlocked("Recovery refuses Docker/Compose host overrides: " + key)
        # inspect_legacy verifies Compose, image ID/provenance, PostgreSQL,
        # Alembic and service health. No service is started as part of resume.
        installed = inspect_legacy()
        for key in ("channel", "version", "git_commit", "image_id", "database_schema_version",
                    "effective_compose_sha256", "compose_project"):
            if installed.get(key) != record.get(key):
                raise LifecycleBlocked("Recovery target no longer matches verified installed deployment")
        stages = ("preflight", "backup-verified", "artifact-verified",
                  "migration", "restart-verify", "commit-metadata")
        stage = transaction["stage"]
        if stage not in stages:
            raise LifecycleBlocked("Unrecognized repair recovery stage")
        for previous, following in zip(stages[stages.index(stage):], stages[stages.index(stage) + 1:]):
            advance(JOURNAL, expected_stage=previous, next_stage=following)
        installed["last_successful_operation"] = "repair"
        finalize(JOURNAL, METADATA, installed)
        host.ok(f"OpenSigWeave Beta repair recovery complete: version={installed['version']} "
                f"commit={installed['git_commit']}")
        return 0


def _resume_verified_beta_update(record: dict) -> int:
    """Complete an interrupted outer Beta transaction only if the legacy
    updater already finished and the exact target is running and healthy.

    It must NEVER repeat a migration, fetch code, rebuild images or clear the
    older update journal. A pending legacy journal requires its own separate
    verified recovery procedure before this one can finish.
    """
    import re
    try:
        from scripts import deploy_common as host
        from scripts.lifecycle_journal import advance, finalize, read_transaction
        from scripts.lifecycle_legacy import inspect_legacy, read_update_journal
    except ModuleNotFoundError:
        import deploy_common as host
        from lifecycle_journal import advance, finalize, read_transaction
        from lifecycle_legacy import inspect_legacy, read_update_journal
    with host.exclusive_lock():
        transaction = read_transaction(JOURNAL)
        if (transaction is None or transaction["operation"] != "update"
                or transaction["target_channel"] != "beta"
                or record["channel"] != "beta"
                or not record.get("compose_project")):
            raise LifecycleBlocked("Recovery journal does not authorize Beta update completion")
        if transaction["stage"] == "preflight":
            recovery_condition = _discard_unchanged_preflight_update(record)
            if recovery_condition is None:
                host.info("Verified unchanged Beta preflight transaction cleared; no update was resumed")
                return 0
            raise LifecycleBlocked(
                "Interrupted Beta preflight is not provably unchanged; "
                f"recovery journal retained (condition={recovery_condition})"
            )
        target = transaction["target_commit"]
        if not re.fullmatch(r"[a-f0-9]{40}", target):
            raise LifecycleBlocked("Untrusted Beta recovery target")
        if read_update_journal() is not None:
            raise LifecycleBlocked(
                "Legacy update journal still exists; verified migration recovery must finish first"
            )
        if host.bundle_mode() or host.current_channel() != "beta":
            raise LifecycleBlocked("Cannot verify official Beta checkout for recovery")
        host.pristine()
        if host.current_sha() != target:
            raise LifecycleBlocked("Actual source revision differs from pending target")
        for key in ("OSW_IMAGE_REF", "OSW_LOCAL_IMAGE", "OSW_PULL_POLICY",
                    "COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_CONTEXT"):
            if key in os.environ:
                raise LifecycleBlocked("Beta update recovery refuses Docker/Compose host override: " + key)
        # The independent observer checks a healthy running target, OCI
        # provenance, matching Compose image, PostgreSQL and Alembic head.
        actual = inspect_legacy()
        if (actual["channel"] != "beta"
                or actual["git_commit"] != target
                or actual.get("compose_project") != record["compose_project"]):
            raise LifecycleBlocked("Healthy recovered Beta target could not be verified")
        # This recovery cannot prove that a new migration's retained data was
        # correct unless the legacy updater has already completed and removed
        # its journal. The live Alembic and storage checks remain mandatory.
        stages = ("preflight", "backup-verified", "artifact-verified",
                  "migration", "restart-verify", "commit-metadata")
        stage = transaction["stage"]
        if stage not in stages:
            raise LifecycleBlocked("Invalid Beta update recovery stage")
        for previous, following in zip(stages[stages.index(stage):], stages[stages.index(stage) + 1:]):
            advance(JOURNAL, expected_stage=previous, next_stage=following)
        actual["last_successful_operation"] = "update"
        finalize(JOURNAL, METADATA, actual)
        host.ok(f"OpenSigWeave Beta update recovery complete: version={actual['version']} commit={target}")
        return 0


def _offer_cleanup_after_cutover(previous: dict, *, explicit: bool) -> None:
    """Optional image cleanup cannot change the success of a committed operation."""
    try:
        try:
            from scripts.lifecycle_cleanup import offer_cleanup
        except ModuleNotFoundError:
            from lifecycle_cleanup import offer_cleanup
        installed = read(METADATA)
        if installed is None:
            print("[WARN] OSW-CLN-004 · Previous image retained: committed metadata missing", file=sys.stderr)
            return
        offer_cleanup(
            previous, installed, metadata_path=METADATA, journal_path=JOURNAL,
            explicit=explicit,
        )
    except Exception:
        print("[WARN] OSW-CLN-004 · Previous image retained: post-deployment cleanup verification did not complete",
              file=sys.stderr)


def _dispatch_locked(argv: list[str] | None = None) -> int:
    args = _args(argv)
    # Refresh the updater itself from the installed channel before lifecycle
    # metadata/recovery gates. The target marker guarantees one restart.
    try:
        from scripts.updater_bootstrap import bootstrap, restart_for_bootstrap
        from scripts.deploy_common import current_channel
    except ModuleNotFoundError:
        from updater_bootstrap import bootstrap, restart_for_bootstrap
        from deploy_common import current_channel
    target_updater = bootstrap(ROOT, current_channel())
    if target_updater:
        restart_for_bootstrap(target_updater, ROOT,
                              list(sys.argv[1:] if argv is None else argv))
    # Resolve a process-interrupted legacy image pin before considering any
    # fresh lifecycle transaction or updater operation.
    try:
        from scripts.lifecycle_legacy import recover_legacy_beta_pin
    except ModuleNotFoundError:
        from lifecycle_legacy import recover_legacy_beta_pin
    try:
        from scripts import deploy_common as host
    except ModuleNotFoundError:
        import deploy_common as host
    with host.exclusive_lock():
        recover_legacy_beta_pin(ROOT)
    if JOURNAL.exists() or JOURNAL.is_symlink():
        if _discard_failed_fresh_preflight_install():
            host.info("Cleared the journal of a failed Beta installation that made no persistent changes")
        else:
            # Resume never deploys or migrates: it only validates an already
            # healthy exact target before clearing a journal.
            if (args.command == "repair" and args.resume) or (args.command == "update" and args.resume):
                if args.cleanup_old_image:
                    raise LifecycleBlocked("Cleanup cannot be combined with recovery resume")
                record = read(METADATA)
                if record is None:
                    raise LifecycleBlocked("Cannot resume without previous installed deployment identity")
                if args.command == "repair":
                    return _resume_verified_beta_repair(record)
                if (args.beta or args.stable or args.yes or args.approve_breaking
                        or args.continue_without_backup or args.skip_start):
                    raise LifecycleBlocked("Update resume cannot include channel or deployment mutation flags")
                return _resume_verified_beta_update(record)
            raise LifecycleBlocked("Unresolved lifecycle transaction: inspect recovery state before any new operation")
    record = read(METADATA)
    if (args.command == "repair" and args.resume) or (args.command == "update" and args.resume):
        raise LifecycleBlocked("No interrupted lifecycle transaction exists")
    if args.command == "repair":
        if record is None:
            raise LifecycleBlocked("Repair requires a previously verified installed release")
        if record["channel"] != "beta":
            raise LifecycleBlocked("Stable repair requires verified immutable registry image provenance")
        result = _repair_verified_beta(record)
        if result == 0:
            _offer_cleanup_after_cutover(record, explicit=args.cleanup_old_image)
        return result
    if args.command == "install":
        if args.stable:
            raise LifecycleBlocked("Use ./osw.sh install for Stable")
        if record:
            raise LifecycleBlocked("Existing installation detected; use update, not install")
        if (ROOT / ".env").exists() or (ROOT / ".env").is_symlink():
            requested = "beta" if args.beta else "stable"
            _adopt_verified_existing_installation(requested)
            host.ok(f"Verified the existing {requested.capitalize()} installation and recorded its lifecycle metadata")
            return 0
        if args.beta:
            _install_verified_beta()
            return 0
        if args.disposable_rehearsal:
            raise LifecycleBlocked("Disposable rehearsal is only valid for Beta")
        # Never pass a prerelease through legacy install_manager's broader release selector.
        from scripts.release_target import latest_release
        latest_release(stable_only=True)
        raise LifecycleBlocked("Stable host install not enabled until verified Stable bundle and immutable image pinning are integrated")
    if record is None:
        # Older managed installations predate lifecycle.json. Reconstruct it
        # only from the same live deployment evidence used to verify recorded
        # deployments (source release, Compose identity, image provenance,
        # health, schema and filesystem layout). Keep the discovered channel;
        # an explicit --beta/--stable request is checked below and cannot
        # silently convert a legacy installation during metadata migration.
        try:
            from scripts.lifecycle_legacy import inspect_legacy
        except ModuleNotFoundError:
            from lifecycle_legacy import inspect_legacy
        discovered = inspect_legacy()
        target = "beta" if args.beta else "stable" if args.stable else discovered["channel"]
        if target != discovered["channel"]:
            raise LifecycleBlocked("Cross-channel update requires a verified bidirectional migration; refusing to alter deployment")
        _adopt_verified_existing_installation(discovered["channel"])
        record = read(METADATA)
        if record is None:
            raise LifecycleBlocked("Verified legacy deployment metadata migration did not persist")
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
                or args.continue_without_backup or args.skip_start
                or args.cleanup_old_image):
            raise LifecycleBlocked("Update planning cannot include deployment mutation flags")
        plan_mode = "--check" if args.check else "--dry-run" if args.dry_run else "--prefetch"
        return _execute(
            "update_manager.py", plan_mode,
            *(["--beta"] if target == "beta" else []),
        )
    if target == "beta":
        result = _update_verified_beta(record, args)
        if result == 0:
            _offer_cleanup_after_cutover(record, explicit=args.cleanup_old_image)
        return result
    # Stable execution is still gated on immutable GHCR registry manifests
    # and compatible Stable bundle release upgrades.
    raise LifecycleBlocked("Stable deployment update requires verified registry digest and release compatibility")


def dispatch(argv: list[str] | None = None) -> int:
    """Serialize complete lifecycle transactions, including recovery/rollback."""
    try:
        from scripts import deploy_common as host
    except ModuleNotFoundError:
        import deploy_common as host
    with host.exclusive_lock():
        return _dispatch_locked(argv)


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
