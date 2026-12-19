"""Read-only admission checks for legacy host deployments.

This module deliberately does not infer a release channel from a checkout name
alone. A recovered channel must agree with the verified source, running image,
effective Compose configuration and resolved Alembic revision. No state is
written during inspection.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path

try:
    from scripts import deploy_common as host
    from scripts.lifecycle_metadata import MetadataError
except ImportError:
    import deploy_common as host
    from lifecycle_metadata import MetadataError

IMAGE_RE = re.compile(r"sha256:[a-f0-9]{64}")
PINNED_REF = "opensigweave-beta:local"
LEGACY_REF = "opensigweave-source-test:local"
MIGRATION_STAGES = ("preflight", "backup-verified", "image-tagging", "image-tagged",
                    "config-pinned", "restart-verified", "commit-ready")


def _write_migration_journal(path: Path, record: dict) -> None:
    """Atomically persist one validated migration transition (0600)."""
    if (record.get("format") != "osw-beta-pin-migration-v1"
            or record.get("stage") not in MIGRATION_STAGES
            or not IMAGE_RE.fullmatch(str(record.get("image_id", "")))
            or not re.fullmatch(r"[a-f0-9]{40}", str(record.get("revision", "")))
            or record.get("backup") != "beta-pin-migration.env.backup"
            or not re.fullmatch(r"[a-f0-9]{64}", str(record.get("backup_sha256", "")))
            or (record.get("previous_pin") is not None
                and not IMAGE_RE.fullmatch(str(record.get("previous_pin"))))):
        raise MetadataError("Malformed Beta pin migration journal")
    fd, filename = tempfile.mkstemp(prefix=".beta-pin-journal-", dir=path.parent)
    temporary = Path(filename)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        if path.is_symlink():
            raise MetadataError("Unsafe Beta pin migration journal")
        os.replace(temporary, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        temporary.unlink(missing_ok=True)


def _read_pin_journal(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MetadataError("Unreadable Beta pin migration journal; updates blocked") from exc
    _validate_pin_journal(value)
    return value


def _validate_pin_journal(record: dict) -> None:
    if (not isinstance(record, dict) or record.get("format") != "osw-beta-pin-migration-v1"
            or record.get("stage") not in MIGRATION_STAGES
            or not IMAGE_RE.fullmatch(str(record.get("image_id", "")))
            or not re.fullmatch(r"[a-f0-9]{40}", str(record.get("revision", "")))
            or record.get("backup") != "beta-pin-migration.env.backup"
            or not re.fullmatch(r"[a-f0-9]{64}", str(record.get("backup_sha256", "")))
            or (record.get("previous_pin") is not None
                and not IMAGE_RE.fullmatch(str(record.get("previous_pin"))))):
        raise MetadataError("Malformed Beta pin migration journal; updates blocked")


def _rollback_beta_pin(root: Path, journal: Path, backup: Path) -> None:
    record = _read_pin_journal(journal)
    source = root / ".env"
    if backup.is_symlink() or not backup.is_file() or stat.S_IMODE(backup.stat().st_mode) != 0o600:
        raise MetadataError("Verified Beta pin backup missing; updates blocked")
    if hashlib.sha256(backup.read_bytes()).hexdigest() != record.get("backup_sha256"):
        raise MetadataError("Beta pin backup digest mismatch; updates blocked")
    fd, filename = tempfile.mkstemp(prefix=".env-recovery-", dir=root)
    temp = Path(filename)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(backup.read_bytes()); handle.flush(); os.fsync(handle.fileno())
        os.replace(temp, source)
    finally:
        temp.unlink(missing_ok=True)
    prior = record.get("previous_pin")
    if prior:
        host.docker("image", "tag", prior, PINNED_REF)
    elif record.get("stage") in MIGRATION_STAGES[2:]:
        # Remove only the new alias; Docker retains the underlying image while
        # any container or other tag refers to it.
        host.docker("image", "rm", PINNED_REF)
    restored = inspect_legacy(root)
    if (restored.get("image_id") != record["image_id"]
            or restored.get("legacy_compose") is not True):
        raise MetadataError("Beta pin rollback could not verify original deployment; updates blocked")
    journal.unlink()
    backup.unlink()


def recover_legacy_beta_pin(root: Path | None = None) -> None:
    """Resolve an interrupted pin migration before any lifecycle mutation."""
    root = root or host.ROOT
    state = root / ".opensigweave"
    journal, backup = state / "beta-pin-migration.json", state / "beta-pin-migration.env.backup"
    if not journal.exists() and not journal.is_symlink():
        return
    if journal.is_symlink() or stat.S_IMODE(journal.stat().st_mode) != 0o600:
        raise MetadataError("Unsafe Beta pin migration journal; updates blocked")
    record = _read_pin_journal(journal)
    if backup.is_symlink() or not backup.is_file() or stat.S_IMODE(backup.stat().st_mode) != 0o600:
        raise MetadataError("Beta pin migration backup unavailable; updates blocked")
    if hashlib.sha256(backup.read_bytes()).hexdigest() != record["backup_sha256"]:
        raise MetadataError("Beta pin migration backup changed; updates blocked")
    # A fully applied target can be finalized only after strict live checks.
    try:
        actual = inspect_legacy(root)
        config = json.loads(host.compose("config", "--format", "json"))["services"]["opensigweave"]
        if (actual["channel"] == "beta" and actual["image_id"] == record["image_id"]
                and config.get("image") == PINNED_REF and config.get("pull_policy") == "never"):
            journal.unlink()
            backup.unlink()
            return
    except Exception:
        pass
    _rollback_beta_pin(root, journal, backup)


def read_update_journal() -> dict | None:
    """Conservatively block any pre-existing legacy update/recovery state.

    The legacy updater verifies the actual journal contents when resumed; an
    adoption probe must not read or reinterpret its recovery assertions.
    """
    base = host.ROOT / (".opensigweave" if host.bundle_mode() else ".git")
    journal = base / "opensigweave-update-state.json"
    if journal.exists() or journal.is_symlink():
        return {"pending": True}
    return None


def inspect_legacy(root: Path | None = None) -> dict:
    root = root or host.ROOT
    if read_update_journal() is not None:
        raise MetadataError("Existing update recovery journal must be resolved first")
    source_channel = host.current_channel()
    if source_channel not in ("main", "beta"):
        raise MetadataError("Cannot infer an installed Stable/Beta channel from development source")
    revision = host.current_sha()
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise MetadataError("Untrusted installed revision")
    env = host.parse_env(root / ".env")
    host.validate_config(env)
    host.healthcheck(env)
    effective = host.compose("config", "--format", "json")
    try:
        composed = json.loads(effective)
        application = composed["services"]["opensigweave"]
        configured_image = application["image"]
        project_name = composed["name"]
    except (ValueError, KeyError, TypeError) as exc:
        raise MetadataError("Cannot parse effective Compose application identity") from exc
    if not isinstance(project_name, str) or not project_name:
        raise MetadataError("Missing Compose project identity")
    cid = host.compose("ps", "-q", "opensigweave").strip()
    if not re.fullmatch(r"[a-f0-9]{12,64}", cid):
        raise MetadataError("No verifiable running application container")
    image_id = host.docker("container", "inspect", "--format", "{{.Image}}", cid).strip()
    if not IMAGE_RE.fullmatch(image_id):
        raise MetadataError("Invalid running image identity")
    if source_channel == "main":
        # A legacy alpha image/alias is NOT a Stable release.
        from scripts.release_target import TAG
        version = env.get("OSW_IMAGE_TAG", "")
        if not re.fullmatch(r"20\d\d\.(?:0[1-9]|1[0-2])", version):
            raise MetadataError("Legacy installation has no approved Stable version")
        if configured_image != f"{host.GHCR_REPO}:{version}":
            raise MetadataError("Compose does not reference the verified Stable release")
        host.verify_release_image(env, revision)
        host.verify_running_release_container(env)
        channel = "stable"
    else:
        # Both generations are inspected against the running container. The
        # old mutable alias is accepted only as a *source identity* for a
        # later explicit migration; the strict pinned target remains mandatory
        # for already migrated installations.
        pinned = (configured_image == PINNED_REF
                  and application.get("pull_policy") == "never")
        legacy = (configured_image == LEGACY_REF
                  and application.get("pull_policy") in (None, "never"))
        if not (pinned or legacy):
            raise MetadataError("Unrecognized Beta Compose image selection")
        selected_ref = configured_image
        label = host.docker("image", "inspect", "--format",
                            '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
                            selected_ref).strip()
        selected_id = host.docker("image", "inspect", "--format", "{{.Id}}", selected_ref).strip()
        variables = host.docker(
            "image", "inspect", "--format",
            '{{range .Config.Env}}{{println .}}{{end}}', image_id,
        ).splitlines()
        if (label != revision or selected_id != image_id
                or "OSW_RELEASE_SHA=" + revision not in variables
                or "OSW_RELEASE_TAG=" + host.BETA_ENGINE_TAG not in variables):
            raise MetadataError("Beta image provenance differs from installed source/container")
        channel = "beta"
        version = host.BETA_ENGINE_TAG
    schema = host.check_migration()
    return {
        "schema": 1,
        "channel": channel,
        "version": version,
        "git_commit": revision,
        "image_id": image_id,
        "registry_digest": None,
        "database_schema_version": schema,
        "filesystem_layout_version": "1",
        "effective_compose_sha256": hashlib.sha256(effective.encode("utf-8")).hexdigest(),
        "last_successful_operation": "legacy-inspection",
        "compose_project": project_name,
        "legacy_compose": source_channel == "beta" and configured_image == LEGACY_REF,
    }


def migrate_legacy_beta_pin(root: Path | None = None) -> dict:
    """Pin a proven legacy Beta image without pulling/building or touching data.

    Journal stages: preflight, backup-verified, image-tagged, config-pinned,
    restart-verified, commit-ready. Recovery/rollback policy is deliberately
    left to the caller; an existing journal blocks repeat mutation.
    """
    root = root or host.ROOT
    state = root / ".opensigweave"
    journal = state / "beta-pin-migration.json"
    source = root / ".env"
    backup = state / "beta-pin-migration.env.backup"
    if journal.exists() or journal.is_symlink():
        raise MetadataError("Interrupted Beta image pin migration requires recovery")
    inspected = inspect_legacy(root)
    effective = json.loads(host.compose("config", "--format", "json"))
    service = effective["services"]["opensigweave"]
    if (inspected["channel"] != "beta" or service.get("image") != LEGACY_REF
            or not source.is_file() or source.is_symlink()
            or stat.S_IMODE(source.stat().st_mode) != 0o600):
        raise MetadataError("Legacy Beta image pin migration preconditions failed")
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.is_symlink() or stat.S_IMODE(state.stat().st_mode) & 0o077:
        raise MetadataError("Lifecycle state directory must be private")
    try:
        previous_pin = host.docker("image", "inspect", "--format", "{{.Id}}", PINNED_REF).strip()
        if not IMAGE_RE.fullmatch(previous_pin):
            raise MetadataError("Existing Beta pin tag has invalid image identity")
    except Exception:
        previous_pin = None
    payload = {"format": "osw-beta-pin-migration-v1", "stage": "preflight",
               "image_id": inspected["image_id"], "revision": inspected["git_commit"],
               "backup": backup.name, "backup_sha256": "0" * 64,
               "previous_pin": previous_pin}
    fd = os.open(journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, sort_keys=True); handle.write("\n")
        handle.flush(); os.fsync(handle.fileno())
    try:
        shutil.copyfile(source, backup)
        os.chmod(backup, 0o600)
        with backup.open("rb") as handle: os.fsync(handle.fileno())
        payload["backup_sha256"] = hashlib.sha256(backup.read_bytes()).hexdigest()
        payload["stage"] = "backup-verified"
        _write_migration_journal(journal, payload)
        # Record intent before Docker can mutate a tag, so recovery also
        # handles a process death between successful tagging and verification.
        payload["stage"] = "image-tagging"
        _write_migration_journal(journal, payload)
        host.docker("image", "tag", inspected["image_id"], PINNED_REF)
        tagged = host.docker("image", "inspect", "--format", "{{.Id}}", PINNED_REF).strip()
        if tagged != inspected["image_id"]:
            raise MetadataError("Pinned Beta tag does not identify the verified image")
        payload["stage"] = "image-tagged"
        _write_migration_journal(journal, payload)
        from scripts.lifecycle_compose import pin_fresh_beta_env
        pin_fresh_beta_env(source)
        payload["stage"] = "config-pinned"
        _write_migration_journal(journal, payload)
        verified = inspect_legacy(root)
        final_config = host.compose("config", "--format", "json")
        if (verified["image_id"] != inspected["image_id"]
                or json.loads(final_config)["services"]["opensigweave"].get("image") != PINNED_REF
                or json.loads(final_config)["services"]["opensigweave"].get("pull_policy") != "never"):
            raise MetadataError("Pinned Beta deployment verification failed")
        payload["stage"] = "commit-ready"
        _write_migration_journal(journal, payload)
        return verified
    except Exception as original:
        try:
            _rollback_beta_pin(root, journal, backup)
        except Exception as rollback_error:
            raise MetadataError("Beta pin migration failed and automatic rollback was incomplete; updates blocked") from rollback_error
        raise original
        raise
