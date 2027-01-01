"""Channel-bound, optional-backup updater with fail-closed migration handling."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
import re
import sys

from deploy_common import (
    ROOT, BETA_ENGINE_TAG, DeploymentError, check_migration, compose, current_channel,
    current_sha, docker, exclusive_lock, git, healthcheck, info, ok, parse_env,
    pristine, remote_sha, run, service_state, system_checks, validate_config, warn,
    verify_release_image, verify_running_release_container, bundle_mode,
    verify_upgrade_storage_and_project,
)
from config_manager import ENV, migrate_config
from release_target import latest_release, release_tag_sha

CRITICAL_PATHS = (
    "migrations/", "adapters/", "rspamd/", "core/engine_contract.py",
    "core/engine_service.py", "core/migration_integrity.py",
    "scripts/migration_integrity.py", "main.py", "models.py", "database.py", "alembic.ini",
    "compose.yaml", "Dockerfile", ".env.example", "backup_", "src/main.py", "src/database.py", "src/models.py",
    "src/auth_config.py", "deploy/",
)
UPDATE_JOURNAL = ROOT / (".opensigweave" if bundle_mode() else ".git") / "opensigweave-update-state.json"


def read_update_journal() -> dict | None:
    """Read only a private, bounded regular file; never follow journal links."""
    try:
        fd = os.open(UPDATE_JOURNAL, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise DeploymentError("Unsafe update journal; manual inspection required", 8) from exc
    try:
        metadata = os.fstat(fd)
        if (not stat.S_ISREG(metadata.st_mode) or
                stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_size > 65536):
            raise DeploymentError("Untrusted update journal file type, mode or size", 8)
        with os.fdopen(fd, "r", encoding="utf-8") as file:
            fd = -1
            record = json.load(file)
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        raise DeploymentError("Unreadable update journal; manual inspection required", 8) from exc
    finally:
        if fd != -1:
            os.close(fd)
    if not isinstance(record, dict):
        raise DeploymentError("Invalid update journal format", 8)
    if (record.get("channel") not in ("dev", "beta", "main")
            or record.get("stage") not in (
                "backup-pending", "backup-verified", "source-switch", "migration", "migration-snapshot",
                "migration-complete", "restart-verify"
            )
            or any(not isinstance(record.get(key), str) or not re.fullmatch(
                r"[a-f0-9]{40,64}", record[key]) for key in ("installed", "target"))):
        raise DeploymentError("Invalid update journal revision or stage", 8)
    backup = record.get("backup", {})
    if isinstance(backup, str):  # Historical journal written before structured status.
        backup = {"status": "verified", "file_key": backup} if backup else {"status": "unknown"}
        record["backup"] = backup
    if not isinstance(backup, dict):
        raise DeploymentError("Invalid update recovery metadata", 8)
    return record


def ensure_no_incomplete_update() -> None:
    """Never assume a partially migrated schema can be automatically rolled back."""
    record = read_update_journal()
    if record is None:
        return
    backup = record["backup"]
    stage = record["stage"]
    guidance = (
        "Only an evidenced migration-complete/restart-verify state may be "
        "continued with ./osw.sh update --resume; otherwise inspect and restore "
        "to a fresh isolated Compose project."
    )
    raise DeploymentError(
        "An earlier update did not finish: "
        f"stage={stage}, target={record['target']}, "
        f"backup_status={backup.get('status', 'unknown')}. "
        "Do not start another update or revert code on a potentially migrated database. "
        + guidance, 8
    )


def write_update_journal(*, channel: str, installed: str, target: str,
                         backup: dict, stage: str = "source-switch",
                         migration_integrity: dict | None = None,
                         config_sha256: str | None = None,
                         expected_stage: str | None = None) -> None:
    """Atomically persist backup provenance and the current update stage (0600)."""
    record = {
        "channel": channel, "installed": installed, "target": target,
        "backup": backup, "stage": stage,
    }
    if migration_integrity is not None:
        # Only counts/hashes, never stored HTML, identity data or credentials.
        record["migration_integrity"] = migration_integrity
    if config_sha256 is not None:
        if not re.fullmatch(r"[a-f0-9]{64}", config_sha256):
            raise DeploymentError("Invalid configuration fingerprint", 8)
        record["config_sha256"] = config_sha256
    if stage not in {
        "backup-pending", "backup-verified", "source-switch", "migration",
        "migration-snapshot", "migration-complete", "restart-verify",
    }:
        raise DeploymentError("Invalid update journal stage", 8)
    if UPDATE_JOURNAL.is_symlink():
        raise DeploymentError("Unsafe update journal path", 8)
    transitions = {
        "backup-pending": "backup-verified",
        "backup-verified": "source-switch",
    }
    replacing = expected_stage is not None
    if replacing:
        current = read_update_journal()
        if (transitions.get(expected_stage) != stage or current is None
                or set(current) != {"channel", "installed", "target", "backup", "stage"}
                or current.get("stage") != expected_stage
                or current.get("channel") != channel
                or current.get("installed") != installed
                or current.get("target") != target):
            raise DeploymentError("Update journal changed before stage commit", 8)
    if stage in ("source-switch", "backup-pending") and not replacing:
        descriptor = os.open(
            UPDATE_JOURNAL, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        destination = UPDATE_JOURNAL
    else:
        descriptor, name = tempfile.mkstemp(
            prefix=".osw-update-journal-", dir=UPDATE_JOURNAL.parent
        )
        destination = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(record, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        if replacing and read_update_journal() != current:
            raise DeploymentError("Update journal changed before stage commit", 8)
        if stage not in ("source-switch", "backup-pending") or replacing:
            os.replace(destination, UPDATE_JOURNAL)
        # Directory sync matters when power fails after file creation/replace.
        directory = os.open(UPDATE_JOURNAL.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if stage not in ("source-switch", "backup-pending") or replacing:
            destination.unlink(missing_ok=True)


def clear_update_journal() -> None:
    if UPDATE_JOURNAL.is_symlink():
        raise DeploymentError("Unsafe update journal path", 8)
    UPDATE_JOURNAL.unlink(missing_ok=True)
    directory = os.open(UPDATE_JOURNAL.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def assert_pinned_running_image(channel: str, target: str,
                                env: dict[str, str]) -> None:
    if channel == "main":
        verify_running_release_container(env)
    elif not beta_image_current(target):
        raise DeploymentError(
            "Running development container is not the verified target image", 8
        )


def _env_sha256() -> str:
    """Fingerprint a protected configuration without logging its contents."""
    if ENV.is_symlink() or not ENV.is_file() or stat.S_IMODE(ENV.stat().st_mode) != 0o600:
        raise DeploymentError("Protected .env must be a regular 0600 file", 8)
    return hashlib.sha256(ENV.read_bytes()).hexdigest()


def resume_verified_update() -> None:
    """Finish an already-verified migration; never replay an unknown migration."""
    with exclusive_lock():
        record = read_update_journal()
        if record is None:
            raise DeploymentError("No interrupted update journal exists", 8)
        if record["stage"] not in ("migration-complete", "restart-verify"):
            raise DeploymentError(
                "Migration completion is not proven. Do not retry migrations or roll back "
                "code; inspect the journal and restore a verified archive into a fresh "
                "isolated target instead.", 8
            )
        snapshot = record.get("migration_integrity")
        fingerprint = record.get("config_sha256")
        if (not isinstance(snapshot, dict) or
                snapshot.get("format") != "opensigweave-migration-integrity-v1" or
                not isinstance(snapshot.get("tables"), dict) or
                not snapshot["tables"] or
                not isinstance(fingerprint, str) or
                not re.fullmatch(r"[a-f0-9]{64}", fingerprint)):
            raise DeploymentError("Interrupted update lacks trusted migration/config evidence", 8)
        pristine()
        if current_sha() != record["target"]:
            raise DeploymentError("Installed revision differs from journal target; do not resume", 8)
        if not bundle_mode() and current_channel() != record["channel"]:
            raise DeploymentError("Checkout channel changed after interruption", 8)
        if _env_sha256() != fingerprint:
            raise DeploymentError("Protected configuration changed after migration; manual review required", 8)
        env = parse_env(ENV)
        validate_config(env)
        if bundle_mode():
            from release_bundle import read_manifest
            manifest = read_manifest(ROOT)
            if (record["channel"] != "main" or manifest["revision"] != record["target"]
                    or env.get("OSW_IMAGE_TAG") != manifest["tag"]):
                raise DeploymentError("Release bundle/manifest identity changed after interruption", 8)
            verify_release_image(env, record["target"])
        elif record["channel"] == "main":
            verify_release_image(env, record["target"])
        else:
            label = docker(
                "image", "inspect", "--format",
                '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
                beta_local_image(),
            ).strip()
            if label != record["target"]:
                raise DeploymentError("Local image revision differs from recovery target", 8)
        compose("config", "--quiet")
        service_state("postgres")
        current_revision = parse_alembic_revision(compose(
            "run", "--rm", "--no-deps", "opensigweave", "alembic", "current",
            timeout=120,
        ))
        target_head = parse_alembic_revision(compose(
            "run", "--rm", "--no-deps", "opensigweave", "alembic", "heads",
            timeout=120,
        ))
        if current_revision != target_head or current_revision != snapshot.get("target_revision"):
            raise DeploymentError(
                "Database schema is not the previously verified target; restore on fresh target", 8
            )
        verify_migration_integrity(snapshot)
        # Provenance and durable rows now have independent read-only evidence.
        # Mark the point at which a SIGTERM or power loss can safely retry only
        # service creation/health, without repeating database migrations.
        write_update_journal(
            channel=record["channel"], installed=record["installed"],
            target=record["target"], backup=record["backup"],
            stage="restart-verify", migration_integrity=snapshot,
            config_sha256=fingerprint,
        )
        info("Verified prior migration and configuration; starting target image only")
        compose("up", "-d", "--no-deps", "--force-recreate", "--wait",
                "--wait-timeout", "240", "opensigweave", timeout=600)
        healthcheck(env)
        assert_pinned_running_image(record["channel"], record["target"], env)
        clear_update_journal()
        ok("Interrupted update safely resumed: schema and persistent rows verified, "
           "target container healthy")
        print(recovery_guidance(record["backup"]))


def preflight() -> dict[str, str]:
    system_checks()
    pristine()
    env = parse_env(ENV)
    validate_config(env)
    if bundle_mode():
        from release_bundle import read_manifest
        published = read_manifest(ROOT)
        if env.get("OSW_IMAGE_TAG") != published["tag"]:
            raise DeploymentError("Installed bundle and OSW_IMAGE_TAG differ; do not use a moving or unrelated image", 4)
        verify_release_image(env, published["revision"])
    compose("config", "--quiet")
    for service in ("postgres", "opensigweave"):
        service_state(service)
    revision = check_migration()
    db_version = compose(
        "exec", "-T", "postgres", "sh", "-c",
        'psql -At -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SHOW server_version"',
    )
    app_id = compose("ps", "-q", "opensigweave")
    mounts = json.loads(docker("inspect", "--format", "{{json .Mounts}}", app_id))
    destinations = ("/data/signatures", "/app/.idp", "/app/backups") if bundle_mode() else ("/data/signatures", "/app/.idp")
    for destination in destinations:
        if not any(x.get("Destination") == destination and x.get("Type") == "volume" for x in mounts):
            raise DeploymentError(f"Persistent data volume missing: {destination}", 6)
    database_id = compose("ps", "-q", "postgres")
    db_mounts = json.loads(docker("inspect", "--format", "{{json .Mounts}}", database_id))
    if not any(x.get("Destination") == "/var/lib/postgresql/data" and x.get("Type") == "volume" for x in db_mounts):
        raise DeploymentError("Persistent PostgreSQL data volume missing", 6)
    verify_upgrade_storage_and_project(env=env, app_id=app_id, db_id=database_id,
                                       mounts=mounts, db_mounts=db_mounts)
    info(f"PostgreSQL={db_version} Alembic={revision}; persistent mounts verified")
    return env


def _backup_command(*args: str) -> dict:
    """Parse structured responses from the existing in-container Backup Rules CLI."""
    try:
        raw = compose("exec", "-T", "opensigweave", "python", "-m", "backup_cli",
                      "preupdate", *args, timeout=7200)
        result = json.loads(raw)
    except (DeploymentError, ValueError, TypeError) as exc:
        raise DeploymentError(
            "Cannot query or execute the in-container backup service. "
            "Check PostgreSQL, running containers and application logs.", 7
        ) from exc
    if not isinstance(result, dict) or result.get("status") not in {
        "not_configured", "configured", "verified", "failed"
    }:
        raise DeploymentError("Invalid response from backup service", 7)
    return result


def detect_backup() -> dict:
    """Read-only check, including upgrades from older app images lacking this CLI.

    A legacy container may not contain the new preupdate command yet. Only
    PostgreSQL can then establish that zero enabled Backup Rules exist;
    otherwise fail closed and ask for an explicit backup override.
    """
    try:
        return _backup_command("--check")
    except DeploymentError as previous:
        sql_table = "SELECT to_regclass('public.backup_rules')"
        try:
            present = compose(
                "exec", "-T", "postgres", "sh", "-c",
                'psql -At -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "' + sql_table + '"',
                timeout=120,
            ).strip()
            if not present:
                return {"status": "not_configured"}
            count = compose(
                "exec", "-T", "postgres", "sh", "-c",
                'psql -At -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c '
                '"SELECT count(*) FROM public.backup_rules WHERE is_enabled IS TRUE"',
                timeout=120,
            ).strip()
            if count == "0":
                return {"status": "not_configured"}
        except DeploymentError:
            pass
        raise DeploymentError(
            "Cannot verify Backup Rules using this application image; "
            "a configured rule or an unavailable backup service must be "
            "treated as a backup failure.", 7
        ) from previous


def create_backup() -> dict:
    """Execute selected active rule and verify the retained encrypted artifact."""
    result = _backup_command()
    if result["status"] != "verified":
        raise DeploymentError(
            result.get("reason", "Configured backup did not produce a verified archive"), 7
        )
    ok("Encrypted pre-update backup verified: "
       f"rule={json.dumps(result['rule_name'])}, location={json.dumps(result['location_name'])}, "
       f"archive={json.dumps(result['file_key'])}")
    return result


def select_backup_for_update(*, yes: bool, continue_without_backup: bool) -> dict:
    """No rule is normal; a failed rule requires an explicit separate decision."""
    try:
        detected = detect_backup()
        if detected["status"] == "not_configured":
            info("No backup configured. Continuing normally.")
            return {"status": "not_configured"}
        if detected["status"] != "configured":
            raise DeploymentError(detected.get("reason", "Backup configuration is unusable"), 7)
        info("Pre-update backup selected: "
             f"rule={json.dumps(detected['rule_name'])}, location={json.dumps(detected['location_name'])}")
        return create_backup()
    except DeploymentError as exc:
        warn(f"Pre-update backup failed: {exc}")
        if continue_without_backup:
            info("Explicit override accepted: continuing without a verified recovery point")
            return {"status": "failed_and_overridden"}
        if sys.stdin.isatty():
            try:
                answer = input("Backup failed. Continue updating without a backup? [y/N] ")
            except (EOFError, KeyboardInterrupt):
                answer = ""
            if answer.strip().lower() == "y":
                info("Administrator explicitly accepted an update without a recovery point")
                return {"status": "failed_and_overridden"}
        raise DeploymentError(
            "Backup failed and continuing without a backup was not authorized. "
            "Source, containers and data are unchanged.", 7
        ) from exc


def recovery_guidance(backup: dict) -> str:
    if backup.get("status") == "verified":
        return ("Follow the documented fresh-target restore procedure using archive "
                f"{json.dumps(backup.get('file_key', '(unknown)'))} at Backup Location "
                f"{json.dumps(backup.get('location_name', '(unknown)'))}.")
    return ("No verified recovery point exists. Do not automatically roll back code "
            "after a schema migration; investigate and recover manually.")


def confirm_update() -> None:
    """Require one exact affirmative answer; EOF and interrupts cancel safely."""
    try:
        answer = input("Apply this update? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer != "y":
        raise DeploymentError("Update cancelled", 4)


def pin_release_image_tag(tag: str) -> None:
    """Atomically persist the exact published image tag, never a moving alias."""
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag):
        raise DeploymentError("Invalid image tag", 4)
    if ENV.is_symlink() or not ENV.is_file():
        raise DeploymentError("Missing or symlinked .env", 4)
    original = ENV.read_text(encoding="utf-8")
    lines = original.splitlines()
    result = []
    replaced = 0
    for line in lines:
        if re.match(r"^\s*OSW_IMAGE_TAG\s*=", line):
            result.append(f'OSW_IMAGE_TAG="{tag}"')
            replaced += 1
        else:
            result.append(line)
    if replaced > 1:
        raise DeploymentError("Duplicate OSW_IMAGE_TAG entries", 4)
    if not replaced:
        result.append(f'OSW_IMAGE_TAG="{tag}"')
    new_text = "\n".join(result) + "\n"
    if new_text == original:
        return
    descriptor, temporary = tempfile.mkstemp(prefix=".env.release-", dir=ENV.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(new_text)
            file.flush()
            os.fsync(file.fileno())
        validate_config(parse_env(Path(temporary)))
        if ENV.is_symlink():
            raise DeploymentError("Refusing to overwrite symlinked configuration", 4)
        os.replace(temporary, ENV)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def checkout_target_channel(channel: str, target: str) -> None:
    """Switch only when the target is reachable without rewriting branch history."""
    if current_channel() == channel:
        return
    if channel != "beta":
        raise DeploymentError("Cross-channel main updates require a separate release checkout", 4)
    branches = git("branch", "--list", "beta").strip()
    if branches:
        local_beta = git("rev-parse", "refs/heads/beta")
        if git("merge-base", "beta", target) != local_beta:
            raise DeploymentError("Existing beta branch cannot fast-forward; use an isolated test checkout", 4)
        git("switch", "beta")
    else:
        git("switch", "--create", "beta", "--track", "origin/beta")


def validate_target(target: str, *, allow_divergent: bool = False) -> list[str]:
    if not re.fullmatch("[0-9a-f]{40,64}", target):
        raise DeploymentError("Invalid remote Git object ID", 4)
    git("cat-file", "-e", f"{target}^{{commit}}")
    if not allow_divergent and git("merge-base", "HEAD", target) != current_sha():
        raise DeploymentError("Remote is not a fast-forward; manual review required", 4)
    files = git("diff", "--name-only", "HEAD", target).splitlines()
    return [name for name in files if name.startswith(CRITICAL_PATHS)]


def show_plan(channel: str, installed: str, remote: str, critical: list[str] | None) -> None:
    print(f"Channel: {channel}\nInstalled commit: {installed}\nRemote commit:    {remote}")
    if installed == remote:
        ok("No update available")
        return
    info("A newer or different remote commit exists")
    if critical is None:
        warn("Target not fetched locally. Breaking changes and release notes cannot yet be assessed.")
        print("Run ./osw.sh update --prefetch, then --dry-run to review the full diff.")
        return
    print("Changes:\n" + (git("log", "--format=%h %s", "-n", "12", f"{installed}..{remote}") or "(none)"))
    if critical:
        warn("Critical paths changed; review migration/adapters before activation:")
        for name in critical[:40]:
            print(f"  {name}")
    else:
        ok("No adapter, migration, Compose or configuration paths changed")
    print("Review docs/UPGRADE.md and the relevant release notes before applying.")


BETA_LOCAL_IMAGE = "opensigweave-source-test:local"


def beta_local_image() -> str:
    """Return exact persisted image for managed Beta or the legacy test image."""
    if ENV.is_symlink():
        raise DeploymentError("Untrusted Beta configuration symlink", 4)
    if not ENV.exists():
        return BETA_LOCAL_IMAGE
    env = parse_env(ENV)
    selector_keys = ("OSW_IMAGE_REF", "OSW_LOCAL_IMAGE", "OSW_PULL_POLICY")
    if any(key in env for key in selector_keys):
        from lifecycle_compose import assert_beta_pinned, BETA_IMAGE
        assert_beta_pinned(env)
        return BETA_IMAGE
    return BETA_LOCAL_IMAGE


def beta_image_current(revision: str) -> bool:
    """Verify both the locally built commit and the actually running image.

    A beta checkout may coexist with a running alpha container. Git SHA alone
    is not sufficient. Unlabeled/missing older images require one new build.
    """
    try:
        label = docker(
            "image", "inspect", "--format",
            '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
            beta_local_image(),
        )
        identity = docker("image", "inspect", "--format",
                          '{{range .Config.Env}}{{println .}}{{end}}', beta_local_image()).splitlines()
        if (label.strip() != revision or "OSW_RELEASE_TAG=" + BETA_ENGINE_TAG not in identity
                or "OSW_RELEASE_SHA=" + revision not in identity):
            return False
        image_id = docker("image", "inspect", "--format", "{{.Id}}", beta_local_image()).strip()
        container_id = compose("ps", "-q", "opensigweave").strip()
        if not image_id or not container_id:
            return False
        running_image_id = docker(
            "inspect", "--format", "{{.Image}}", container_id
        ).strip()
        return image_id == running_image_id
    except DeploymentError:
        return False


def parse_alembic_revision(output: str) -> str:
    """Extract one revision from Alembic output; never trust BuildKit headers."""
    found = re.findall(
        r"(?m)^\s*([0-9][a-zA-Z0-9_]{3,63})(?:\s+\(head\))?\s*$",
        output,
    )
    if len(found) != 1:
        raise DeploymentError(
            "Could not verify exactly one Alembic revision; "
            "inspect migration state before retrying",
            8,
        )
    return found[0]


MIGRATION_INTEGRITY_PREFIX = "OSW_MIGRATION_INTEGRITY:"


def _parse_integrity_result(output: str) -> dict:
    # Docker Compose can prepend build/status lines; require exactly one
    # machine-readable result instead of treating process logs as evidence.
    records = [
        line.removeprefix(MIGRATION_INTEGRITY_PREFIX)
        for line in output.splitlines()
        if line.startswith(MIGRATION_INTEGRITY_PREFIX)
    ]
    if len(records) != 1 or len(records[0].encode("utf-8")) > 32768:
        raise DeploymentError("Missing or ambiguous migration-integrity result", 8)
    try:
        record = json.loads(records[0])
    except ValueError as exc:
        raise DeploymentError("Invalid migration-integrity result", 8) from exc
    if not isinstance(record, dict) or record.get("format") != "opensigweave-migration-integrity-v1":
        raise DeploymentError("Unexpected migration-integrity format", 8)
    return record


def capture_migration_integrity() -> dict:
    """Read-only snapshot of durable rows from the STOPPED application's DB."""
    output = compose(
        "run", "--rm", "--no-deps", "opensigweave",
        "python", "scripts/migration_integrity.py", "snapshot", timeout=300,
    )
    record = _parse_integrity_result(output)
    if (not isinstance(record.get("tables"), dict) or
            not record["tables"] or
            not isinstance(record.get("source_revision"), str) or
            not isinstance(record.get("target_revision"), str)):
        raise DeploymentError("Incomplete migration-integrity snapshot", 8)
    return record


def verify_migration_integrity(snapshot_record: dict) -> None:
    """Require the target schema and every pre-upgrade preserved value."""
    output = compose(
        "run", "--rm", "--no-deps", "opensigweave",
        "python", "scripts/migration_integrity.py", "verify",
        "--snapshot-json", json.dumps(snapshot_record, sort_keys=True, separators=(",", ":")),
        timeout=300,
    )
    result = _parse_integrity_result(output)
    if (result.get("status") != "verified" or
            result.get("source_revision") != snapshot_record.get("source_revision") or
            result.get("target_revision") != snapshot_record.get("target_revision") or
            result.get("verified_tables") != sorted(snapshot_record.get("tables", {}))):
        raise DeploymentError("Post-migration data integrity was not confirmed", 8)


def apply_update(channel: str, remote: str, *, yes: bool,
                 approve_breaking: bool, skip_start: bool,
                 continue_without_backup: bool = False,
                 release_tag: str | None = None) -> None:
    with exclusive_lock():
        ensure_no_incomplete_update()
        env = preflight()
        installed = current_sha()
        if installed == remote and current_channel() == channel:
            if channel != "beta" or beta_image_current(remote):
                ok("Already up-to-date: source, running image and schema verified")
                return
            info("Beta Git commit is current, but the running image needs rebuilding")
        info(f"Fetching authorized {channel} source without executing downloaded scripts")
        if release_tag:
            if channel != "main":
                raise DeploymentError("A published release tag can only be used on main", 4)
            git("fetch", "--no-tags", "origin",
                f"refs/tags/{release_tag}:refs/tags/{release_tag}")
            fetched = git("rev-parse", f"refs/tags/{release_tag}^{{commit}}")
            # Verify that a release tag is an ancestor of the authorized main.
            git("fetch", "--no-tags", "origin", "refs/heads/main:refs/remotes/origin/main")
            main_head = git("rev-parse", "refs/remotes/origin/main")
            if git("merge-base", fetched, main_head) != fetched:
                raise DeploymentError("Published tag is not on the authorized main history", 4)
        else:
            git("fetch", "--no-tags", "origin", f"refs/heads/{channel}:refs/remotes/origin/{channel}")
            fetched = git("rev-parse", f"refs/remotes/origin/{channel}")
        if fetched != remote:
            raise DeploymentError("Remote moved or release tag changed; recheck before applying", 4)
        switching_channel = current_channel() != channel
        allow_divergent = switching_channel or bool(release_tag)
        critical = validate_target(fetched, allow_divergent=allow_divergent)
        if installed == fetched and channel == "beta":
            info("Git commit is current; the local beta image still needs deployment")
        else:
            show_plan(channel, installed, fetched, critical)
        if critical:
            warn("Critical changes detected; migration and backup safeguards remain active")
        if not yes:
            confirm_update()
        if channel == "main":
            # Pin the exact published version BEFORE changing source or schema.
            if not release_tag:
                raise DeploymentError("Main updates require an approved published release tag", 4)
            info("Pre-pulling and verifying the exact published release image")
            os.environ["OSW_IMAGE_TAG"] = release_tag
            compose("pull", "opensigweave", timeout=1800)
            verify_release_image({**env, "OSW_IMAGE_TAG": release_tag}, fetched)
        # Journal the backup boundary before a configured backup can create or
        # replace an encrypted recovery artifact. If backup work is interrupted,
        # lifecycle recovery must keep its blocker even when source and runtime
        # still appear unchanged.
        write_update_journal(channel=channel, installed=installed, target=fetched,
                             backup={"status": "pending"}, stage="backup-pending")
        backup = select_backup_for_update(
            yes=yes, continue_without_backup=continue_without_backup,
        )
        if backup["status"] != "verified":
            info("No verified pre-update recovery point exists for this update.")
        write_update_journal(channel=channel, installed=installed, target=fetched,
                             backup=backup, stage="backup-verified",
                             expected_stage="backup-pending")
        write_update_journal(channel=channel, installed=installed, target=fetched,
                             backup=backup, stage="source-switch",
                             expected_stage="backup-verified")
        info("Checking out the authorized channel and fast-forwarding its source")
        checkout_target_channel(channel, fetched)
        if git("merge-base", "HEAD", fetched) == installed:
            git("merge", "--ff-only", fetched)
        else:
            git("checkout", "-B", channel, fetched)
        if current_channel() != channel:
            raise DeploymentError("Checkout channel changed unexpectedly; inspect deployment", 8)
        env = parse_env(ENV)
        validate_config(env)
        migrate_config(yes=True)
        if release_tag:
            pin_release_image_tag(release_tag)
        compose("config", "--quiet")
        if channel == "main":
            info("Using pre-pulled, SHA-verified GHCR image (no build)")
        else:
            if channel == "beta":
                info(f"Building OpenSigWeave Beta {BETA_ENGINE_TAG} from verified commit {fetched}")
            else:
                info(f"Building the {channel} development image from commit {fetched}")
            os.environ["OSW_BUILD_REVISION"] = fetched
            os.environ["OSW_BUILD_TAG"] = BETA_ENGINE_TAG if channel == "beta" else ""
            try:
                compose("build", "--pull", "opensigweave", timeout=3600)
                if channel == "beta":
                    built_revision = docker(
                        "image", "inspect", "--format",
                        '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
                        beta_local_image(),
                    ).strip()
                    if built_revision != fetched:
                        raise DeploymentError(
                            "Local beta image revision label does not match the authorized Git commit",
                            8,
                        )
            finally:
                os.environ.pop("OSW_BUILD_REVISION", None)
                os.environ.pop("OSW_BUILD_TAG", None)
        write_update_journal(channel=channel, installed=installed, target=fetched,
                             backup=backup, stage="migration")
        info("Stopping application to serialize Alembic migration")
        compose("stop", "--timeout", "30", "opensigweave", timeout=120)
        try:
            evidence = capture_migration_integrity()
            write_update_journal(
                channel=channel, installed=installed, target=fetched,
                backup=backup, stage="migration-snapshot",
                migration_integrity=evidence,
            )
            compose("run", "--rm", "--no-deps", "opensigweave", "alembic", "upgrade", "head", timeout=1200)
            current_output = compose(
                "run", "--rm", "--no-deps", "opensigweave", "alembic", "current", timeout=120
            )
            heads_output = compose(
                "run", "--rm", "--no-deps", "opensigweave", "alembic", "heads", timeout=120
            )
            revision = parse_alembic_revision(current_output)
            heads = parse_alembic_revision(heads_output)
            if revision != heads:
                raise DeploymentError(
                    f"Post-migration Alembic mismatch: current={revision}, head={heads}", 8
                )
            verify_migration_integrity(evidence)
            info(f"Alembic and persisted-row integrity verified: {revision}")
        except DeploymentError as exc:
            raise DeploymentError(
                "Database migration failed. Do NOT roll back application code on a "
                "potentially migrated database. " + recovery_guidance(backup) +
                f" Reason: {exc}", 8
            ) from exc
        write_update_journal(channel=channel, installed=installed, target=fetched,
                             backup=backup, stage="migration-complete",
                             migration_integrity=evidence, config_sha256=_env_sha256())
        if skip_start:
            warn("Schema migration verified; application deliberately remains stopped (--skip-start).")
            info("Recovery journal retained. Start and verify the target using ./osw.sh update --resume.")
            print(f"Commit: {current_sha()}\n{recovery_guidance(backup)}")
            return
        try:
            info("Starting updated OpenSigWeave")
            compose("up", "-d", "--no-deps", "--force-recreate", "--wait",
                    "--wait-timeout", "240", "opensigweave", timeout=600)
            healthcheck(parse_env(ENV))
            assert_pinned_running_image(channel, fetched, parse_env(ENV))
        except DeploymentError as exc:
            raise DeploymentError(
                "Post-migration startup or healthcheck failed. Automatic rollback is unsafe. "
                + recovery_guidance(backup) + f" Reason: {exc}", 8
            ) from exc
        clear_update_journal()
        if os.environ.get("OSW_MANAGED_LIFECYCLE") != "1":
            ok(f"Update successful: channel={channel} commit={current_sha()}")
        print(recovery_guidance(backup))
        if any(path.startswith(("adapters/mailcow/", "rspamd/")) for path in critical):
            info("Mailcow integration files changed. Open the Engine's mail adapter settings and review the "
                 "installed adapter version. If an update is offered, run its verified command on the Mailcow host.")



def show_bundle_plan(installed: str, remote: str, release_tag: str) -> None:
    from release_bundle import read_manifest, FILES
    current_tag = read_manifest(ROOT)["tag"]
    print(f"Channel: main (minimal verified release package)")
    print(f"Installed release: {current_tag} | commit: {installed}")
    print(f"Available release: {release_tag} | commit: {remote}")
    if installed == remote:
        ok("No newer published release is available")
    else:
        warn("Review the release notes and schema changes before applying.")
        print("Only the following installation files will be replaced:")
        print("  " + "\n  ".join(FILES) + "\n  .opensigweave-release.json")
    print("Application and PostgreSQL images remain separate, version-pinned Docker pulls.")


def apply_bundle_update(remote: str, release_tag: str, *, yes: bool,
                        skip_start: bool, continue_without_backup: bool) -> None:
    """Git-free main update preserving the normal backup, migration and journal gates."""
    import shutil
    import tempfile as tmp
    from release_bundle import fetch_verified_bundle, install_files
    with exclusive_lock():
        ensure_no_incomplete_update()
        pristine()
        env = preflight()
        installed = current_sha()
        if installed == remote:
            # preflight checked running services/schema, and pristine checked
            # every allowlisted host file in the existing release manifest.
            ok("Installed release already matches the approved published commit")
            return
        show_bundle_plan(installed, remote, release_tag)
        if not yes:
            confirm_update()

        # Download into a protected temporary directory. Verify the SHA256
        # published by GitHub Releases and the approved main tag *before*
        # touching the running services, protected config or data.
        with tmp.TemporaryDirectory(prefix="opensigweave-bundle-", dir=ROOT / ".opensigweave") as work:
            staging, manifest = fetch_verified_bundle(release_tag, Path(work))
            if manifest["revision"] != remote:
                raise DeploymentError("Release tag moved during artifact verification", 4)
            os.environ["OSW_IMAGE_TAG"] = release_tag
            info("Pulling the exact published GHCR image before changing source or database")
            compose("pull", "opensigweave", timeout=1800)
            verify_release_image({**env, "OSW_IMAGE_TAG": release_tag}, remote)
            backup = select_backup_for_update(
                yes=yes, continue_without_backup=continue_without_backup,
            )
            if backup["status"] != "verified":
                info("No verified pre-update recovery point exists for this update.")
            write_update_journal(
                channel="main", installed=installed, target=remote,
                backup=backup, stage="source-switch",
            )
            info("Replacing only verified release tooling; keeping .env, data and Docker volumes")
            try:
                install_files(staging, ROOT)
            except (OSError, ValueError) as exc:
                raise DeploymentError(
                    "Interrupted release-file switch. Recovery journal retained; "
                    "do not restart the update without manual review.", 8
                ) from exc
            env = parse_env(ENV)
            validate_config(env)
            migrate_config(yes=True)
            pin_release_image_tag(release_tag)
            env = parse_env(ENV)
            validate_config(env)
            compose("config", "--quiet")
            write_update_journal(
                channel="main", installed=installed, target=remote,
                backup=backup, stage="migration",
            )
            info("Stopping application for serialized Alembic migration")
            compose("stop", "--timeout", "30", "opensigweave", timeout=120)
            try:
                evidence = capture_migration_integrity()
                write_update_journal(
                    channel="main", installed=installed, target=remote,
                    backup=backup, stage="migration-snapshot",
                    migration_integrity=evidence,
                )
                compose("run", "--rm", "--no-deps", "opensigweave",
                        "alembic", "upgrade", "head", timeout=1200)
                current_output = compose(
                    "run", "--rm", "--no-deps", "opensigweave", "alembic",
                    "current", timeout=120,
                )
                heads_output = compose(
                    "run", "--rm", "--no-deps", "opensigweave", "alembic",
                    "heads", timeout=120,
                )
                if parse_alembic_revision(current_output) != parse_alembic_revision(heads_output):
                    raise DeploymentError("Post-migration revision does not match Alembic head", 8)
                verify_migration_integrity(evidence)
            except DeploymentError as exc:
                raise DeploymentError(
                    "Migration failed. Do NOT roll back application code on a potentially "
                    "migrated database. " + recovery_guidance(backup) + f" Reason: {exc}", 8
                ) from exc
            write_update_journal(
                channel="main", installed=installed, target=remote,
                backup=backup, stage="migration-complete",
                migration_integrity=evidence, config_sha256=_env_sha256(),
            )
            if skip_start:
                warn("Release schema migration verified; application remains stopped (--skip-start).")
                info("Recovery journal retained. Start and verify using ./osw.sh update --resume.")
                return
            try:
                compose("up", "-d", "--no-deps", "--force-recreate", "--wait",
                        "--wait-timeout", "240", "opensigweave", timeout=600)
                healthcheck(env)
                assert_pinned_running_image("main", remote, env)
            except DeploymentError as exc:
                raise DeploymentError(
                    "Post-migration startup failed. Automatic rollback is unsafe. "
                    + recovery_guidance(backup) + f" Reason: {exc}", 8
                ) from exc
            clear_update_journal()
            ok(f"Verified minimal release installed: {release_tag} ({current_sha()})")
            print(recovery_guidance(backup))


def stable_tag_key(tag: str) -> tuple[int, int, int, int]:
    """Numeric order for stable tags: YYYY.MM[.N][-secX] compared numerically."""
    matched = re.fullmatch(r"(20\d\d)\.(0[1-9]|1[0-2])(?:\.([1-9]\d*))?(?:-sec([1-9]\d*))?", tag or "")
    if matched is None:
        raise DeploymentError("Invalid stable release tag", 4)
    return int(matched[1]), int(matched[2]), int(matched[3] or 0), int(matched[4] or 0)


def bundle_main(args) -> int:
    """Keep normal update.sh flags while refusing beta/source operations in bundle mode."""
    from release_bundle import read_manifest, release_commit_sha, fetch_verified_bundle
    import shutil
    if args.beta:
        raise DeploymentError("Beta is source-built; use a separate beta Git checkout", 4)
    if args.continue_without_backup and not args.yes:
        raise DeploymentError("--continue-without-backup requires --yes", 4)
    ensure_no_incomplete_update()
    pristine()
    installed = current_sha()
    installed_tag = read_manifest(ROOT)["tag"]
    if args.version:
        print(f"OpenSigWeave release: {installed_tag} | channel: main | commit: {installed}")
        return 0
    release_tag = latest_release(stable_only=True)
    if stable_tag_key(release_tag) < stable_tag_key(installed_tag):
        raise DeploymentError("Refusing to downgrade the installed stable release", 4)
    remote = release_commit_sha(release_tag)
    if release_tag == installed_tag and remote != installed:
        raise DeploymentError("Published stable release tag changed its source revision", 4)
    if args.check:
        show_bundle_plan(installed, remote, release_tag)
        return 0
    if args.dry_run:
        with exclusive_lock():
            preflight()
            show_bundle_plan(installed, remote, release_tag)
            ok("Read-only preflight completed; release archive is verified during prefetch/update")
        return 0
    if args.prefetch:
        with exclusive_lock():
            preflight()
            if remote == installed:
                ok("No new release to prefetch")
                return 0
            with tempfile.TemporaryDirectory(prefix="opensigweave-prefetch-", dir=ROOT / ".opensigweave") as work:
                staging, manifest = fetch_verified_bundle(release_tag, Path(work))
                if manifest["revision"] != remote:
                    raise DeploymentError("Release tag changed during prefetch", 4)
                ok("Release downloaded and verified. Apply with ./osw.sh update; the asset is verified again.")
            return 0
    apply_bundle_update(remote, release_tag, yes=args.yes, skip_start=args.skip_start,
                        continue_without_backup=args.continue_without_backup)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check, prefetch and safely update OpenSigWeave")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Read-only remote version check")
    mode.add_argument("--dry-run", action="store_true", help="Read-only preflight and local diff preview")
    mode.add_argument("--prefetch", action="store_true", help="Fetch Git commits without switching code or services")
    mode.add_argument("--resume", action="store_true",
                      help="Resume ONLY a previously verified schema migration")
    parser.add_argument("--beta", action="store_true",
                        help="Update to latest beta branch commit and build the image locally")
    parser.add_argument("--stable", action="store_true",
                        help="Switch to or update on the stable (main) release channel")
    parser.add_argument("--skip-start", action="store_true", help="Apply update/migrations but leave app stopped")
    parser.add_argument("--version", action="store_true", help="Print checkout version, SHA and channel")
    parser.add_argument("--yes", action="store_true", help="Confirm ordinary update without prompting")
    parser.add_argument("--approve-breaking", action="store_true", help="Explicitly approve reviewed critical paths")
    parser.add_argument("--continue-without-backup", action="store_true",
                        help="Explicitly override a failed configured backup; requires --yes")
    args = parser.parse_args(argv)
    try:
        if args.beta and args.stable:
            raise DeploymentError("Cannot combine --beta and --stable", 4)
        if args.resume:
            if args.beta or args.stable or args.skip_start or args.approve_breaking or args.continue_without_backup:
                raise DeploymentError("--resume cannot be combined with update options", 4)
            resume_verified_update()
            return 0
        if bundle_mode():
            return bundle_main(args)
        if args.continue_without_backup and not args.yes:
            raise DeploymentError("--continue-without-backup requires --yes", 4)
        installed_channel = current_channel()
        channel = "beta" if args.beta else ("main" if args.stable else installed_channel)
        installed = current_sha()
        if args.version:
            print(f"OpenSigWeave version: {git('describe', '--tags', '--always', '--dirty')} | channel: {installed_channel} | commit: {installed}")
            return 0
        ensure_no_incomplete_update()
        pristine()
        release_tag = latest_release() if channel == "main" else None
        remote = release_tag_sha(release_tag) if release_tag else remote_sha(channel)
        allow_divergent = (channel != installed_channel) or bool(release_tag)
        if args.check:
            critical = [] if remote == installed else None
            try:
                git("cat-file", "-e", f"{remote}^{{commit}}")
                critical = validate_target(remote, allow_divergent=allow_divergent)
            except DeploymentError:
                pass
            show_plan(channel, installed, remote, critical)
            return 0
        if args.dry_run:
            preflight()
            try:
                critical = [] if remote == installed else validate_target(remote, allow_divergent=allow_divergent)
            except DeploymentError as exc:
                raise DeploymentError(
                    "Cannot verify local target ancestry and compatibility; "
                    "run ./osw.sh update --prefetch before --dry-run. "
                    + str(exc), 4
                ) from exc
            show_plan(channel, installed, remote, critical)
            ok("Read-only preflight completed; no containers, code or data changed")
            return 0
        if args.prefetch:
            with exclusive_lock():
                preflight()
                if channel == "main" and release_tag:
                    # Main may publish a tag behind the branch HEAD. Fetch
                    # the selected approved tag, not a moving main branch.
                    git("fetch", "--no-tags", "origin",
                        f"refs/tags/{release_tag}:refs/tags/{release_tag}")
                    fetched = git("rev-parse", f"refs/tags/{release_tag}^{{commit}}")
                    git("fetch", "--no-tags", "origin",
                        "refs/heads/main:refs/remotes/origin/main")
                    main_head = git("rev-parse", "refs/remotes/origin/main")
                    if git("merge-base", fetched, main_head) != fetched:
                        raise DeploymentError("Published tag is not on approved main history", 4)
                else:
                    git("fetch", "--no-tags", "origin",
                        f"refs/heads/{channel}:refs/remotes/origin/{channel}")
                    fetched = git("rev-parse", f"refs/remotes/origin/{channel}")
                if fetched != remote:
                    raise DeploymentError("Authorized source changed during prefetch; retry", 4)
                critical = validate_target(fetched, allow_divergent=allow_divergent)
                show_plan(channel, installed, fetched, critical)
                ok("Authorized source fetched only; no checkout, containers or volumes changed")
            return 0
        apply_update(channel, remote, yes=args.yes,
                     approve_breaking=args.approve_breaking, skip_start=args.skip_start,
                     continue_without_backup=args.continue_without_backup,
                     release_tag=release_tag)
        return 0
    except (DeploymentError, OSError, ValueError, KeyboardInterrupt, EOFError) as exc:
        code = exc.code if isinstance(exc, DeploymentError) else 4
        print(f"[FAIL] {exc}", file=sys.stderr)
        print("No named volumes were removed. Inspect the update journal before recovery; "
              "a verified backup may not exist.", file=sys.stderr)
        return code


if __name__ == "__main__":
    raise SystemExit(main())
