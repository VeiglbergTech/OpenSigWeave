"""Container-native OpenSigWeave backup, verification and isolated extraction CLI.

The deprecated privileged host/Docker backup stack is intentionally unsupported.
This CLI never controls Docker or overwrites a running instance.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from backup_archive import BackupArchiveError
from backup_encryption import BackupEncryptionError, decrypt_and_verify_archive, decrypt_archive
from backup_engine import (
    BackupEngineError, restore_application_to_new_directory,
    create_preupdate_backup, verify_preupdate_backup,
)
from backup_preupdate import PreupdateBackupError, detect, execute
from backup_rules import BackupRuleError
from backup_locations import BackupLocationError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="opensigweave-backup")
    commands = parser.add_subparsers(dest="command", required=True)

    preupdate = commands.add_parser(
        "preupdate", help="Detect or run a verified backup using enabled Backup Rules"
    )
    preupdate.add_argument("--check", action="store_true", help="Detect only; never write")
    preupdate.add_argument(
        "--preferred-rule", default=None,
        help="Override PREUPDATE_BACKUP_RULE_ID with an enabled rule ID",
    )

    create = commands.add_parser(
        "create-application", help="Create a verified encrypted application-profile backup"
    )
    create.add_argument("--filename", required=True)
    verify_application = commands.add_parser(
        "verify-application", help="Independently verify an application backup"
    )
    verify_application.add_argument("--filename", required=True)

    staging = commands.add_parser(
        "restore-staging",
        help="Verify and extract an application backup into a NEW private directory",
    )
    staging.add_argument("backup", type=Path)
    staging.add_argument("--identity", required=True, type=Path)
    staging.add_argument("--target-dir", required=True, type=Path)

    verify = commands.add_parser(
        "verify", help="Read-only cryptographic verification of an encrypted archive"
    )
    verify.add_argument("backup", type=Path)
    verify.add_argument("--identity", required=True, type=Path)
    verify.add_argument("--age-binary", default="age")

    decrypt = commands.add_parser(
        "decrypt", help="Verify and decrypt an archive into a new output file"
    )
    decrypt.add_argument("backup", type=Path)
    decrypt.add_argument("--identity", required=True, type=Path)
    decrypt.add_argument("--output", required=True, type=Path)
    decrypt.add_argument("--age-binary", default="age")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "preupdate":
            preferred = (
                args.preferred_rule if args.preferred_rule is not None
                else os.environ.get("PREUPDATE_BACKUP_RULE_ID", "").strip()
            )
            try:
                outcome = detect(preferred) if args.check else execute(preferred)
            except (
                PreupdateBackupError, BackupRuleError, BackupLocationError,
                BackupEngineError, BackupEncryptionError, BackupArchiveError,
            ) as exc:
                outcome = {"status": "failed", "reason": str(exc)}
            except Exception:
                # Driver/DB error details might contain credentials or server names.
                outcome = {"status": "failed", "reason": "Backup service or database failed"}
            print(json.dumps(outcome, sort_keys=True))
            return 0

        if args.command == "create-application":
            result = create_preupdate_backup(args.filename)
            print(f"Encrypted, verified application snapshot: {result}")
            return 0

        if args.command == "verify-application":
            manifest = verify_preupdate_backup(args.filename)
            print(f"Verified application backup: {len(manifest['files'])} files")
            return 0

        if args.command == "restore-staging":
            restore_application_to_new_directory(args.backup, args.identity, args.target_dir)
            print(f"Verified recovery files extracted into a new directory: {args.target_dir}")
            print("A separate isolated Compose project and protected deployment settings are")
            print("required to recover a running service; production was not changed.")
            return 0

        if args.command == "verify":
            manifest = decrypt_and_verify_archive(
                args.backup, args.identity, executable=args.age_binary
            )
            print(
                "Backup verified: "
                f"format={manifest['format']} "
                f"version={manifest['format_version']} "
                f"files={len(manifest['files'])}"
            )
            return 0

        if args.command == "decrypt":
            decrypt_archive(
                args.backup, args.identity, args.output, executable=args.age_binary
            )
            print(f"Verified archive decrypted: {args.output}")
            return 0
    except (BackupArchiveError, BackupEncryptionError, BackupEngineError, OSError) as exc:
        print(f"Backup operation failed: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
