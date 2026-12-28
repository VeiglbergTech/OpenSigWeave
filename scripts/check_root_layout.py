"""Enforce the number of version-controlled root files (including dotfiles and symlinks).

Directories do not count. Run from any working directory:
    python -m scripts.check_root_layout --max-files 12
"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def tracked_root_files(root: Path = ROOT) -> list[str]:
    """Return tracked top-level file entries from Git's index, not the filesystem.

    Using NUL delimiters handles spaces and unusual filenames; symbolic links
    count as files. The check works correctly with staged moves/deletions.
    """
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--full-name", "-z"],
        cwd=root, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    paths = (path.decode("utf-8", "surrogateescape") for path in result.stdout.split(b"\0") if path)
    return sorted(path for path in paths if "/" not in path)


def check_root_layout(root: Path = ROOT, maximum: int = 12) -> tuple[bool, list[str]]:
    if maximum < 0:
        raise ValueError("maximum must not be negative")
    files = tracked_root_files(root)
    return len(files) <= maximum, files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check tracked repository root-file limit.")
    parser.add_argument("--max-files", type=int, default=12)
    args = parser.parse_args(argv)
    try:
        valid, files = check_root_layout(maximum=args.max_files)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        print(f"Root layout check failed: {exc}", file=sys.stderr)
        return 2
    print(f"Tracked root files: {len(files)} (maximum: {args.max_files})")
    if not valid:
        print("Root files exceeding the limit:", file=sys.stderr)
        for path in files:
            print(f"  {path}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
