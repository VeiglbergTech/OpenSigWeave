#!/usr/bin/env python3
"""Read-only, fail-closed cumulative CI scope for path-filtered heavyweight jobs.

Called on each dev push from small GitHub-hosted scope jobs. The expensive
compatibility/benchmark jobs only run when the entire beta->dev delta requires
them. The promotion gate independently recomputes the same delta and checks
the actual test jobs for the identical SHA.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
from scripts.auto_promote_beta import (
    branch_sha, changed_files, expected_sha,
    requires_backend_benchmark, requires_postfix,
)


def required_for(profile: str, changed_paths: list[str]) -> bool:
    if profile == "postfix":
        return requires_postfix(changed_paths)
    if profile == "backend":
        return requires_backend_benchmark(changed_paths)
    raise ValueError("Unknown CI scope profile")


def evaluate(repo: str, source_sha: str, profile: str) -> bool:
    if repo != "VeiglbergTech/OpenSigWeave":
        raise ValueError("Untrusted CI scope repository")
    sha = expected_sha(source_sha)
    if branch_sha(repo, "dev") != sha:
        raise RuntimeError("Source dev HEAD changed while determining CI scope")
    beta = expected_sha(branch_sha(repo, "beta"))
    return required_for(profile, changed_files(repo, beta, sha))


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in {"postfix", "backend"}:
        raise ValueError("Usage: python -m scripts.ci_scope postfix|backend")
    required = evaluate(os.environ["GH_REPO"], os.environ["SOURCE_SHA"], sys.argv[1])
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as fd:
        fd.write(f"required={'true' if required else 'false'}\n")
    print(f"Cumulative beta->dev {sys.argv[1]} test scope: required={required}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, RuntimeError, OSError, TypeError) as exc:
        # Never output GitHub App credentials or environment secret values.
        print("::error::CI scope could not be established: %s" % type(exc).__name__, file=sys.stderr)
        sys.exit(1)
