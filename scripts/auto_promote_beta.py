#!/usr/bin/env python3
"""Promote an exactly CI-verified dev commit to beta; never touch main.

Invoked on a push to dev. Do not run repository code fetched from GitHub:
the workflow only executes this checked-out, versioned script.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from typing import Any

TESTS_WORKFLOW = ".github/workflows/tests.yml"
SECURITY_WORKFLOW = ".github/workflows/security.yml"
POSTFIX_WORKFLOW = ".github/workflows/postfix-milter-compat.yml"
BACKEND_WORKFLOW = ".github/workflows/backend-benchmark.yml"
BACKEND_PATHS = frozenset({
    "main.py", "database.py", "models.py",
    "scripts/benchmark_admin_backend.py",
    "scripts/seed_admin_backend_benchmark.py",
    "scripts/benchmark_sampler.py",
    "tests/test_backend_benchmark_profiles.py",
    "tests/test_auto_promote_beta.py",
    "scripts/auto_promote_beta.py",
    "docs/BACKEND_PERFORMANCE.md", BACKEND_WORKFLOW,
})
BACKEND_DIR_PREFIXES = ("identity/", "core/", "src/")
POSTFIX_PATHS = frozenset(
    {
        "docs/POSTFIX_MILTER_DESIGN.md",
        "adapters/postfix/milter.py",
        "adapters/postfix_milter.py",
        "tests/test_postfix_milter_adapter.py",
        "tests/postfix_milter_e2e_server.py",
        POSTFIX_WORKFLOW,
    }
)


def workflow_state(runs: list[dict[str, Any]], path: str,
                   sha: str | None = None) -> str:
    """Return pending, success, or failed for exact-SHA dev push runs."""
    matches = [run for run in runs if run.get("path") == path and (
        sha is None or (
            run.get("head_sha") == sha and run.get("head_branch") == "dev"
            and run.get("event") == "push"
        )
    )]
    if not matches:
        return "pending"
    if any(
        run.get("status") == "completed" and run.get("conclusion") != "success"
        for run in matches
    ):
        return "failed"
    if all(
        run.get("status") == "completed" and run.get("conclusion") == "success"
        for run in matches
    ):
        return "success"
    return "pending"


def requires_postfix(changed_paths: list[str]) -> bool:
    return bool(POSTFIX_PATHS.intersection(changed_paths))


def requires_backend_benchmark(changed_paths: list[str]) -> bool:
    """Match the backend benchmark's dev push path filters."""
    return any(path in BACKEND_PATHS or path.startswith(BACKEND_DIR_PREFIXES)
               for path in changed_paths)


def api(method: str, endpoint: str, fields: dict[str, str | bool] | None = None) -> Any:
    command = ["gh", "api", "--method", method, endpoint]
    for key, value in (fields or {}).items():
        if isinstance(value, bool):
            command.extend(["-F", f"{key}={str(value).lower()}"])
        else:
            command.extend(["-f", f"{key}={value}"])
    result = subprocess.run(
        command, check=False, capture_output=True, text=True, timeout=45
    )
    if result.returncode != 0:
        # Show GitHub's actual API error, not just the shell command used.
        raise RuntimeError(
            f"GitHub API {method} {endpoint} returned {result.returncode}: "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )
    return json.loads(result.stdout) if result.stdout.strip() else {}


def branch_sha(repo: str, name: str) -> str:
    return str(api("GET", f"repos/{repo}/branches/{name}")["commit"]["sha"])


def expected_sha(value: str) -> str:
    if re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise ValueError("Expected a full, lowercase Git commit SHA")
    return value


def changed_files(repo: str, beta_sha: str, sha: str) -> list[str]:
    """The entire unpromoted beta -> candidate change set, never push.before.

    GitHub compare caps file evidence at 300 entries. Ambiguous, truncated
    or diverged history is a hard stop, not an optional-check exemption.
    """
    base = expected_sha(beta_sha)
    target = expected_sha(sha)
    if base == target:
        return []
    comparison = api("GET", f"repos/{repo}/compare/{base}...{target}")
    merge_base = comparison.get("merge_base_commit") or {}
    if (comparison.get("behind_by") != 0 or merge_base.get("sha") != base
            or comparison.get("status") != "ahead"
            or not isinstance(comparison.get("ahead_by"), int)
            or comparison["ahead_by"] < 1):
        raise RuntimeError("beta must be an ancestor of the proposed dev commit")
    files = comparison.get("files")
    if not isinstance(files, list) or len(files) >= 300:
        raise RuntimeError("Incomplete beta-to-dev file comparison; refuse beta promotion")
    result = set()
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("filename"), str):
            raise RuntimeError("Malformed beta-to-dev changed file")
        result.add(entry["filename"])
        if entry.get("status") == "renamed":
            old = entry.get("previous_filename")
            if not isinstance(old, str) or not old:
                raise RuntimeError("Missing renamed file source in beta-to-dev comparison")
            result.add(old)
    return sorted(result)


POSTFIX_REQUIRED_JOBS = frozenset({
    "Verify PyMilter 1.0.6 on Python 3.12",
    "Verify real Postfix Milter protocol exchange",
    "End-to-end OpenSigWeave adapter delivery through Postfix",
})
BACKEND_REQUIRED_JOBS = frozenset({"benchmark"})


def verify_required_jobs(repo: str, runs: list[dict[str, Any]], sha: str,
                         workflow: str, expected_jobs: frozenset[str]) -> None:
    """A green workflow whose required test jobs were skipped is NOT evidence."""
    matched = [r for r in runs if r.get("path") == workflow
               and r.get("head_sha") == sha and r.get("head_branch") == "dev"
               and r.get("event") == "push"]
    if not matched:
        raise RuntimeError(f"No exact dev push run for {workflow}")
    for run in matched:
        run_id = run.get("id")
        if type(run_id) is not int or run_id < 1:
            raise RuntimeError(f"Missing CI run identifier for {workflow}")
        payload = api("GET", f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100")
        jobs = payload.get("jobs")
        if (not isinstance(jobs, list) or len(jobs) >= 100
                or payload.get("total_count", len(jobs)) > len(jobs)):
            raise RuntimeError(f"Unverified or truncated CI jobs for {workflow}")
        passing = {job.get("name") for job in jobs if
                   job.get("status") == "completed" and job.get("conclusion") == "success"}
        if not expected_jobs.issubset(passing):
            missing = sorted(expected_jobs - passing)
            raise RuntimeError(f"Required real CI jobs missing, skipped or failed in {workflow}: {missing}")


def wait_for_ci(repo: str, sha: str, postfix_expected: bool,
                backend_expected: bool = False,
                expected_beta: str | None = None) -> bool:
    endpoint = (
        f"repos/{repo}/actions/runs?branch=dev&head_sha={sha}"
        "&event=push&per_page=100"
    )
    for attempt in range(180):
        if branch_sha(repo, "dev") != sha:
            print("dev advanced to a newer commit; skip superseded promotion.")
            return False
        if expected_beta is not None and branch_sha(repo, "beta") != expected_beta:
            raise RuntimeError("beta advanced during CI; re-evaluate cumulative changes before promotion")

        runs = api("GET", endpoint)["workflow_runs"]
        if not isinstance(runs, list) or len(runs) >= 100:
            raise RuntimeError("Incomplete exact-SHA CI run listing; refuse promotion")
        paths = [TESTS_WORKFLOW, SECURITY_WORKFLOW]
        if postfix_expected or any(
            run.get("path") == POSTFIX_WORKFLOW for run in runs
        ):
            paths.append(POSTFIX_WORKFLOW)
        if backend_expected or any(run.get("path") == BACKEND_WORKFLOW for run in runs):
            paths.append(BACKEND_WORKFLOW)
        states = {path: workflow_state(runs, path, sha) for path in paths}
        if "failed" in states.values():
            raise RuntimeError(f"CI failed or was cancelled at {sha}: {states}")
        if all(state == "success" for state in states.values()):
            if postfix_expected:
                verify_required_jobs(repo, runs, sha, POSTFIX_WORKFLOW, POSTFIX_REQUIRED_JOBS)
            if backend_expected:
                verify_required_jobs(repo, runs, sha, BACKEND_WORKFLOW, BACKEND_REQUIRED_JOBS)
            # If beta changed during the job query, never reuse stale scope.
            if expected_beta is not None and branch_sha(repo, "beta") != expected_beta:
                raise RuntimeError("beta changed while checking CI jobs")
            print(f"All required exact-SHA dev push CI jobs successful at {sha}: {states}")
            return True
        if attempt % 6 == 0:
            print(f"Waiting for required dev CI at {sha}: {states}", flush=True)
        time.sleep(20)
    raise TimeoutError(f"Required CI did not finish successfully at {sha}")


def promote(repo: str, sha: str) -> None:
    """Move beta to a fully CI-verified dev SHA, strictly via fast-forward.

    The GitHub refs update is forced explicitly *off*. A diverged beta is a
    hard failure, never a reason to create a merge commit or rewrite history.
    """
    if branch_sha(repo, "dev") != sha:
        print("dev changed before promotion; no update.")
        return

    beta_before = branch_sha(repo, "beta")
    comparison = api("GET", f"repos/{repo}/compare/{beta_before}...{sha}")
    if comparison.get("behind_by") != 0:
        raise RuntimeError(
            "beta is not an ancestor of the CI-verified dev commit; "
            "refuse merge commits, rebases, and forced updates."
        )
    if comparison.get("ahead_by") == 0:
        if beta_before == sha:
            print("beta already points to the verified dev commit.")
            return
        raise RuntimeError("No forward commits available, but beta differs from dev.")

    if branch_sha(repo, "dev") != sha:
        print("dev changed during the promotion; skip stale commit.")
        return
    if branch_sha(repo, "beta") != beta_before:
        raise RuntimeError("beta moved while verifying fast-forward; retry after fresh CI.")

    # GitHub PATCH /git/refs has force=false by default. Set it explicitly.
    # Passing False via gh -F sends a JSON boolean, never the string "false".
    result = api(
        "PATCH",
        f"repos/{repo}/git/refs/heads/beta",
        {"sha": sha, "force": False},
    )
    if result.get("object", {}).get("sha") != sha:
        raise RuntimeError("GitHub did not confirm the exact promoted SHA.")
    # GitHub's refs read can briefly lag behind a successfully accepted PATCH.
    # Only the previous or the requested SHA is ever acceptable while polling;
    # any unrelated ref update still fails closed.
    for attempt in range(8):
        observed = branch_sha(repo, "beta")
        if observed == sha:
            break
        if observed != beta_before:
            raise RuntimeError(
                "beta points to an unexpected commit after promotion; inspect ref."
            )
        if attempt < 7:
            time.sleep(2)
    else:
        raise RuntimeError(
            "beta ref did not confirm the verified dev commit; inspect ref."
        )

    print(f"Fast-forward promoted verified dev {sha} to beta (no extra commits).")

def main() -> None:
    repo = os.environ["GH_REPO"]
    sha = expected_sha(os.environ["SOURCE_SHA"])
    if repo != "VeiglbergTech/OpenSigWeave":
        raise ValueError("Unexpected repository; automation not authorized.")
    if branch_sha(repo, "dev") != sha:
        print("Newer dev commit already present; nothing to promote.")
        return
    beta_base = expected_sha(branch_sha(repo, "beta"))
    if beta_base == sha:
        print("beta is already at the exact candidate SHA.")
        return
    paths = changed_files(repo, beta_base, sha)
    print("Cumulative beta -> dev policy: postfix=%s backend=%s" %
          (requires_postfix(paths), requires_backend_benchmark(paths)))
    if wait_for_ci(repo, sha, requires_postfix(paths),
                   requires_backend_benchmark(paths), expected_beta=beta_base):
        promote(repo, sha)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, RuntimeError, TimeoutError, subprocess.SubprocessError) as exc:
        print(f"::error::Automatic dev -> beta promotion stopped: {exc}", file=sys.stderr)
        sys.exit(1)
