"""Release-2 source coverage contract and CI provenance; no live-test claim."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "release2_test_coverage.json"
WORKFLOW_FILES = {
    "tests": ".github/workflows/tests.yml",
    "security": ".github/workflows/security.yml",
    "postfix": ".github/workflows/postfix-milter-compat.yml",
    "backend": ".github/workflows/backend-benchmark.yml",
}
REQUIRED_KEYS = {
    "test_id", "priority", "requirement", "test_type", "environment",
    "automated_checks", "ci_workflows", "expected_failure",
    "live_remainder", "live_state", "automated_outcome",
}
P1_MINIMUM = 20


def validate(matrix: dict, root: Path = ROOT) -> dict:
    if not isinstance(matrix, dict) or matrix.get("schema_version") != 1:
        raise ValueError("Unsupported Release-2 coverage schema")
    rows = matrix.get("requirements")
    if not isinstance(rows, list) or len(rows) < P1_MINIMUM:
        raise ValueError("Missing or incomplete Release-2 requirement list")
    if matrix.get("release") != "OpenSigWeave Release 2":
        raise ValueError("Unexpected release coverage matrix")
    seen = set()
    for entry in rows:
        if not isinstance(entry, dict) or REQUIRED_KEYS - set(entry):
            raise ValueError("Coverage row fields incomplete")
        test_id = entry["test_id"]
        if not isinstance(test_id, str) or not re.fullmatch(r"[A-Z][A-Z0-9-]{3,48}", test_id):
            raise ValueError("Invalid coverage test ID")
        if test_id in seen:
            raise ValueError("Duplicate coverage test ID: " + test_id)
        seen.add(test_id)
        if entry["priority"] not in {"P1", "P2"}:
            raise ValueError("Invalid requirement priority")
        for field in ("requirement", "test_type", "environment", "expected_failure"):
            value = entry[field]
            minimum = 3 if field == "test_type" else 12
            if not isinstance(value, str) or len(value.strip()) < minimum:
                raise ValueError(f"{test_id}: missing {field}")
        check_paths = entry["automated_checks"]
        workflows = entry["ci_workflows"]
        if (not isinstance(check_paths, list) or not check_paths or
                len(set(check_paths)) != len(check_paths) or
                not isinstance(workflows, list) or not workflows or
                any(w not in WORKFLOW_FILES for w in workflows)):
            raise ValueError(f"{test_id}: missing executable check or CI job")
        for path in check_paths:
            if (not isinstance(path, str) or path.startswith("/") or
                    ".." in Path(path).parts or not
                    (path.startswith("tests/") or path.startswith("scripts/")) or
                    not (root / path).is_file()):
                raise ValueError(f"{test_id}: invalid/missing automated check")
        for workflow in workflows:
            if not (root / WORKFLOW_FILES[workflow]).is_file():
                raise ValueError(f"{test_id}: missing required workflow")
        if entry["automated_outcome"] != "required_not_certified_by_manifest":
            raise ValueError(f"{test_id}: no predeclared CI pass/green allowed")
        live = entry["live_remainder"]
        if not isinstance(live, list) or not live or any(
                not isinstance(value, str) or len(value.strip()) < 12
                for value in live):
            raise ValueError(f"{test_id}: live/out-of-scope limitation must be explicit")
        wanted = "pending" if entry["priority"] == "P1" else "out_of_scope"
        if entry["live_state"] != wanted:
            raise ValueError(f"{test_id}: live evidence cannot be assumed")
    if sum(entry["priority"] == "P1" for entry in rows) < P1_MINIMUM:
        raise ValueError("Insufficient P1 requirement coverage")

    # The matrix is not execution evidence. Verify the referenced harness
    # actually runs in CI before reporting which workflow owns the check.
    tests_yaml = (root / WORKFLOW_FILES["tests"]).read_text(encoding="utf-8")
    # Validate executable commands rather than mutable step display names.
    # The comprehensive discovery supersedes the former duplicate one-off
    # authorization/backup tests without reducing the actual coverage.
    required_commands = (
        "python -m unittest discover -s tests -v",
        "luac5.1 -p adapters/mailcow/rspamd/opensigweave.lua",
        "lua5.1 tests/rspamd_mime_matrix_test.lua",
        "python tests/verify_rspamd_mime_matrix.py",
        "docker compose up -d --build --wait",
        "bash tests/application_backup_recovery_e2e.sh",
        "python3 tests/release_package_docker_smoke.py",
        "Test PostgreSQL schema migrations",
        "Test SQLite schema migrations",
    )
    if any(value not in tests_yaml for value in required_commands):
        raise ValueError("CI test pyramid has missing critical executable stages")
    if tests_yaml.count("run: alembic -c deploy/alembic.ini upgrade head") < 2:
        raise ValueError("Both PostgreSQL and SQLite migration checks are required")
    if not (root / "tests/test_release2_authorization.py").is_file():
        raise ValueError("Release-2 authorization regression module is missing")
    security_yaml = (root / WORKFLOW_FILES["security"]).read_text(encoding="utf-8")
    for key in ("CodeQL open security findings gate",
                "Scan built application Docker image",
                "Gitleaks full history secret scan"):
        if key not in security_yaml:
            raise ValueError("Release-2 security CI gate is missing: " + key)
    return {
        "requirements_total": len(rows),
        "p1_requirements": sum(entry["priority"] == "P1" for entry in rows),
        "p2_experimental": sum(entry["priority"] == "P2" for entry in rows),
        "p1_live_pending": sum(entry["priority"] == "P1" and
                               entry["live_state"] == "pending" for entry in rows),
        "test_ids": [entry["test_id"] for entry in rows],
    }


def emit_evidence(matrix_file: Path, output: Path, sha: str,
                  *, environment: dict | None = None) -> dict:
    env = os.environ if environment is None else environment
    if not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
        raise ValueError("Evidence must identify exact full SHA")
    if env.get("GITHUB_ACTIONS") == "true" and (
            env.get("GITHUB_SHA") != sha or
            env.get("GITHUB_REPOSITORY") != "VeiglbergTech/OpenSigWeave"):
        raise ValueError("Repository/commit identity mismatch; no quality evidence")
    raw = matrix_file.read_bytes()
    summary = validate(json.loads(raw), root=ROOT)
    evidence = {
        "format": "opensigweave-release2-test-coverage-v1",
        "candidate_sha": sha,
        "matrix_sha256": hashlib.sha256(raw).hexdigest(),
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "test_workflow": "CI - Tests and Branch Promotion",
        "test_job_status": "earlier_ci_steps_completed_when_reached",
        "other_workflows": "must_verify_separately_on_exact_candidate_sha",
        "live_mailcow_smtp_mime_dkim_production": "NOT_TESTED",
        "release_approved": False,
        "requirement_summary": summary,
        "requirement_evidence": [
            {
                "test_id": row["test_id"],
                "ci_workflows_required": row["ci_workflows"],
                "tests_stage_result": (
                    "completed_prior_to_emission" if "tests" in row["ci_workflows"]
                    else "not_owned_by_this_tests_artifact"
                ),
                "other_workflows_result": "independent_exact_sha_verification_required",
                "live_result": row["live_state"],
            }
            for row in json.loads(raw)["requirements"]
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n",
                      encoding="utf-8")
    return evidence


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--matrix", type=Path, default=MATRIX)
    p.add_argument("--output", type=Path)
    p.add_argument("--sha")
    args = p.parse_args(argv)
    try:
        if args.output is None:
            summary = validate(json.loads(args.matrix.read_bytes()), ROOT)
            print("Release 2 coverage matrix validated; P1 live tests remain pending: " +
                  json.dumps(summary, sort_keys=True))
        else:
            evidence = emit_evidence(args.matrix, args.output, args.sha or "")
            print("Release 2 test-stage coverage evidence generated for SHA " +
                  evidence["candidate_sha"] + "; not a live/Release approval")
        return 0
    except (ValueError, KeyError, TypeError, OSError, json.JSONDecodeError) as exc:
        # Never echo arbitrary file paths, source content or server replies.
        # The error class identifies permission/validation failures safely.
        print("::error::Release 2 coverage evidence invalid or incomplete "
              f"({type(exc).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
