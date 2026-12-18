#!/usr/bin/env python3
"""Fail-closed, read-only verification of exact commit and tree provenance."""
import os
import sys
from scripts.auto_promote_beta import (
    api, expected_sha, TESTS_WORKFLOW, SECURITY_WORKFLOW, POSTFIX_WORKFLOW,
    BACKEND_WORKFLOW,
)
from scripts.security_release_train import (
    CHERRY_PICK_RE,
    SECURITY_BRANCH_RE,
    normalize_unified_patch,
    validate_security_patch_paths,
)


def workflow_result(runs, workflow, sha):
    matching = [r for r in runs if r.get("path") == workflow and r.get("head_sha") == sha
                and r.get("head_branch") == "dev" and r.get("event") == "push"]
    matching.sort(key=lambda r: (r.get("created_at") or "", r.get("id") or 0), reverse=True)
    for r in matching:
        if r.get("status") == "completed" and r.get("conclusion") == "cancelled":
            continue
        return "success" if r.get("status") == "completed" and r.get("conclusion") == "success" else "failed"
    return "missing"


def beta_dev_proof(repo, beta_sha):
    """Prove beta is the exact already-tested commit in dev ancestry."""
    beta_sha = expected_sha(beta_sha)
    comparison = api("GET", f"repos/{repo}/compare/{beta_sha}...dev")
    base = comparison.get("merge_base_commit") or {}
    if comparison.get("behind_by") != 0 or base.get("sha") != beta_sha:
        raise ValueError("beta has commits not in dev; fast-forward provenance violated")
    return beta_sha


def source_ci_proof(repo, sha):
    resp = api("GET", f"repos/{repo}/actions/runs?branch=dev&head_sha={sha}&event=push&per_page=100")
    runs = resp.get("workflow_runs", [])
    if not isinstance(runs, list) or len(runs) >= 100:
        raise ValueError("CI run list may be truncated")
    # Since Prompt 19 both conditional workflows create a dev push run on
    # every SHA (with fast cumulative scope jobs), require their provenance.
    # This script runs from the protected MAIN branch only after an authorized
    # manual PR and must not infer policy from a single parent diff.
    paths = [TESTS_WORKFLOW, SECURITY_WORKFLOW, POSTFIX_WORKFLOW, BACKEND_WORKFLOW]
    states = {path: workflow_result(runs, path, sha) for path in paths}
    if any(s != "success" for s in states.values()):
        raise ValueError(f"Exact-source push CI is incomplete or unsuccessful: {states}")
    return states


def security_source_ci_proof(repo, sha):
    resp = api("GET", f"repos/{repo}/actions/runs?branch=dev&head_sha={sha}&event=push&per_page=100")
    runs = resp.get("workflow_runs", [])
    if not isinstance(runs, list) or len(runs) >= 100:
        raise ValueError("CI run list may be truncated")
    paths = [TESTS_WORKFLOW, SECURITY_WORKFLOW]
    states = {path: workflow_result(runs, path, sha) for path in paths}
    if any(s != "success" for s in states.values()):
        raise ValueError(f"Exact-source dev push CI for security fix is incomplete: {states}")
    return states


def _commit_file_patches(repo, sha):
    payload = api("GET", f"repos/{repo}/commits/{expected_sha(sha)}")
    files = payload.get("files")
    if not isinstance(files, list) or not files or len(files) >= 300:
        raise ValueError("Incomplete or truncated commit file metadata")
    patches = {}
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("filename"), str) or not entry["filename"]:
            raise ValueError("Malformed commit file metadata")
        filename = entry["filename"]
        status = str(entry.get("status") or "")
        if status == "renamed":
            old = entry.get("previous_filename")
            if not isinstance(old, str) or not old:
                raise ValueError("Missing renamed file source in commit metadata")
            patches[old] = ("renamed_from", filename)
        patch_text = entry.get("patch")
        if isinstance(patch_text, str) and patch_text.strip():
            patches[filename] = ("patch", normalize_unified_patch(patch_text))
        else:
            blob_sha = entry.get("sha")
            if isinstance(blob_sha, str) and len(blob_sha) == 40 and all(c in "0123456789abcdef" for c in blob_sha):
                patches[filename] = ("blob", status, blob_sha)
            else:
                raise ValueError(f"Missing verifiable patch content for {filename} in commit metadata")
    return patches


def verify_security_branch(repo, source, source_sha):
    """Verify a security/* -> main PR contains only reviewed dev cherry-picks and zero beta features."""
    main_sha = expected_sha(api("GET", f"repos/{repo}/branches/main")["commit"]["sha"])
    comparison = api("GET", f"repos/{repo}/compare/{main_sha}...{source_sha}")
    base = comparison.get("merge_base_commit") or {}
    if (
        comparison.get("behind_by") != 0
        or base.get("sha") != main_sha
        or not isinstance(comparison.get("ahead_by"), int)
        or comparison["ahead_by"] < 1
    ):
        raise ValueError("Security release branch must branch cleanly from current main")
    files = comparison.get("files")
    if not isinstance(files, list) or not files or len(files) >= 300:
        raise ValueError("Incomplete or empty security release comparison")
    changed_paths = set()
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("filename"), str) or not entry["filename"]:
            raise ValueError("Malformed changed file entry in security release")
        changed_paths.add(entry["filename"])
        if entry.get("status") == "renamed":
            old = entry.get("previous_filename")
            if not isinstance(old, str) or not old:
                raise ValueError("Missing renamed file source in security release")
            changed_paths.add(old)
    validate_security_patch_paths(sorted(changed_paths))

    commits = comparison.get("commits")
    if not isinstance(commits, list) or not commits or len(commits) >= 50:
        raise ValueError("Unexpected security release commit count")

    beta_sha = expected_sha(api("GET", f"repos/{repo}/branches/beta")["commit"]["sha"])
    if beta_sha != main_sha:
        if beta_sha == source_sha:
            raise ValueError("Security release branch cannot match unpromoted beta tip")
        beta_main = api("GET", f"repos/{repo}/compare/{beta_sha}...{main_sha}")
        beta_sec = api("GET", f"repos/{repo}/compare/{beta_sha}...{source_sha}")
        expected_beta_base = (beta_main.get("merge_base_commit") or {}).get("sha")
        actual_beta_base = (beta_sec.get("merge_base_commit") or {}).get("sha")
        if not expected_beta_base or actual_beta_base != expected_beta_base:
            raise ValueError("Security release branch shares unapproved commits with beta")

    verified_origins = {}
    for commit in commits:
        parents = commit.get("parents")
        if not isinstance(parents, list) or len(parents) != 1:
            raise ValueError("Security release commits must be single-parent (no merge commits)")
        cherry_sha = expected_sha(commit.get("sha", ""))
        message = (commit.get("commit") or {}).get("message") or ""
        picked = CHERRY_PICK_RE.findall(message)
        if len(picked) != 1:
            raise ValueError("Security release commit must carry a single cherry-pick origin SHA")
        dev_sha = expected_sha(picked[0])
        beta_dev_proof(repo, dev_sha)
        verified_origins[dev_sha] = security_source_ci_proof(repo, dev_sha)
        cherry_patches = _commit_file_patches(repo, cherry_sha)
        dev_patches = _commit_file_patches(repo, dev_sha)
        if set(cherry_patches) != set(dev_patches):
            raise ValueError("Cherry-picked security commit modified unexpected files relative to dev")
        if cherry_patches != dev_patches:
            raise ValueError("Cherry-picked security commit patch content differs from reviewed dev commit")
    return verified_origins


def verify(repo, target, source, source_repo, source_sha, pr_number):
    if repo != "VeiglbergTech/OpenSigWeave" or source_repo != repo:
        raise ValueError("External repository/fork is forbidden")
    is_beta_pr = (target, source) == ("main", "beta")
    is_security_pr = target == "main" and SECURITY_BRANCH_RE.fullmatch(source) is not None
    if not (is_beta_pr or is_security_pr):
        raise ValueError("Only beta -> main or security/* -> main manual pull requests are allowed")
    source_sha = expected_sha(source_sha)
    if api("GET", f"repos/{repo}/branches/{source}")["commit"]["sha"] != source_sha:
        raise ValueError("Stale source branch tip")
    if is_beta_pr:
        dev_sha = beta_dev_proof(repo, source_sha)
        checks = source_ci_proof(repo, dev_sha)
    else:
        checks = verify_security_branch(repo, source, source_sha)
    pr = api("GET", f"repos/{repo}/pulls/{pr_number}")
    if (pr["head"]["sha"] != source_sha or pr["head"]["ref"] != source or pr["base"]["ref"] != target
            or pr["head"]["repo"]["full_name"] != repo):
        raise ValueError("Pull request source changed")
    merge_sha = pr.get("merge_commit_sha")
    if not merge_sha:
        raise ValueError("GitHub has no merge preview")
    preview = api("GET", f"repos/{repo}/commits/{expected_sha(merge_sha)}")
    src = api("GET", f"repos/{repo}/commits/{source_sha}")
    if preview["commit"]["tree"]["sha"] != src["commit"]["tree"]["sha"]:
        raise ValueError("Untested PR merge tree differs from verified source")
    return checks


if __name__ == "__main__":
    try:
        result = verify(os.environ["GH_REPO"], os.environ["TARGET_BRANCH"], os.environ["SOURCE_BRANCH"],
                        os.environ["SOURCE_REPOSITORY"], os.environ["SOURCE_SHA"], int(os.environ["PR_NUMBER"]))
        print(f"Verified branch ancestry, exact dev push CI, and merge preview tree: {result}")
        print("This is a technical CI gate, not a manual main release approval.")
    except (ValueError, KeyError, RuntimeError, OSError, TypeError) as exc:
        print(f"::error::Promotion policy failed: {exc}", file=sys.stderr)
        sys.exit(1)
