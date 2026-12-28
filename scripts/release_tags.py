#!/usr/bin/env python3
"""Release channel version tags and fail-closed GitHub provenance gate.

Tags are created manually from the approved main branch. This script does
not create branches/tags or promote main.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from http.client import HTTPSConnection

REPOSITORY = "VeiglbergTech/OpenSigWeave"
TAG_RE = re.compile(
    r"^(?P<year>20[0-9]{2})\.(?P<month>0[1-9]|1[0-2])"
    r"(?:\.(?P<minor_num>[1-9][0-9]*))?"
    r"(?:"
    r"-(?P<prerelease>alpha|beta)(?P<prerelease_num>[1-9][0-9]*)?"
    r"|"
    r"(?:-sec(?P<sec_num>[1-9][0-9]*))?"
    r"(?:-rehearsal(?P<rehearsal_num>[1-9][0-9]*))?"
    r")$"
)


def version_sort_key(tag: str) -> tuple[int, int, int, int]:
    """Return numeric sort key (year, month, minor, sec) for YYYY.MM[.N][-secX] tags."""
    result = TAG_RE.fullmatch(tag)
    if not result:
        raise ValueError(f"Invalid release tag for numeric comparison: {tag!r}")
    return (
        int(result.group("year")),
        int(result.group("month")),
        int(result.group("minor_num") or 0),
        int(result.group("sec_num") or 0),
    )


def classify_release_tag(tag: str) -> dict[str, object]:
    """Classify release tag channel, security-patch, and rehearsal attributes."""
    result = TAG_RE.fullmatch(tag)
    if not result:
        raise ValueError(
            "Expected YYYY.MM-alpha, YYYY.MM-alpha1, YYYY.MM-beta, "
            "YYYY.MM-beta1, YYYY.MM[.N] (stable), YYYY.MM[.N]-secX, "
            "or a -rehearsal1 variant; alpha0/beta0/.0/sec0/rehearsal0 are invalid"
        )
    prerelease = result.group("prerelease")
    minor_num = result.group("minor_num")
    base_stable_tag = (
        f"{result.group('year')}.{result.group('month')}.{minor_num}"
        if minor_num
        else f"{result.group('year')}.{result.group('month')}"
    )
    is_security_patch = bool(result.group("sec_num"))
    is_rehearsal = bool(result.group("rehearsal_num"))
    if prerelease:
        alias = prerelease
    elif is_rehearsal:
        alias = "rehearsal"
    else:
        alias = "latest"
    return {
        "version": tag,
        "alias": alias,
        "base_stable_tag": base_stable_tag,
        "is_prerelease": bool(prerelease),
        "is_security_patch": is_security_patch,
        "is_rehearsal": is_rehearsal,
        "sort_key": version_sort_key(tag),
    }


def verify_regular_release_preserves_security_fixes(
    tag: str,
    revision: str,
    existing_tags: list[str],
    *,
    is_ancestor,
) -> None:
    """Ensure a new regular release does not lose previously published security releases."""
    info = classify_release_tag(tag)
    if info["is_prerelease"] or info["is_rehearsal"] or info["is_security_patch"]:
        return
    new_key = version_sort_key(tag)
    prior_security_tags = [
        t for t in existing_tags
        if TAG_RE.fullmatch(t)
        and classify_release_tag(t)["is_security_patch"]
        and not classify_release_tag(t)["is_rehearsal"]
        and version_sort_key(t) < new_key
    ]
    if not prior_security_tags:
        return
    latest_sec = max(prior_security_tags, key=version_sort_key)
    if not is_ancestor(latest_sec, revision):
        raise RuntimeError(
            f"Regular release {tag} does not include previously published security release {latest_sec}"
        )


def parse_release_tag(tag: str) -> tuple[str, str]:
    """Return the immutable version tag and ONE matching moving alias."""
    info = classify_release_tag(tag)
    return str(info["version"]), str(info["alias"])


def github_get(token: str, path: str) -> dict:
    """Use a fixed HTTPS origin; never accept another scheme or host."""
    if not path.startswith("repos/" + REPOSITORY + "/") or any(
        character in path for character in (chr(13), chr(10), "#")
    ):
        raise RuntimeError("Invalid GitHub API path")
    connection = HTTPSConnection("api.github.com", timeout=20)
    try:
        connection.request(
            "GET", "/" + path,
            headers={
                "Authorization": "Bearer " + token,
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "opensigweave-release-gate",
            },
        )
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"GitHub release gate API returned HTTP {response.status}")
        body = response.read(2_000_000)
        return json.loads(body.decode("utf-8"))
    finally:
        connection.close()


def main_matches_sha(token: str, sha: str) -> bool:
    data = github_get(token, f"repos/{REPOSITORY}/git/ref/heads/main")
    return (data.get("object") or {}).get("sha") == sha


def workflow_state(token: str, workflow: str, sha: str) -> str:
    data = github_get(
        token,
        f"repos/{REPOSITORY}/actions/workflows/{workflow}/runs"
        f"?head_sha={sha}&branch=main&event=push&per_page=40",
    )
    runs = [
        r for r in data.get("workflow_runs", [])
        if r.get("head_sha") == sha and r.get("head_branch") == "main"
        and r.get("event") == "push"
    ]
    if any(r.get("status") == "completed" and r.get("conclusion") == "success"
           for r in runs):
        return "success"
    if any(r.get("status") == "completed" and
           r.get("conclusion") in ("failure", "timed_out", "action_required")
           for r in runs):
        return "failed"
    return "waiting"


def wait_for_main_gates(token: str, sha: str, limit_seconds: int = 3000) -> None:
    deadline = time.monotonic() + limit_seconds
    while True:
        if not main_matches_sha(token, sha):
            raise RuntimeError("Release tag must resolve to the approved current main HEAD")
        results = {
            workflow: workflow_state(token, workflow, sha)
            for workflow in ("tests.yml", "security.yml")
        }
        print(f"Release source checks: {results}", flush=True)
        if all(state == "success" for state in results.values()):
            return
        if "failed" in results.values():
            raise RuntimeError("Main Tests or Security scan failed; abort publication")
        if time.monotonic() >= deadline:
            raise RuntimeError("Main CI did not complete successfully in time")
        time.sleep(30)


def verify_security_tag_ancestry(version: str, revision: str) -> str | None:
    """Ensure security-only patch tags descend from their approved base stable tag."""
    info = classify_release_tag(version)
    if not info["is_security_patch"]:
        return None
    base_tag = str(info["base_stable_tag"])
    lookup = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{base_tag}^{{}}"],
        capture_output=True, text=True, check=False, timeout=15,
    )
    base_sha = lookup.stdout.strip()
    if lookup.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", base_sha):
        if info["is_rehearsal"]:
            return None
        raise RuntimeError(
            f"Security release tag {version} requires existing base stable tag {base_tag}"
        )
    if base_sha == revision:
        raise RuntimeError(
            f"Security release tag {version} must point to a patched commit beyond {base_tag}"
        )
    ancestry = subprocess.run(
        ["git", "merge-base", "--is-ancestor", base_sha, revision],
        capture_output=True, text=True, check=False, timeout=15,
    )
    if ancestry.returncode != 0:
        raise RuntimeError(
            f"Security release commit {revision} does not descend from {base_tag} ({base_sha})"
        )
    return base_sha


def main() -> int:
    try:
        info = classify_release_tag(os.environ["GITHUB_REF_NAME"])
        version = str(info["version"])
        alias = str(info["alias"])
        if os.environ.get("GITHUB_REPOSITORY") != REPOSITORY:
            raise RuntimeError("Unexpected repository")
        token = os.environ["GH_TOKEN"]
        if os.environ.get("GITHUB_REF") != f"refs/tags/{version}":
            raise RuntimeError("Release job must originate from the exact version tag")
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, timeout=15
        ).strip()
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise RuntimeError("Trusted main checkout is not an exact Git commit")
        tag_revision = subprocess.check_output(
            ["git", "rev-parse", "--verify", f"refs/tags/{version}^{{}}"],
            text=True, timeout=15,
        ).strip()
        if tag_revision != revision:
            raise RuntimeError("Release tag does not resolve to trusted main checkout")
        verify_security_tag_ancestry(version, revision)
        if not info["is_prerelease"] and not info["is_rehearsal"] and not info["is_security_patch"]:
            existing_tags = [
                line.strip()
                for line in subprocess.check_output(
                    ["git", "tag", "--list"], text=True, timeout=15
                ).splitlines()
                if line.strip()
            ]
            verify_regular_release_preserves_security_fixes(
                version,
                revision,
                existing_tags,
                is_ancestor=lambda sec_tag, rev: subprocess.run(
                    ["git", "merge-base", "--is-ancestor", f"refs/tags/{sec_tag}^{{}}", rev],
                    capture_output=True, text=True, check=False, timeout=15,
                ).returncode == 0,
            )
        wait_for_main_gates(token, revision)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(
                f"version={version}\n"
                f"alias={alias}\n"
                f"revision={revision}\n"
                f"base_stable_tag={info['base_stable_tag']}\n"
                f"is_security_patch={'true' if info['is_security_patch'] else 'false'}\n"
                f"is_rehearsal={'true' if info['is_rehearsal'] else 'false'}\n"
            )
        print(f"Authorized: {version} and {alias} from {revision}")
        return 0
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"RELEASE BLOCKED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
