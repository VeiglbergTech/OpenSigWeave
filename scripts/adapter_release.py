#!/usr/bin/env python3
"""Explicit independent adapter publication gate.

No push, promotion, pull request or release event can invoke publication.
The protected release environment supplies an independently reviewed live
acceptance receipt and the publisher signing key; CI alone is insufficient.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

from scripts import adapter_package as pkg
from scripts import adapter_bootstrap as bootstrap
from scripts.release_tags import github_get

TAG = re.compile(r"adapter-mailcow-rspamd-([0-9]+\.[0-9]+\.[0-9]+)-(stable|beta)\Z")
BRANCH = {"stable": "main", "beta": "beta"}
REQUIRED_LIVE_CHECKS = frozenset({
    "clean_install", "legacy_migration", "managed_update", "rollback",
    "interrupted_recovery", "systemd_lock", "policy_mount_recreate",
    "policy_failure_behavior", "sogo_smtp", "mime_cid_attachments",
    "recipient_dkim",
})
MAX_ACCEPTANCE_AGE = 30 * 86400
MAX_RELEASE_PAGES = 20


class GateError(RuntimeError):
    """Only bounded local diagnostic codes, never remote response content."""


def parse_tag(tag: str) -> tuple[str, str, str]:
    match = TAG.fullmatch(tag)
    if not match:
        raise GateError("INVALID_ADAPTER_TAG")
    version, channel = match.groups()
    if pkg.release_id(version, channel) != tag:
        raise GateError("INVALID_ADAPTER_TAG")
    return version, channel, BRANCH[channel]


def sequence_for(version: str) -> int:
    """One deterministic monotonic sequence per SemVer, within JSON safe ints."""
    if not pkg._match(pkg.SEMVER, version):
        raise GateError("INVALID_ADAPTER_VERSION")
    major, minor, patch = map(int, version.split("."))
    if max(major, minor, patch) >= 100000:
        raise GateError("ADAPTER_VERSION_COMPONENT_TOO_LARGE")
    return major * 10**10 + minor * 10**5 + patch + 1


def api(token: str, suffix: str):
    return github_get(token, f"repos/{pkg.REPOSITORY}/{suffix}")


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True, timeout=30).strip()


def remote_tag_commit(token: str, tag: str) -> str:
    row = api(token, "git/ref/tags/" + quote(tag, safe=""))
    obj = row.get("object")
    if row.get("ref") != "refs/tags/" + tag or not isinstance(obj, dict):
        raise GateError("TAG_NOT_FOUND_OR_CHANGED")
    if obj.get("type") == "tag":
        sha = obj.get("sha")
        if not pkg._match(pkg.COMMIT, sha):
            raise GateError("INVALID_ANNOTATED_TAG")
        annotated = api(token, "git/tags/" + sha)
        if annotated.get("sha") != sha or annotated.get("tag") != tag:
            raise GateError("ANNOTATED_TAG_MISMATCH")
        obj = annotated.get("object")
    if not isinstance(obj, dict) or obj.get("type") != "commit" or not pkg._match(pkg.COMMIT, obj.get("sha")):
        raise GateError("INVALID_TAG_COMMIT")
    return obj["sha"]


def exact_push_run(token: str, workflow: str, branch: str, revision: str) -> int:
    row = api(token, f"actions/workflows/{workflow}/runs?head_sha={revision}&branch={branch}&event=push&per_page=100")
    runs = [r for r in row.get("workflow_runs", [])
            if r.get("head_sha") == revision and r.get("head_branch") == branch
            and r.get("event") == "push" and r.get("path") == f".github/workflows/{workflow}"]
    if not runs:
        raise GateError("EXACT_PROTECTED_BRANCH_CI_MISSING")
    run = max(runs, key=lambda x: (x.get("id", 0), x.get("run_attempt", 0)))
    if (run.get("status") != "completed" or run.get("conclusion") != "success"
            or not pkg._integer(run.get("id"), 1)
            or not pkg._integer(run.get("run_attempt"), 1)):
        raise GateError("EXACT_PROTECTED_BRANCH_CI_NOT_SUCCESSFUL")
    run_id = run["id"]
    if workflow == "tests.yml":
        jobs = api(token, f"actions/runs/{run_id}/attempts/{run['run_attempt']}/jobs?per_page=100")
        required = {"unit", "Browser and container integration",
                    "Release installer and encrypted backup/restore",
                    "Native HTTPS certificate, redirect and Docker smoke",
                    "Complete CI evidence (all integration jobs required)"}
        successful = {j.get("name") for j in jobs.get("jobs", [])
                      if j.get("status") == "completed" and j.get("conclusion") == "success"}
        if not required <= successful:
            raise GateError("REQUIRED_TEST_JOB_NOT_SUCCESSFUL")
    return run_id


def source_gate(token: str, tag: str, revision: str) -> dict:
    version, channel, branch = parse_tag(tag)
    sequence_for(version)
    if (os.environ.get("GITHUB_REPOSITORY") != pkg.REPOSITORY
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or os.environ.get("GITHUB_REF") != "refs/heads/" + branch
            or os.environ.get("GITHUB_SHA") != revision
            or not pkg._match(pkg.COMMIT, revision)):
        raise GateError("PROTECTED_BRANCH_DISPATCH_REQUIRED")
    head = api(token, "branches/" + branch)
    if head.get("protected") is not True or (head.get("commit") or {}).get("sha") != revision:
        raise GateError("PROTECTED_BRANCH_HEAD_CHANGED")
    if git("rev-parse", "HEAD") != revision:
        raise GateError("CHECKOUT_REVISION_MISMATCH")
    if (git("rev-parse", "--verify", f"refs/tags/{tag}^{{}}") != revision
            or remote_tag_commit(token, tag) != revision):
        raise GateError("TAG_NOT_AT_APPROVED_BRANCH_HEAD")
    if git("status", "--porcelain", "--untracked-files=all", "--", *pkg.ASSETS):
        raise GateError("PACKAGE_SOURCE_CHECKOUT_DIRTY")
    tests_run = exact_push_run(token, "tests.yml", branch, revision)
    security_run = exact_push_run(token, "security.yml", branch, revision)
    return {"version": version, "channel": channel, "branch": branch,
            "revision": revision, "tests_run_id": tests_run, "security_run_id": security_run}


def release_rows(token: str):
    """Bounded complete listing, including drafts visible to the release token."""
    for page in range(1, MAX_RELEASE_PAGES + 1):
        rows = api(token, f"releases?per_page=100&page={page}")
        if not isinstance(rows, list) or len(rows) > 100:
            raise GateError("INVALID_RELEASE_LIST")
        yield from rows
        if len(rows) < 100:
            return
    raise GateError("RELEASE_LIST_LIMIT_REACHED")


def require_new_release(token: str, tag: str) -> None:
    version, channel, _ = parse_tag(tag)
    for row in release_rows(token):
        old = row.get("tag_name", "")
        if old == tag:
            raise GateError("ADAPTER_RELEASE_ALREADY_EXISTS")
        match = TAG.fullmatch(old) if isinstance(old, str) else None
        if match and match.group(2) == channel and row.get("draft") is False:
            if sequence_for(match.group(1)) >= sequence_for(version):
                raise GateError("PUBLICATION_WOULD_REUSE_OR_DOWNGRADE_VERSION")


def acceptance_profiles(raw: str, expected_digest: str, tag: str, facts: dict,
                        *, now: int | None = None) -> tuple[list[dict], str]:
    """Validate a reviewer-approved manual live acceptance receipt.

    The receipt is explicitly an operator attestation, not CI-generated
    live SMTP evidence. Its digest is bound to the dispatch and signature.
    """
    if not isinstance(raw, str) or not 1 <= len(raw.encode("utf-8")) <= pkg.MAX_MANIFEST:
        raise GateError("LIVE_ACCEPTANCE_RECEIPT_REQUIRED")
    try:
        row = json.loads(raw, object_pairs_hook=pkg._unique)
        digest = pkg.digest(pkg.canonical(row))
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise GateError("INVALID_LIVE_ACCEPTANCE_RECEIPT") from None
    if not pkg._match(pkg.SHA256, expected_digest) or digest != expected_digest:
        raise GateError("LIVE_ACCEPTANCE_DIGEST_MISMATCH")
    expected = {"schema_version", "kind", "release_id", "source_commit",
                "tests_run_id", "security_run_id", "accepted_at", "profiles"}
    if (not isinstance(row, dict) or set(row) != expected
            or type(row["schema_version"]) is not int or row["schema_version"] != 1
            or row["kind"] != "operator-reviewed-live-mailcow"
            or row["release_id"] != tag or row["source_commit"] != facts["revision"]
            or type(row["tests_run_id"]) is not int or row["tests_run_id"] != facts["tests_run_id"]
            or type(row["security_run_id"]) is not int or row["security_run_id"] != facts["security_run_id"]):
        raise GateError("LIVE_ACCEPTANCE_PROVENANCE_MISMATCH")
    current = int(time.time()) if now is None else now
    if not pkg._integer(row["accepted_at"], 1) or not 0 <= current - row["accepted_at"] <= MAX_ACCEPTANCE_AGE:
        raise GateError("LIVE_ACCEPTANCE_STALE_OR_INVALID")
    rows = row["profiles"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
        raise GateError("LIVE_COMPATIBILITY_PROFILES_REQUIRED")
    result, seen = [], set()
    for entry in rows:
        if (not isinstance(entry, dict) or set(entry) != {"facts", "checks", "evidence_sha256"}
                or not pkg._match(pkg.SHA256, entry["evidence_sha256"])
                or not isinstance(entry["checks"], dict)
                or set(entry["checks"]) != REQUIRED_LIVE_CHECKS
                or any(value != "pass" for value in entry["checks"].values())):
            raise GateError("LIVE_ACCEPTANCE_CHECKS_INCOMPLETE")
        profile = entry["facts"]
        pkg._profile(profile, evidence=False)
        if ("-beta" in profile["engine_version"]) != (facts["channel"] == "beta"):
            raise GateError("LIVE_ENGINE_CHANNEL_MISMATCH")
        identity = tuple(profile[k] for k in pkg.PROFILE_FIELDS)
        if identity in seen:
            raise GateError("DUPLICATE_LIVE_COMPATIBILITY_PROFILE")
        seen.add(identity)
        result.append(dict(profile, evidence_commit=facts["revision"], evidence_run_id=facts["tests_run_id"]))
    return result, digest


def source_archive() -> bytes:
    return pkg.archive_bytes({name: pkg._read_regular(Path(name), pkg.MAX_FILE) for name in pkg.ASSETS})


def _gh(*args: str) -> None:
    # No shell interpolation, no token in arguments, no untrusted CLI output.
    subprocess.run(["gh", *args, "--repo", pkg.REPOSITORY], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)


def _draft(token: str, tag: str) -> dict:
    rows = [r for r in release_rows(token) if r.get("tag_name") == tag]
    if len(rows) != 1 or rows[0].get("draft") is not True:
        raise GateError("EXPECTED_DRAFT_RELEASE_MISSING")
    return rows[0]


def verify_draft(token: str, tag: str, channel: str, payloads: dict[str, bytes]) -> None:
    row = _draft(token, tag)
    if row.get("prerelease") is not (channel == "beta"):
        raise GateError("DRAFT_CHANNEL_MISMATCH")
    assets = row.get("assets")
    if not isinstance(assets, list) or len(assets) != len(payloads):
        raise GateError("DRAFT_ASSET_INVENTORY_MISMATCH")
    seen = set()
    for asset in assets:
        name = asset.get("name")
        if name not in payloads or name in seen:
            raise GateError("DRAFT_ASSET_INVENTORY_MISMATCH")
        data = payloads[name]
        if (asset.get("state") != "uploaded" or asset.get("size") != len(data)
                or asset.get("digest") != "sha256:" + pkg.digest(data)):
            raise GateError("DRAFT_ASSET_DIGEST_MISMATCH")
        seen.add(name)


def publish(token: str, tag: str, revision: str, expected_archive: str,
            expected_acceptance: str) -> None:
    # Remove the secret before any Git/GitHub subprocess is started.
    key = os.environ.pop("OSW_ADAPTER_SIGNING_KEY", "")
    facts = source_gate(token, tag, revision)
    require_new_release(token, tag)
    if os.environ.get("OSW_ADAPTER_RELEASE_ENABLED") != "true":
        raise GateError("PROTECTED_ADAPTER_RELEASE_ENVIRONMENT_NOT_CONFIGURED")
    profiles, evidence_digest = acceptance_profiles(
        os.environ.get("OSW_ADAPTER_LIVE_ACCEPTANCE", ""), expected_acceptance, tag, facts)
    expected_key = os.environ.get("OSW_ADAPTER_PUBLISHER_KEY_ID", "")
    if not pkg._match(pkg.SHA256, expected_key):
        raise GateError("PRODUCTION_PUBLISHER_PIN_REQUIRED")
    # Read the manager version from its own source without importing it.
    source = Path("scripts/osw_adapter.py").read_text(encoding="utf-8")
    match = re.search(r'^VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"$', source, re.MULTILINE)
    if not match or not pkg._match(pkg.SEMVER, match.group(1)):
        raise GateError("MANAGER_VERSION_UNAVAILABLE")
    now = int(time.time())
    raw, archive = pkg.build(Path.cwd(), adapter_version=facts["version"],
                             manager_version=match.group(1), channel=facts["channel"],
                             revision=revision, sequence=sequence_for(facts["version"]),
                             issued_at=now, expires_at=now + pkg.MAX_METADATA_LIFETIME,
                             key_id=expected_key, profiles=profiles,
                             acceptance_sha256=evidence_digest)
    if not pkg._match(pkg.SHA256, expected_archive) or pkg.digest(archive) != expected_archive:
        raise GateError("APPROVED_ARCHIVE_DIGEST_MISMATCH")
    if not key or len(key) > 8192:
        raise GateError("PRODUCTION_SIGNING_KEY_REQUIRED")
    with tempfile.TemporaryDirectory(prefix="osw-release-", dir=os.environ.get("RUNNER_TEMP")) as name:
        temp = Path(name)
        key_path = temp / "publisher.private.pem"
        fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(key.encode("ascii"))
            del key
            public = pkg._openssl("pkey", "-in", str(key_path), "-pubout")
            bootstrap_bytes = bootstrap.build(Path.cwd(), version=facts["version"],
                                              channel=facts["channel"], public_key=public,
                                              key_id=expected_key)
            manifest = pkg.decode(raw)
            manifest["bootstrap"] = {"name": tag + ".bootstrap.py",
                                     "size": len(bootstrap_bytes),
                                     "sha256": pkg.digest(bootstrap_bytes)}
            pkg.validate_manifest(manifest)
            raw = pkg.canonical(manifest)
            signature, actual_id = pkg.sign_manifest(raw, key_path)
            if actual_id != expected_key:
                raise GateError("PRODUCTION_SIGNING_KEY_MISMATCH")
            pkg.verify(raw, signature, archive, public_key=public, pinned_key_id=expected_key,
                       channel=facts["channel"], release=tag,
                       detected={field: profiles[0][field] for field in pkg.PROFILE_FIELDS})
        finally:
            key_path.unlink(missing_ok=True)
        payloads = {tag + ".manifest.json": raw, tag + ".manifest.sig": signature,
                    tag + ".tar.gz": archive, tag + ".bootstrap.py": bootstrap_bytes}
        for filename, data in payloads.items():
            (temp / filename).write_bytes(data)
        if source_gate(token, tag, revision) != facts:
            raise GateError("RELEASE_GATES_CHANGED_DURING_SIGNING")
        require_new_release(token, tag)
        # Keep a partial upload private as a draft. Never clobber, delete,
        # publish incomplete assets, or create a missing tag.
        args = ["release", "create", tag, "--verify-tag", "--draft", "--latest=false",
                "--title", tag, "--notes", "Signed adapter package. Reviewed live acceptance SHA-256: " + evidence_digest]
        if facts["channel"] == "beta":
            args.append("--prerelease")
        _gh(*args, *(str(temp / filename) for filename in payloads))
        # GitHub asset digests can be briefly unavailable after upload.
        for attempt in range(5):
            try:
                verify_draft(token, tag, facts["channel"], payloads)
                break
            except GateError:
                if attempt == 4:
                    raise
                time.sleep(2)
        if source_gate(token, tag, revision) != facts:
            raise GateError("RELEASE_GATES_CHANGED_BEFORE_PUBLICATION")
        verify_draft(token, tag, facts["channel"], payloads)
        _gh("release", "edit", tag, "--draft=false", "--latest=false")
        # A release publication must not replace the Engine's latest alias.
        row = api(token, "releases/tags/" + quote(tag, safe=""))
        if (row.get("tag_name") != tag or row.get("draft") is not False
                or row.get("prerelease") is not (facts["channel"] == "beta")
                or not row.get("published_at")):
            raise GateError("PUBLICATION_STATE_UNCONFIRMED")
        print("Published signed adapter release " + tag + " manifest_sha256=" + pkg.digest(raw))
        print("Approved bootstrap SHA-256: " + pkg.digest(bootstrap_bytes))
        print("Publisher key SHA-256: " + expected_key)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Authorized adapter release gate")
    parser.add_argument("action", choices=("verify", "publish"))
    args = parser.parse_args(argv)
    try:
        tag = os.environ["ADAPTER_RELEASE_TAG"]
        revision = os.environ["GITHUB_SHA"]
        token = os.environ["GH_TOKEN"]
        if args.action == "verify":
            facts = source_gate(token, tag, revision)
            require_new_release(token, tag)
            archive_sha = pkg.digest(source_archive())
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                out.write(f"revision={facts['revision']}\narchive_sha256={archive_sha}\n")
            print("Exact protected branch, immutable tag and push CI verified.")
        else:
            publish(token, tag, revision, os.environ["ADAPTER_ARCHIVE_SHA256"],
                    os.environ["ADAPTER_ACCEPTANCE_SHA256"])
        return 0
    except (GateError, pkg.PackageError, OSError, ValueError, RuntimeError,
            KeyError, TypeError, subprocess.SubprocessError) as exc:
        # Never echo GitHub response bodies, receipt content or signer data.
        reason = str(exc) if isinstance(exc, (GateError, pkg.PackageError)) else type(exc).__name__
        print("ADAPTER RELEASE BLOCKED: " + reason, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
