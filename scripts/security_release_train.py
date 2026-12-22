#!/usr/bin/env python3
"""Security-only release train orchestration, upstream watch, SLA and rollback checks.

Enforces Issue #82 invariants without altering dev/beta/main branch protections or
weakening Trivy/CodeQL/RPM security gates:
- Security releases branch from approved main and cherry-pick reviewed fixes.
- Unrelated beta features and schema migrations (migrations/, alembic.ini) are blocked.
- Upstream Tumbleweed base digest drift and RPM signing-key presence fail closed.
- Two-hour lead-time reporting discloses external dependency blockers honestly.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(1, str(ROOT / "src"))

from backup_recovery import verify_rollback_age_compatibility
from scripts.check_tumbleweed_security import (
    RuntimeSecurityError,
    numeric_version,
    rpm_inventory,
    verify as verify_tumbleweed_security,
)
from scripts.tumbleweed_base_mirror import (
    DEFAULT_LOCK as TUMBLEWEED_MIRROR_LOCK,
    MIRROR_IMAGE as TUMBLEWEED_MIRROR_IMAGE,
    UPSTREAM_IMAGE as TUMBLEWEED_UPSTREAM_IMAGE,
    load_lock as load_tumbleweed_mirror_lock,
    verify_lock_and_dockerfile as verify_tumbleweed_mirror_pin,
)

SECURITY_BRANCH_RE = re.compile(
    r"^security/(20\d\d\.(?:0[1-9]|1[0-2])(?:\.[1-9]\d*)?)-sec([1-9]\d*)$"
)
CHERRY_PICK_RE = re.compile(r"\(cherry picked from commit ([0-9a-f]{40})\)")
DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
ALLOWED_MIRROR_HOSTS = frozenset({"download.opensuse.org", "downloadcontent.opensuse.org"})
ALLOWED_REGISTRY_HOSTS = frozenset({"registry.opensuse.org", "auth.opensuse.org"})
FORBIDDEN_SECURITY_PATCH_FILES = frozenset({"alembic.ini", "deploy/alembic.ini"})
FORBIDDEN_SECURITY_PATCH_DIRS = ("migrations/", "experiments/")
FORBIDDEN_SECURITY_PATCH_PREFIXES = ("migrations/", "alembic.ini", "deploy/alembic.ini", "experiments/")
ALLOWED_SECURITY_PATCH_FILES = frozenset({
    "Dockerfile",
    "requirements.txt", "deploy/requirements.txt",
    "deploy/.env.example", "deploy/legacy/install.sh", "deploy/legacy/update.sh",
    "compose.yaml",
    "compose.build.yaml",
    "compose.native-https.yaml",
    ".env.example",
    "main.py",
    "models.py",
    "database.py",
    "auth_config.py",
    "install.sh",
    "update.sh",
    "generate_config.sh",
    "export_backup_key.sh",
})
ALLOWED_SECURITY_PATCH_DIRS = (
    "src/",
    "core/",
    "adapters/",
    "identity/",
    "rspamd/",
    "scripts/",
    "static/",
    "templates/",
    "tests/",
    "docs/",
    ".github/",
)
ALLOWED_SECURITY_PATCH_PREFIXES = tuple(sorted(ALLOWED_SECURITY_PATCH_FILES)) + ALLOWED_SECURITY_PATCH_DIRS
MAX_TWO_HOUR_SECONDS = 7200
MEDIUM_AIM_SECONDS = 24 * 3600
MEDIUM_MAX_SECONDS = 48 * 3600

SEVERITY_TARGETS: dict[str, dict[str, int | str | None]] = {
    "CRITICAL": {"aim_seconds": MAX_TWO_HOUR_SECONDS, "max_seconds": MAX_TWO_HOUR_SECONDS, "policy": "within_2h"},
    "HIGH": {"aim_seconds": MAX_TWO_HOUR_SECONDS, "max_seconds": MAX_TWO_HOUR_SECONDS, "policy": "within_2h"},
    "MEDIUM": {"aim_seconds": MEDIUM_AIM_SECONDS, "max_seconds": MEDIUM_MAX_SECONDS, "policy": "24h_to_48h"},
    "LOW": {"aim_seconds": None, "max_seconds": None, "policy": "next_regular_release"},
}


def validate_security_patch_paths(changed_paths: list[str]) -> None:
    """Allow reviewed code/runtime/test/doc paths; forbid schema migrations."""
    if not isinstance(changed_paths, list) or not changed_paths:
        raise ValueError("Security release change set cannot be empty")
    if len(changed_paths) >= 300:
        raise ValueError("Security release change set is unexpectedly large (>= 300 files)")
    for path in changed_paths:
        if not isinstance(path, str) or not path or path.startswith("/") or ".." in Path(path).parts:
            raise ValueError(f"Invalid path in security release diff: {path!r}")
        if path in FORBIDDEN_SECURITY_PATCH_FILES or path.startswith(FORBIDDEN_SECURITY_PATCH_DIRS):
            raise ValueError(f"Security-only release cannot modify restricted path: {path}")
        # Exact file names must match exactly; only directories match by prefix.
        if not (path in ALLOWED_SECURITY_PATCH_FILES or path.startswith(ALLOWED_SECURITY_PATCH_DIRS)):
            raise ValueError(f"Path outside security-only release scope: {path}")


def verify_dockerfile_pin_and_mirror_policy(dockerfile_text: str) -> dict[str, str]:
    """Require the current retained mirror digest and official-origin labels."""
    lock = load_tumbleweed_mirror_lock(TUMBLEWEED_MIRROR_LOCK)
    try:
        verified_pin = verify_tumbleweed_mirror_pin(dockerfile_text, lock)
    except RuntimeError as exc:
        raise RuntimeSecurityError(str(exc)) from exc
    lowered = dockerfile_text.lower()
    for forbidden in (
        "--no-gpg-checks",
        "--no-gpg-check",
        "gpgcheck=0",
        "--gpg-auto-import-keys",
        "--nosignature",
        "--nodigest",
    ):
        if forbidden in lowered:
            raise RuntimeSecurityError(f"Forbidden insecure package verification flag in Dockerfile: {forbidden}")
    for url in re.findall(r"https?://[^\s'\"\\|;>]+", dockerfile_text):
        parsed = urlsplit(url)
        if parsed.hostname not in ALLOWED_MIRROR_HOSTS:
            raise RuntimeSecurityError(f"Disallowed mirror URL in Dockerfile: {url}")
    return {
        "base_image": TUMBLEWEED_UPSTREAM_IMAGE,
        "mirror_image": TUMBLEWEED_MIRROR_IMAGE,
        "pinned_base_digest": verified_pin["digest"],
    }


def _run_git(repo_dir: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {detail}")
    return completed.stdout.strip()


def _commit_changed_files(repo_dir: Path, sha: str) -> tuple[str, ...]:
    output = _run_git(repo_dir, "diff-tree", "--no-commit-id", "--no-renames", "--name-only", "-r", sha)
    files = tuple(sorted(line for line in output.splitlines() if line.strip()))
    if not files:
        raise ValueError(f"Commit {sha} changes no files")
    return files


def normalize_unified_patch(patch_text: str) -> tuple[str, ...]:
    """Normalize a unified diff: strip shifted hunk line numbers, preserve context and +/- lines."""
    if not isinstance(patch_text, str) or not patch_text.strip():
        raise ValueError("Missing or empty patch content")
    normalized: list[str] = []
    has_change = False
    for line in patch_text.splitlines():
        if line.startswith(("+++ ", "--- ")):
            continue
        if line.startswith("@@ "):
            # Strip line numbers (e.g. '@@ -14,7 +14,7 @@ def foo():' -> '@@ def foo():')
            # so shifted line offsets pass while hunk boundaries and function headers remain bound.
            header_suffix = re.sub(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@", "@@", line)
            normalized.append(header_suffix)
            continue
        if line.startswith(("+", "-")):
            has_change = True
            normalized.append(line)
        elif line.startswith(" ") or line == r"\ No newline at end of file":
            normalized.append(line)
    if not has_change:
        raise ValueError("Patch contains no verifiable content changes")
    return tuple(normalized)


def _commit_file_patches(repo_dir: Path, sha: str) -> dict[str, tuple[str, object]]:
    """Map each changed file in a commit to its normalized patch lines with context (or blob SHA)."""
    diff_text = _run_git(repo_dir, "diff-tree", "--no-commit-id", "--no-renames", "-p", "-U3", "-r", sha)
    if not diff_text:
        raise ValueError(f"Commit {sha} has no diff content")
    sections = re.split(r"(?m)^(?=diff --git )", diff_text)
    patches: dict[str, tuple[str, object]] = {}
    for section in sections:
        if not section.strip():
            continue
        first_line = section.splitlines()[0]
        match = re.match(r"^diff --git a/(.+) b/(.+)$", first_line)
        if not match:
            raise ValueError(f"Unparseable diff header in commit {sha}: {first_line!r}")
        path = match.group(2)
        if "Binary files " in section or "\nGIT binary patch\n" in section:
            blob_sha = _run_git(repo_dir, "rev-parse", "--verify", f"{sha}:{path}")
            patches[path] = ("blob", blob_sha)
        else:
            hunk_idx = section.find("\n@@ ")
            if hunk_idx == -1:
                raise ValueError(f"Missing unified diff hunk for {path} in commit {sha}")
            patches[path] = ("patch", normalize_unified_patch(section[hunk_idx + 1:]))
    if not patches:
        raise ValueError(f"Commit {sha} produced no verifiable file patches")
    return patches


def verify_local_git_propagation(
    repo_dir: Path,
    *,
    main_ref: str,
    security_ref: str,
    dev_ref: str,
    beta_ref: str,
) -> dict[str, object]:
    """Verify security branch ancestry, zero beta leakage, and dev/beta propagation."""
    main_sha = _run_git(repo_dir, "rev-parse", "--verify", f"{main_ref}^{{commit}}")
    security_sha = _run_git(repo_dir, "rev-parse", "--verify", f"{security_ref}^{{commit}}")
    dev_sha = _run_git(repo_dir, "rev-parse", "--verify", f"{dev_ref}^{{commit}}")
    beta_sha = _run_git(repo_dir, "rev-parse", "--verify", f"{beta_ref}^{{commit}}")
    for sha in (main_sha, security_sha, dev_sha, beta_sha):
        if not SHA40_RE.fullmatch(sha):
            raise ValueError(f"Invalid commit SHA: {sha}")
    if main_sha == security_sha:
        raise ValueError("Security branch has no commits ahead of main")
    if _run_git(repo_dir, "merge-base", main_sha, security_sha) != main_sha:
        raise ValueError("Security branch does not branch cleanly from main")

    if beta_sha != main_sha:
        if beta_sha == security_sha:
            raise ValueError("Security branch cannot match unpromoted beta tip")
        expected_beta_base = _run_git(repo_dir, "merge-base", beta_sha, main_sha)
        beta_merge_base = _run_git(repo_dir, "merge-base", beta_sha, security_sha)
        if beta_merge_base != expected_beta_base:
            raise ValueError("Security branch shares unapproved commits with beta")

    diff_paths = [
        line for line in _run_git(
            repo_dir, "diff", "--no-renames", "--name-only", f"{main_sha}..{security_sha}"
        ).splitlines()
        if line.strip()
    ]
    validate_security_patch_paths(diff_paths)

    security_commits = [
        line for line in _run_git(repo_dir, "rev-list", "--reverse", f"{main_sha}..{security_sha}").splitlines()
        if line.strip()
    ]
    if not security_commits or len(security_commits) >= 50:
        raise ValueError("Unexpected security commit count")

    dev_origin_commits: list[str] = []
    for sec_commit in security_commits:
        parents = _run_git(repo_dir, "rev-list", "--parents", "-n", "1", sec_commit).split()
        if len(parents) != 2:
            raise ValueError(f"Security commit {sec_commit} must be single-parent (no merge commits)")
        message = _run_git(repo_dir, "log", "-1", "--format=%B", sec_commit)
        picked = CHERRY_PICK_RE.findall(message)
        if len(picked) != 1:
            raise ValueError(f"Security commit {sec_commit} must carry exactly one cherry-pick trailer")
        origin_sha = picked[0]
        ancestry = subprocess.run(
            ["git", "merge-base", "--is-ancestor", origin_sha, dev_sha],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if ancestry.returncode != 0:
            raise ValueError(f"Cherry-picked fix {origin_sha} is not in {dev_ref} ancestry")
        if _commit_changed_files(repo_dir, sec_commit) != _commit_changed_files(repo_dir, origin_sha):
            raise ValueError(
                f"Security commit {sec_commit} modifies a different file set than reviewed {dev_ref} commit {origin_sha}"
            )
        if _commit_file_patches(repo_dir, sec_commit) != _commit_file_patches(repo_dir, origin_sha):
            raise ValueError(
                f"Security commit {sec_commit} patch content differs from reviewed {dev_ref} commit {origin_sha}"
            )
        dev_origin_commits.append(origin_sha)

    beta_cherry_origins: set[str] = set()
    if beta_sha != main_sha:
        for beta_commit in _run_git(repo_dir, "rev-list", f"{main_sha}..{beta_sha}").splitlines():
            if not beta_commit.strip():
                continue
            msg = _run_git(repo_dir, "log", "-1", "--format=%B", beta_commit)
            for match in CHERRY_PICK_RE.findall(msg):
                beta_cherry_origins.add(match)

    missing_in_beta: list[str] = []
    for origin_sha in dev_origin_commits:
        in_beta_ancestry = (
            subprocess.run(
                ["git", "merge-base", "--is-ancestor", origin_sha, beta_sha],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            ).returncode
            == 0
        )
        if not (in_beta_ancestry or origin_sha in beta_cherry_origins):
            missing_in_beta.append(origin_sha)

    return {
        "verified": True,
        "main_sha": main_sha,
        "security_sha": security_sha,
        "security_commits": security_commits,
        "dev_origin_commits": dev_origin_commits,
        "dev_contains_all": True,
        "beta_contains_all": len(missing_in_beta) == 0,
        "missing_in_beta": missing_in_beta,
        "changed_paths": sorted(diff_paths),
    }


def _parse_bearer_challenge(header: str) -> tuple[str, str, str]:
    if not header.lower().startswith("bearer "):
        raise RuntimeError("Unsupported registry authentication challenge")
    params = dict(re.findall(r'([a-zA-Z0-9_]+)="([^"]*)"', header[7:]))
    realm = params.get("realm", "")
    parsed = urlsplit(realm)
    host = parsed.hostname or ""
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or not (host in ALLOWED_REGISTRY_HOSTS or host.endswith(".opensuse.org"))
    ):
        raise RuntimeError("Untrusted registry token realm")
    return realm, params.get("service", ""), params.get("scope", "")


def _fetch_upstream_tumbleweed_digest() -> str:
    """Query registry.opensuse.org for the current tumbleweed:latest index digest."""
    accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
    path = "/v2/opensuse/tumbleweed/manifests/latest"
    headers = {"Accept": accept, "User-Agent": "OpenSigWeave-security-watch/1"}

    conn = HTTPSConnection("registry.opensuse.org", timeout=15)
    try:
        conn.request("HEAD", path, headers=headers)
        resp = conn.getresponse()
        resp.read(4096)
        status = resp.status
        digest = resp.getheader("Docker-Content-Digest") or ""
        www_auth = resp.getheader("WWW-Authenticate") or ""
    finally:
        conn.close()

    if status == 401 and www_auth:
        realm, service, scope = _parse_bearer_challenge(www_auth)
        parsed = urlsplit(realm)
        if parsed.query or parsed.fragment:
            raise RuntimeError("Untrusted registry token realm")
        query = {key: value for key, value in (("service", service), ("scope", scope)) if value}
        token_path = parsed.path or "/"
        if query:
            token_path = f"{token_path}?{urlencode(query)}"
        auth_conn = HTTPSConnection(parsed.hostname or "", timeout=15)
        try:
            auth_conn.request(
                "GET",
                token_path,
                headers={"Accept": "application/json", "User-Agent": "OpenSigWeave-security-watch/1"},
            )
            token_resp = auth_conn.getresponse()
            if token_resp.status != 200:
                raise RuntimeError(f"Registry token request failed with HTTP {token_resp.status}")
            token_data = json.loads(token_resp.read(262144).decode("utf-8"))
        finally:
            auth_conn.close()
        bearer = token_data.get("token") or token_data.get("access_token") or ""
        if not isinstance(bearer, str) or not bearer:
            raise RuntimeError("Registry token response lacked token")

        retry_conn = HTTPSConnection("registry.opensuse.org", timeout=15)
        try:
            retry_conn.request(
                "HEAD",
                path,
                headers={**headers, "Authorization": f"Bearer {bearer}"},
            )
            retry_resp = retry_conn.getresponse()
            retry_resp.read(4096)
            status = retry_resp.status
            digest = retry_resp.getheader("Docker-Content-Digest") or ""
        finally:
            retry_conn.close()

    if status != 200 or not DIGEST_RE.fullmatch(digest):
        raise RuntimeError(f"Upstream Tumbleweed digest lookup failed (status={status}, digest={digest!r})")
    return digest


def _parse_utc_timestamp(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty ISO-8601 UTC string")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError(f"Timestamp must be UTC (Z or +00:00): {value}")
    return parsed


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_verified_packages(inventory: dict[str, tuple[str, str, str]]) -> dict[str, str]:
    """Extract verified OS runtime package versions and verify RPM signing key presence."""
    if not any(name == "gpg-pubkey" or name.startswith("gpg-pubkey@") for name in inventory):
        raise RuntimeSecurityError("RPM inventory lacks gpg-pubkey signing records; possible mirror compromise")
    packages = {
        pkg: inventory[pkg][0]
        for pkg in ("krb5", "python315", "postgresql17", "age")
    }
    for optional in ("openssl", "libopenssl3"):
        if optional in inventory:
            packages[optional] = inventory[optional][0]
    return packages


def _load_arch_evidence(evidence_dir: Path, arch: str) -> dict[str, object]:
    required_files = (
        "trivy.json",
        "rpm-packages.tsv",
        "sbom.cdx.json",
        "kerberos-kdc-surface.json",
    )
    for filename in required_files:
        candidate = evidence_dir / filename
        if candidate.is_symlink() or not candidate.is_file():
            raise RuntimeSecurityError(f"Missing {arch} security evidence file: {filename}")
    trivy = json.loads((evidence_dir / "trivy.json").read_text(encoding="utf-8"))
    inventory = rpm_inventory((evidence_dir / "rpm-packages.tsv").read_text(encoding="utf-8"))
    sbom = json.loads((evidence_dir / "sbom.cdx.json").read_text(encoding="utf-8"))
    kdc_surface = json.loads((evidence_dir / "kerberos-kdc-surface.json").read_text(encoding="utf-8"))

    # The release gates (docker-image-audit, publish_arch) keep rejecting
    # HIGH/CRITICAL findings. The watch must still report them with a detection
    # timestamp, so structural checks run on a copy without vulnerability rows
    # while the findings themselves are recorded as an alert.
    all_findings = sorted(
        {
            (str(v.get("VulnerabilityID") or ""), str(v.get("PkgName") or ""), str(v.get("Severity") or "").upper())
            for result in (trivy.get("Results") or [])
            if isinstance(result, dict)
            for v in (result.get("Vulnerabilities") or [])
            if isinstance(v, dict) and str(v.get("Severity") or "").upper() in {"HIGH", "CRITICAL"}
        }
    )
    structural = dict(trivy)
    if isinstance(trivy.get("Results"), list):
        structural["Results"] = [
            {key: value for key, value in result.items() if key != "Vulnerabilities"}
            if isinstance(result, dict) else result
            for result in trivy["Results"]
        ]
    verified = verify_tumbleweed_security(structural, inventory, sbom, kdc_surface)
    packages = extract_verified_packages(inventory)
    return {
        "os": verified["os"],
        "rpm_packages": verified["rpm_packages"],
        "sbom_components": verified["sbom_components"],
        "cve_2026_137717": verified["cve_2026_137717"],
        "packages": packages,
        "high_critical_findings": len(all_findings),
        "high_critical_ids": [
            {"id": vid, "package": pkg, "severity": sev} for vid, pkg, sev in all_findings
        ],
    }


def evaluate_upstream_watch(
    *,
    dockerfile_path: Path,
    amd64_evidence: Path,
    arm64_evidence: Path,
    detection_timestamp: str | None = None,
    upstream_digest: str | None = None,
    check_upstream: bool = False,
    require_upstream: bool = False,
) -> dict[str, object]:
    """Evaluate base-image digest drift, signed RPM packages, and CVE status across both CPUs."""
    detected_at = (
        _format_utc(_parse_utc_timestamp(detection_timestamp))
        if detection_timestamp is not None
        else _format_utc(datetime.now(timezone.utc))
    )
    pin_info = verify_dockerfile_pin_and_mirror_policy(dockerfile_path.read_text(encoding="utf-8"))
    pinned_digest = pin_info["pinned_base_digest"]

    if upstream_digest is not None:
        if not DIGEST_RE.fullmatch(upstream_digest):
            raise RuntimeSecurityError(f"Invalid upstream digest format: {upstream_digest!r}")
        observed_upstream: str | None = upstream_digest
        upstream_status = "checked_explicit"
    elif check_upstream:
        try:
            observed_upstream = _fetch_upstream_tumbleweed_digest()
            upstream_status = "checked_registry"
        except (OSError, TimeoutError, RuntimeError, ValueError) as exc:
            if require_upstream:
                raise RuntimeSecurityError(f"Required upstream registry check failed: {exc}") from exc
            observed_upstream = None
            upstream_status = "unreachable_non_fatal"
    else:
        observed_upstream = None
        upstream_status = "skipped"

    amd64_data = _load_arch_evidence(amd64_evidence, "amd64")
    arm64_data = _load_arch_evidence(arm64_evidence, "arm64")

    amd64_krb5_fixed = numeric_version(amd64_data["packages"]["krb5"]) >= (1, 22, 4)
    arm64_krb5_fixed = numeric_version(arm64_data["packages"]["krb5"]) >= (1, 22, 4)
    asymmetric_fix = amd64_krb5_fixed != arm64_krb5_fixed

    arch_status: dict[str, dict[str, object]] = {}
    rebuild_archs: list[str] = []
    retain_archs: list[str] = []
    for arch_name, arch_data, krb5_fixed in (
        ("amd64", amd64_data, amd64_krb5_fixed),
        ("arm64", arm64_data, arm64_krb5_fixed),
    ):
        outstanding = list(arch_data["high_critical_ids"])
        if krb5_fixed:
            rebuild_archs.append(arch_name)
            patch_status = "patched"
        else:
            retain_archs.append(arch_name)
            patch_status = "unpatched_upstream_unavailable"
        arch_status[arch_name] = {
            "krb5_fixed": krb5_fixed,
            "fix_available": krb5_fixed,
            "patch_status": patch_status,
            "high_critical_findings": arch_data["high_critical_findings"],
            "outstanding_cves": outstanding,
        }

    if rebuild_archs == ["amd64", "arm64"]:
        release_mode = "both"
    elif rebuild_archs == ["amd64"]:
        release_mode = "amd64_only"
    elif rebuild_archs == ["arm64"]:
        release_mode = "arm64_only"
    else:
        release_mode = "none"

    digest_drift = bool(observed_upstream and observed_upstream != pinned_digest)
    return {
        "schema_version": 2,
        "detection_timestamp": detected_at,
        "base_image": pin_info["base_image"],
        "mirror_image": pin_info["mirror_image"],
        "pinned_base_digest": pinned_digest,
        "upstream_base_digest": observed_upstream,
        "upstream_check_status": upstream_status,
        "digest_drift_detected": digest_drift,
        "asymmetric_fix_availability": asymmetric_fix,
        "architecture_release_plan": {
            "mode": release_mode,
            "architectures_to_rebuild": rebuild_archs,
            "architectures_to_retain": retain_archs,
            "per_architecture": arch_status,
        },
        "architectures": {
            "amd64": amd64_data,
            "arm64": arm64_data,
        },
        "verified_packages": {
            "amd64": amd64_data["packages"],
            "arm64": arm64_data["packages"],
        },
        "action_required": digest_drift or bool(rebuild_archs) or bool(
            amd64_data["high_critical_findings"] or arm64_data["high_critical_findings"]
        ),
    }


def plan_architecture_security_release(
    *,
    version: str,
    revision: str,
    previous_release_tag: str,
    architectures: dict[str, dict[str, object]],
    index_digest: str | None = None,
) -> dict[str, object]:
    """Plan and validate an architecture-independent security release manifest and notes.

    Each supported architecture (amd64, arm64) is evaluated independently:
    - If ``fix_available`` is True: the architecture MUST be rebuilt, scanned with zero
      fixable HIGH/CRITICAL CVEs, and assigned a newly verified immutable digest and
      build timestamp.
    - If ``fix_available`` is False: the previously published, verified immutable digest
      is retained unchanged. It is NEVER described as patched, and its outstanding CVEs
      are explicitly recorded.
    - If neither architecture has a fix available, ``publishable`` is False and
      ``mode`` is ``"none"``.
    """
    if not SHA40_RE.fullmatch(revision):
        raise ValueError("Invalid revision SHA for security release manifest")
    if index_digest is not None and not DIGEST_RE.fullmatch(index_digest):
        raise ValueError(f"Invalid multi-architecture index digest: {index_digest!r}")

    rebuilt: list[str] = []
    retained: list[str] = []
    manifest_archs: dict[str, dict[str, object]] = {}

    for arch in ("amd64", "arm64"):
        spec = architectures.get(arch)
        if not isinstance(spec, dict):
            raise ValueError(f"Missing architecture specification for {arch}")
        fix_available = bool(spec.get("fix_available"))
        digest = str(spec.get("image_digest") or "")
        if not DIGEST_RE.fullmatch(digest):
            raise ValueError(f"Missing or invalid immutable image_digest for {arch}: {digest!r}")
        build_ts = _format_utc(_parse_utc_timestamp(str(spec.get("build_timestamp") or "")))
        packages = spec.get("packages") or {}
        if not isinstance(packages, dict):
            raise ValueError(f"Invalid packages mapping for {arch}")
        outstanding_cves = [str(c) for c in (spec.get("outstanding_cves") or []) if str(c).strip()]
        patched_cves = [str(c) for c in (spec.get("patched_cves") or []) if str(c).strip()]
        fixable_cves = [str(c) for c in (spec.get("fixable_high_critical_cves") or []) if str(c).strip()]

        if fix_available:
            if fixable_cves:
                raise RuntimeSecurityError(
                    f"Security gate blocked {arch}: fixable HIGH/CRITICAL CVEs remain ({', '.join(fixable_cves)})"
                )
            rebuilt.append(arch)
            two_hour: dict[str, object] | None = None
            det_ts = spec.get("detection_timestamp")
            up_ts = spec.get("upstream_fix_timestamp")
            pub_ts = spec.get("publish_timestamp") or build_ts
            if det_ts and up_ts:
                det_dt = _parse_utc_timestamp(str(det_ts))
                up_dt = _parse_utc_timestamp(str(up_ts))
                pub_dt = _parse_utc_timestamp(str(pub_ts))
                lead_sec = int((pub_dt - max(det_dt, up_dt)).total_seconds())
                two_hour = {
                    "detection_timestamp": _format_utc(det_dt),
                    "upstream_fix_timestamp": _format_utc(up_dt),
                    "publish_timestamp": _format_utc(pub_dt),
                    "lead_time_seconds": lead_sec,
                    "target_seconds": MAX_TWO_HOUR_SECONDS,
                    "meets_two_hour_target": 0 <= lead_sec <= MAX_TWO_HOUR_SECONDS,
                }
            manifest_archs[arch] = {
                "action": "rebuilt",
                "patch_status": "patched" if patched_cves else "rebuilt_verified",
                "patched": bool(patched_cves),
                "source_release_tag": version,
                "image_digest": digest,
                "build_timestamp": build_ts,
                "packages": packages,
                "patched_cves": sorted(set(patched_cves)),
                "outstanding_cves": sorted(set(outstanding_cves)),
                "two_hour_objective": two_hour,
            }
        else:
            if patched_cves:
                raise ValueError(
                    f"Unpatched retained architecture {arch} cannot claim patched_cves: {patched_cves}"
                )
            retained.append(arch)
            source_tag = str(spec.get("source_release_tag") or previous_release_tag)
            manifest_archs[arch] = {
                "action": "retained_unchanged",
                "patch_status": "unpatched_upstream_unavailable" if outstanding_cves else "retained_unchanged",
                "patched": False,
                "source_release_tag": source_tag,
                "image_digest": digest,
                "build_timestamp": build_ts,
                "packages": packages,
                "patched_cves": [],
                "outstanding_cves": sorted(set(outstanding_cves)),
                "two_hour_objective": None,
            }

    if rebuilt == ["amd64", "arm64"]:
        mode = "both"
    elif rebuilt == ["amd64"]:
        mode = "amd64_only"
    elif rebuilt == ["arm64"]:
        mode = "arm64_only"
    else:
        mode = "none"

    manifest = {
        "schema_version": 2,
        "version": version,
        "revision": revision,
        "previous_release_tag": previous_release_tag,
        "mode": mode,
        "publishable": bool(rebuilt),
        "rebuilt_architectures": rebuilt,
        "retained_architectures": retained,
        "index_digest": index_digest,
        "architectures": manifest_archs,
    }
    manifest["release_notes"] = render_security_release_notes(manifest)
    return manifest


def render_security_release_notes(manifest: dict[str, object]) -> str:
    """Render architecture-specific security release notes without misstating patch status."""
    lines = [
        f"## Security Release `{manifest['version']}`",
        "",
        f"- **Release mode:** `{manifest['mode']}`",
        f"- **Source revision:** `{manifest['revision']}`",
        f"- **Index digest:** `{manifest.get('index_digest') or 'pending'}`",
        "",
        "| Architecture | Action | Patch Status | Source Tag | Image Digest | Build Timestamp (UTC) | Patched CVEs | Outstanding CVEs |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    archs = manifest["architectures"]
    assert isinstance(archs, dict)
    for arch in ("amd64", "arm64"):
        info = archs[arch]
        patched = ", ".join(info["patched_cves"]) or "none"
        outstanding = ", ".join(info["outstanding_cves"]) or "none"
        lines.append(
            f"| `{arch}` | `{info['action']}` | `{info['patch_status']}` | `{info['source_release_tag']}` "
            f"| `{info['image_digest']}` | `{info['build_timestamp']}` | {patched} | {outstanding} |"
        )
    if manifest["retained_architectures"]:
        retained_list = ", ".join(str(a) for a in manifest["retained_architectures"])
        lines.extend([
            "",
            f"> **Notice:** Architecture(s) `{retained_list}` retained the previously published unchanged image "
            "because an upstream security fix was not yet available. A subsequent security release will update "
            "the remaining architecture as soon as its upstream fix becomes available.",
        ])
    return "\n".join(lines) + "\n"


def classify_severity_target(
    severity: str,
    *,
    actively_exploited: bool = False,
) -> dict[str, int | str | bool | None]:
    """Return publication target window for a CVE severity and exploitation status.

    - CRITICAL / HIGH: 2 hours (7200s)
    - MEDIUM: aim 24 hours (86400s), no later than 48 hours (172800s)
    - LOW: next regular release (or bundle into an earlier security release)
    - actively_exploited=True: 2 hours (7200s) regardless of CVSS/severity
    """
    normalized = str(severity or "").strip().upper()
    if normalized not in SEVERITY_TARGETS:
        raise ValueError(f"Unsupported vulnerability severity: {severity!r}")
    if actively_exploited:
        return {
            "severity": normalized,
            "actively_exploited": True,
            "aim_seconds": MAX_TWO_HOUR_SECONDS,
            "max_seconds": MAX_TWO_HOUR_SECONDS,
            "policy": "within_2h_actively_exploited",
        }
    target = SEVERITY_TARGETS[normalized]
    return {
        "severity": normalized,
        "actively_exploited": False,
        "aim_seconds": target["aim_seconds"],
        "max_seconds": target["max_seconds"],
        "policy": target["policy"],
    }


def update_pending_security_state(
    existing_state: dict[str, object] | None,
    *,
    arch: str,
    findings: list[dict[str, object]],
    now_timestamp: str,
) -> dict[str, object]:
    """Persist per-architecture pending security findings and deadlines across runs/retries.

    Invariants:
    - Detection and verified fix availability are tracked separately; the release clock
      starts at max(detection_timestamp, fix_available_timestamp) independently per arch.
    - Existing findings NEVER have their first_eligible_at or deadline_at reset or extended
      when new findings arrive or workflow runs retry.
    - If an existing finding becomes actively_exploited or increases in severity, its
      deadline can only tighten (min of existing and new deadline).
    - All available verified fixes for an architecture are automatically batched into a
      single pending release whose batch_deadline_at is the earliest deadline among all
      batched findings, so newer findings never delay an older fix beyond its deadline.
    - LOW findings are bundled if an earlier security release is already pending; otherwise
      they are deferred to the next regular release.
    """
    if arch not in {"amd64", "arm64"}:
        raise ValueError(f"Unsupported architecture: {arch!r}")
    now_dt = _parse_utc_timestamp(now_timestamp)
    state: dict[str, object] = (
        json.loads(json.dumps(existing_state))
        if isinstance(existing_state, dict)
        else {"schema_version": 1, "architectures": {}}
    )
    archs = state.setdefault("architectures", {})
    assert isinstance(archs, dict)
    arch_state = archs.setdefault(arch, {"pending": {}, "batch_deadline_at": None, "release_required": False})
    assert isinstance(arch_state, dict)
    pending: dict[str, dict[str, object]] = dict(arch_state.get("pending") or {})

    for item in findings:
        cve_id = str(item.get("id") or "").strip()
        package = str(item.get("package") or "").strip()
        if not cve_id or not package:
            raise ValueError("Each finding must declare non-empty 'id' and 'package'")
        key = f"{cve_id}::{package}"
        target = classify_severity_target(
            str(item.get("severity") or ""),
            actively_exploited=bool(item.get("actively_exploited", False)),
        )
        det_dt = _parse_utc_timestamp(str(item.get("detection_timestamp") or now_timestamp))
        fix_raw = item.get("fix_available_timestamp")
        fix_dt = _parse_utc_timestamp(str(fix_raw)) if fix_raw else None

        clock_start_dt = max(det_dt, fix_dt) if fix_dt is not None else None
        new_aim_dt = (
            clock_start_dt + timedelta(seconds=int(target["aim_seconds"]))
            if clock_start_dt is not None and target["aim_seconds"] is not None
            else None
        )
        new_max_dt = (
            clock_start_dt + timedelta(seconds=int(target["max_seconds"]))
            if clock_start_dt is not None and target["max_seconds"] is not None
            else None
        )

        prev = pending.get(key)
        if prev is not None:
            # Never reset or extend an existing deadline or first_eligible_at.
            prev_clock = _parse_utc_timestamp(str(prev["clock_start_at"])) if prev.get("clock_start_at") else None
            effective_clock = prev_clock if prev_clock is not None else clock_start_dt

            prev_aim = _parse_utc_timestamp(str(prev["aim_deadline_at"])) if prev.get("aim_deadline_at") else None
            if prev_aim is not None and new_aim_dt is not None:
                effective_aim = min(prev_aim, new_aim_dt)
            else:
                effective_aim = prev_aim or new_aim_dt

            prev_max = _parse_utc_timestamp(str(prev["deadline_at"])) if prev.get("deadline_at") else None
            if prev_max is not None and new_max_dt is not None:
                effective_max = min(prev_max, new_max_dt)
            else:
                effective_max = prev_max or new_max_dt

            actively_exploited = bool(prev.get("actively_exploited")) or bool(target["actively_exploited"])
            prev_det = _parse_utc_timestamp(str(prev["detection_timestamp"]))
            effective_det = min(prev_det, det_dt)
        else:
            effective_clock = clock_start_dt
            effective_aim = new_aim_dt
            effective_max = new_max_dt
            actively_exploited = bool(target["actively_exploited"])
            effective_det = det_dt

        pending[key] = {
            "id": cve_id,
            "package": package,
            "severity": target["severity"],
            "actively_exploited": actively_exploited,
            "policy": target["policy"],
            "detection_timestamp": _format_utc(effective_det),
            "fix_available_timestamp": _format_utc(fix_dt) if fix_dt is not None else None,
            "clock_start_at": _format_utc(effective_clock) if effective_clock is not None else None,
            "aim_deadline_at": _format_utc(effective_aim) if effective_aim is not None else None,
            "deadline_at": _format_utc(effective_max) if effective_max is not None else None,
            "deadline_missed": bool(effective_max is not None and now_dt > effective_max),
        }

    # Automatic batching: collect all findings with verified fixes available.
    fix_ready = [entry for entry in pending.values() if entry.get("fix_available_timestamp") is not None]
    deadlines = [
        _parse_utc_timestamp(str(entry["deadline_at"]))
        for entry in fix_ready
        if entry.get("deadline_at") is not None
    ]
    earliest_deadline = min(deadlines) if deadlines else None
    has_security_release_trigger = bool(deadlines)
    batched_ids = sorted(entry["id"] for entry in fix_ready) if has_security_release_trigger else []
    deferred_low_ids = (
        sorted(entry["id"] for entry in fix_ready if entry["severity"] == "LOW" and not entry["actively_exploited"])
        if not has_security_release_trigger
        else []
    )
    archs[arch] = {
        "updated_at": _format_utc(now_dt),
        "pending": pending,
        "release_required": has_security_release_trigger,
        "batch_deadline_at": _format_utc(earliest_deadline) if earliest_deadline is not None else None,
        "batch_deadline_missed": bool(earliest_deadline is not None and now_dt > earliest_deadline),
        "batched_cve_ids": batched_ids,
        "deferred_to_next_regular_release": deferred_low_ids,
        "guarantee_claimed": False,
    }
    state.setdefault("state_revision", 0)
    state.setdefault("prepared_batches", [])
    state.setdefault("active_preparation_issue", None)
    return state


STATE_BEGIN_MARKER = "<!-- osw-security-state:BEGIN -->"
STATE_END_MARKER = "<!-- osw-security-state:END -->"


def _min_iso_ts(a: str | None, b: str | None) -> str | None:
    if a and b:
        return _format_utc(min(_parse_utc_timestamp(a), _parse_utc_timestamp(b)))
    return a or b


def merge_security_states(
    base_state: dict[str, object] | None,
    incoming_state: dict[str, object],
) -> dict[str, object]:
    """Monotonically merge two security states so concurrent runs never reset deadlines or duplicate batches."""
    if not isinstance(base_state, dict):
        merged = json.loads(json.dumps(incoming_state))
        merged["state_revision"] = int(merged.get("state_revision") or 0) + 1
        merged.setdefault("prepared_batches", [])
        merged.setdefault("active_preparation_issue", None)
        return merged

    merged: dict[str, object] = {
        "schema_version": 1,
        "state_revision": max(int(base_state.get("state_revision") or 0), int(incoming_state.get("state_revision") or 0)) + 1,
        "prepared_batches": sorted(
            set(str(x) for x in (base_state.get("prepared_batches") or []))
            | set(str(x) for x in (incoming_state.get("prepared_batches") or []))
        ),
        "active_preparation_issue": incoming_state.get("active_preparation_issue") or base_state.get("active_preparation_issue"),
        "architectures": {},
    }
    base_archs = base_state.get("architectures") or {}
    inc_archs = incoming_state.get("architectures") or {}
    assert isinstance(base_archs, dict) and isinstance(inc_archs, dict)

    for arch in ("amd64", "arm64"):
        b_arch = base_archs.get(arch) or {}
        i_arch = inc_archs.get(arch) or {}
        b_pending = dict(b_arch.get("pending") or {})
        i_pending = dict(i_arch.get("pending") or {})
        combined: dict[str, dict[str, object]] = {}
        for key in sorted(set(b_pending) | set(i_pending)):
            if key in b_pending and key in i_pending:
                bp, ip = b_pending[key], i_pending[key]
                combined[key] = {
                    **ip,
                    "actively_exploited": bool(bp.get("actively_exploited")) or bool(ip.get("actively_exploited")),
                    "detection_timestamp": _min_iso_ts(bp.get("detection_timestamp"), ip.get("detection_timestamp")),
                    "fix_available_timestamp": _min_iso_ts(bp.get("fix_available_timestamp"), ip.get("fix_available_timestamp")),
                    "clock_start_at": _min_iso_ts(bp.get("clock_start_at"), ip.get("clock_start_at")),
                    "aim_deadline_at": _min_iso_ts(bp.get("aim_deadline_at"), ip.get("aim_deadline_at")),
                    "deadline_at": _min_iso_ts(bp.get("deadline_at"), ip.get("deadline_at")),
                    "deadline_missed": bool(bp.get("deadline_missed")) or bool(ip.get("deadline_missed")),
                }
            else:
                combined[key] = dict(b_pending.get(key) or i_pending[key])
        fix_ready = [e for e in combined.values() if e.get("fix_available_timestamp") is not None]
        deadlines = [_parse_utc_timestamp(str(e["deadline_at"])) for e in fix_ready if e.get("deadline_at")]
        earliest = min(deadlines) if deadlines else None
        merged["architectures"][arch] = {
            "updated_at": i_arch.get("updated_at") or b_arch.get("updated_at"),
            "pending": combined,
            "release_required": bool(deadlines),
            "batch_deadline_at": _format_utc(earliest) if earliest else None,
            "batch_deadline_missed": bool(b_arch.get("batch_deadline_missed")) or bool(i_arch.get("batch_deadline_missed")),
            "batched_cve_ids": sorted(e["id"] for e in fix_ready) if deadlines else [],
            "deferred_to_next_regular_release": (
                sorted(e["id"] for e in fix_ready if e.get("severity") == "LOW" and not e.get("actively_exploited"))
                if not deadlines else []
            ),
            "guarantee_claimed": False,
        }
    return merged


def serialize_state_issue_body(state: dict[str, object]) -> str:
    """Render durable machine-readable JSON state block for the GitHub tracking issue."""
    payload = json.dumps(state, indent=2, sort_keys=True)
    return (
        "Authoritative durable CVE deadline and security release preparation state.\n"
        "Managed automatically by `scripts/security_release_train.py`. Do not delete or edit manually.\n\n"
        f"{STATE_BEGIN_MARKER}\n```json\n{payload}\n```\n{STATE_END_MARKER}\n"
    )


def parse_state_issue_body(body: str) -> dict[str, object]:
    """Parse durable state JSON from a GitHub tracking issue body; fail closed on corruption."""
    if STATE_BEGIN_MARKER not in body or STATE_END_MARKER not in body:
        raise RuntimeSecurityError("Durable security state issue is missing state markers; refusing to reset deadlines")
    inner = body.split(STATE_BEGIN_MARKER, 1)[1].split(STATE_END_MARKER, 1)[0].strip()
    inner = re.sub(r"^```(?:json)?\s*|\s*```$", "", inner, flags=re.DOTALL).strip()
    try:
        parsed = json.loads(inner)
    except ValueError as exc:
        raise RuntimeSecurityError(f"Corrupted durable security state JSON: {exc}") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("architectures"), dict):
        raise RuntimeSecurityError("Invalid durable security state schema; refusing to reset deadlines")
    return parsed


def _github_api_request(
    method: str,
    path: str,
    *,
    token: str,
    payload: dict[str, object] | None = None,
) -> object:
    if not path.startswith("/repos/"):
        raise RuntimeSecurityError(f"Disallowed GitHub API path: {path!r}")
    conn = HTTPSConnection("api.github.com", timeout=20)
    try:
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "OpenSigWeave-security-release-train/1",
        }
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(2_000_000)
        if resp.status not in (200, 201):
            raise RuntimeSecurityError(f"GitHub API {method} {path} returned HTTP {resp.status}")
        return json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def reconcile_security_preparation(
    state: dict[str, object],
    *,
    release_plan: dict[str, object],
    repo: str,
    token: str | None = None,
    github_request=_github_api_request,
) -> dict[str, object]:
    """Automatically trigger or update a deduplicated security release preparation issue when required.

    Preserves branch protection and human approvals: creates/updates a tracked preparation
    issue with per-architecture plan, persistent deadlines, and cherry-pick/trailer instructions
    without pushing to main/beta or publishing images automatically.
    """
    archs = state.get("architectures") or {}
    assert isinstance(archs, dict)
    prep_required = any(bool((archs.get(a) or {}).get("release_required")) for a in ("amd64", "arm64"))
    if not prep_required:
        return {"action": "noop", "preparation_required": False, "issue_number": state.get("active_preparation_issue")}

    batch_items: list[str] = []
    deadlines: list[str] = []
    for arch in ("amd64", "arm64"):
        a_state = archs.get(arch) or {}
        if a_state.get("release_required"):
            for cve in a_state.get("batched_cve_ids") or []:
                batch_items.append(f"{arch}:{cve}")
            if a_state.get("batch_deadline_at"):
                deadlines.append(str(a_state["batch_deadline_at"]))
    mode = str(release_plan.get("mode") or "none")
    batch_key = f"{mode}|" + ",".join(sorted(batch_items))
    earliest_deadline = min(deadlines) if deadlines else "unresolved"

    prep_body = (
        f"## Automated Security Release Preparation (`{mode}`)\n\n"
        f"- **Earliest persistent deadline (UTC):** `{earliest_deadline}`\n"
        f"- **Batch key:** `{batch_key}`\n"
        f"- **Architectures to rebuild:** `{release_plan.get('architectures_to_rebuild')}`\n"
        f"- **Architectures to retain unchanged:** `{release_plan.get('architectures_to_retain')}`\n"
        f"- **Batched findings:** `{', '.join(sorted(batch_items))}`\n\n"
        "### Maintainer Action Required (Preserving Branch Protection & `ghcr-release` Approval)\n"
        "1. Review and cherry-pick verified fix commits from `dev` onto `security/YYYY.MM[.N]-secX`.\n"
        "2. For asymmetric fixes, include `Security-Retain-Arch: <arch>=<prev-tag>@<sha256:...>` in the commit trailer.\n"
        "3. Open a PR to `main`, obtain required review, tag `YYYY.MM[.N]-secX`, and approve `ghcr-release`.\n"
    )
    prepared_batches = list(state.get("prepared_batches") or [])
    active_issue = state.get("active_preparation_issue")

    if batch_key in prepared_batches and active_issue:
        return {
            "action": "deduplicated_existing",
            "preparation_required": True,
            "batch_key": batch_key,
            "issue_number": active_issue,
        }

    if not token:
        return {
            "action": "dry_run_preparation_ready",
            "preparation_required": True,
            "batch_key": batch_key,
            "issue_number": active_issue,
            "body": prep_body,
        }

    if active_issue:
        github_request(
            "PATCH",
            f"/repos/{repo}/issues/{active_issue}",
            token=token,
            payload={"body": prep_body},
        )
        if batch_key not in prepared_batches:
            prepared_batches.append(batch_key)
        state["prepared_batches"] = sorted(set(prepared_batches))
        return {
            "action": "updated_preparation_issue",
            "preparation_required": True,
            "batch_key": batch_key,
            "issue_number": active_issue,
        }

    created = github_request(
        "POST",
        f"/repos/{repo}/issues",
        token=token,
        payload={
            "title": f"security-release-prep: {mode} ({earliest_deadline})",
            "body": prep_body,
            "labels": ["security-release-prep"],
        },
    )
    assert isinstance(created, dict)
    issue_num = created.get("number")
    state["active_preparation_issue"] = issue_num
    if batch_key not in prepared_batches:
        prepared_batches.append(batch_key)
    state["prepared_batches"] = sorted(set(prepared_batches))
    return {
        "action": "created_preparation_issue",
        "preparation_required": True,
        "batch_key": batch_key,
        "issue_number": issue_num,
    }


def classify_update_determinism(
    *,
    findings: list[dict[str, object]],
    pinned_base_digest: str,
    upstream_base_digest: str | None,
    retained_base_digests: set[str] | frozenset[str] | None = None,
) -> dict[str, object]:
    """Separate deterministic base-image/dependency updates from non-deterministic application CVEs."""
    deterministic_base = bool(
        upstream_base_digest
        and DIGEST_RE.fullmatch(upstream_base_digest)
        and upstream_base_digest != pinned_base_digest
    )
    mirror_digest_approved = bool(
        upstream_base_digest
        and retained_base_digests is not None
        and upstream_base_digest in retained_base_digests
    )
    manual_app_findings: list[dict[str, object]] = []
    deterministic_findings: list[dict[str, object]] = []
    for item in findings:
        kind = str(item.get("kind") or "os_package").strip().lower()
        if kind in {"application", "app_code", "custom_code"}:
            manual_app_findings.append(item)
        else:
            deterministic_findings.append(item)
    return {
        "deterministic_base_image_update": deterministic_base,
        "deterministic_findings": deterministic_findings,
        "manual_review_findings": manual_app_findings,
        "requires_manual_review": bool(manual_app_findings),
        "mirror_digest_approved": mirror_digest_approved,
        "auto_pr_eligible": deterministic_base and mirror_digest_approved and not manual_app_findings,
    }


def prepare_deterministic_security_pr(
    state: dict[str, object],
    *,
    repo: str,
    token: str,
    base_branch: str,
    base_version: str,
    pinned_base_digest: str,
    upstream_base_digest: str,
    release_plan: dict[str, object],
    detection_timestamp: str,
    upstream_fix_timestamp: str,
    batch_key: str,
    dev_source_sha: str | None = None,
    retain_arch_trailer: str | None = None,
    github_request=_github_api_request,
) -> dict[str, object]:
    """Create a deduplicated security branch and PR for deterministic upstream base-image updates.

    Automatically initiates required CI checks via the PR (when called with a GitHub App
    installation token) while preserving mandatory human approvals and protected-branch rules.
    When targeting ``main``, requires ``dev_source_sha`` and emits the
    ``(cherry picked from commit <dev_source_sha>)`` trailer required by ``verify_promotion.py``.
    """
    if not DIGEST_RE.fullmatch(upstream_base_digest):
        raise RuntimeSecurityError(f"Invalid upstream base digest for auto-PR: {upstream_base_digest!r}")
    approved_lock = load_tumbleweed_mirror_lock(TUMBLEWEED_MIRROR_LOCK)
    if (
        upstream_base_digest != approved_lock["current_digest"]
        or pinned_base_digest != approved_lock["current_digest"]
    ):
        raise RuntimeSecurityError(
            "Upstream digest is not the approved retained mirror pin; verify and attest the immutable mirror copy, "
            "then update the reviewed Dockerfile and mirror lock together"
        )
    if base_branch == "main":
        if not dev_source_sha or not SHA40_RE.fullmatch(dev_source_sha):
            raise RuntimeSecurityError(
                "Security PR targeting main requires a verified 40-char dev_source_sha for cherry-pick provenance"
            )
    prepared_prs = dict(state.get("prepared_prs") or {})
    if batch_key in prepared_prs:
        return {
            "action": "deduplicated_existing_pr",
            "batch_key": batch_key,
            **prepared_prs[batch_key],
        }

    # Compute next numeric security counter bound to base_version (never reset on month change).
    existing_refs = github_request(
        "GET",
        f"/repos/{repo}/git/matching-refs/heads/security/{base_version}-sec",
        token=token,
    )
    max_sec = 0
    if isinstance(existing_refs, list):
        for ref_obj in existing_refs:
            ref_name = str((ref_obj or {}).get("ref") or "")
            m = re.search(rf"/security/{re.escape(base_version)}-sec([1-9][0-9]*)$", ref_name)
            if m:
                max_sec = max(max_sec, int(m.group(1)))
    branch_name = f"security/{base_version}-sec{max_sec + 1}"

    # Check if an open PR already exists for this batch_key to prevent duplicates across races.
    open_prs = github_request("GET", f"/repos/{repo}/pulls?state=open&base={base_branch}&per_page=30", token=token)
    if isinstance(open_prs, list):
        for pr in open_prs:
            if isinstance(pr, dict) and batch_key in str(pr.get("body") or ""):
                record = {"branch": (pr.get("head") or {}).get("ref"), "pr_number": pr.get("number")}
                prepared_prs[batch_key] = record
                state["prepared_prs"] = prepared_prs
                return {"action": "deduplicated_existing_pr", "batch_key": batch_key, **record}

    base_ref = github_request("GET", f"/repos/{repo}/git/ref/heads/{base_branch}", token=token)
    assert isinstance(base_ref, dict)
    base_sha = str((base_ref.get("object") or {}).get("sha") or "")
    if not SHA40_RE.fullmatch(base_sha):
        raise RuntimeSecurityError(f"Invalid base branch SHA for {base_branch}: {base_sha!r}")

    # Create dedicated security branch.
    github_request(
        "POST",
        f"/repos/{repo}/git/refs",
        token=token,
        payload={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
    )

    # Fetch and deterministically update Dockerfile pinned digest.
    import base64
    df_meta = github_request("GET", f"/repos/{repo}/contents/Dockerfile?ref={branch_name}", token=token)
    assert isinstance(df_meta, dict)
    df_sha = str(df_meta.get("sha") or "")
    df_text = base64.b64decode(str(df_meta.get("content") or "")).decode("utf-8")
    updated_df = df_text.replace(pinned_base_digest, upstream_base_digest)
    verify_dockerfile_pin_and_mirror_policy(updated_df)

    trailers = [
        f"Security-Detection-Timestamp: {detection_timestamp}",
        f"Upstream-Fix-Timestamp: {upstream_fix_timestamp}",
    ]
    if retain_arch_trailer:
        trailers.append(f"Security-Retain-Arch: {retain_arch_trailer}")
    if dev_source_sha:
        trailers.append(f"(cherry picked from commit {dev_source_sha})")
    commit_msg = (
        f"fix(security): update pinned Tumbleweed base digest ({branch_name})\n\n"
        + "\n".join(trailers)
    )
    github_request(
        "PUT",
        f"/repos/{repo}/contents/Dockerfile",
        token=token,
        payload={
            "message": commit_msg,
            "content": base64.b64encode(updated_df.encode("utf-8")).decode("ascii"),
            "sha": df_sha,
            "branch": branch_name,
        },
    )

    pr_body = (
        f"## Automated Security Release Preparation PR (`{branch_name}`)\n\n"
        f"- **Batch key:** `{batch_key}`\n"
        f"- **Release mode:** `{release_plan.get('mode')}`\n"
        f"- **Pinned base digest:** `{pinned_base_digest}` -> `{upstream_base_digest}`\n"
        f"- **Architectures to rebuild:** `{release_plan.get('architectures_to_rebuild')}`\n"
        f"- **Architectures to retain unchanged:** `{release_plan.get('architectures_to_retain')}`\n"
        f"- **Detection UTC:** `{detection_timestamp}` | **Upstream fix UTC:** `{upstream_fix_timestamp}`\n\n"
        "Required CI checks start automatically on this PR. Human maintainer review and approval "
        "remain mandatory; branch protection and `ghcr-release` gates are never bypassed.\n"
    )
    pr = github_request(
        "POST",
        f"/repos/{repo}/pulls",
        token=token,
        payload={
            "title": f"fix(security): {branch_name} upstream Tumbleweed base digest update",
            "head": branch_name,
            "base": base_branch,
            "body": pr_body,
        },
    )
    assert isinstance(pr, dict)
    record = {"branch": branch_name, "pr_number": pr.get("number")}
    prepared_prs[batch_key] = record
    state["prepared_prs"] = prepared_prs
    return {"action": "created_security_pr", "batch_key": batch_key, **record}


def sync_durable_github_state(
    *,
    repo: str,
    token: str,
    incoming_state: dict[str, object],
    release_plan: dict[str, object],
    max_retries: int = 4,
    github_request=_github_api_request,
) -> tuple[dict[str, object], dict[str, object]]:
    """Load, monotonically merge, reconcile preparation, and persist durable state with OCC retries.

    After writing the state issue, re-reads it to verify the persisted state_revision matches
    the written revision. If a concurrent workflow execution overwrote the issue in between,
    re-merges monotonically and retries (up to max_retries), failing closed if exhausted.
    """
    for _attempt in range(max_retries):
        issues = github_request(
            "GET",
            f"/repos/{repo}/issues?state=open&labels=security-release-state&per_page=5",
            token=token,
        )
        assert isinstance(issues, list)
        state_issue = issues[0] if issues else None
        base_state = parse_state_issue_body(str(state_issue.get("body") or "")) if state_issue else None
        merged = merge_security_states(base_state, incoming_state)
        expected_rev = int(merged["state_revision"])
        prep_result = reconcile_security_preparation(
            merged,
            release_plan=release_plan,
            repo=repo,
            token=token,
            github_request=github_request,
        )
        body = serialize_state_issue_body(merged)
        if state_issue:
            issue_num = state_issue["number"]
            github_request(
                "PATCH",
                f"/repos/{repo}/issues/{issue_num}",
                token=token,
                payload={"body": body},
            )
            # Read-after-write verification for optimistic concurrency control.
            verified_issue = github_request(
                "GET",
                f"/repos/{repo}/issues/{issue_num}",
                token=token,
            )
            assert isinstance(verified_issue, dict)
            verified_state = parse_state_issue_body(str(verified_issue.get("body") or ""))
            if int(verified_state.get("state_revision") or 0) == expected_rev:
                return merged, prep_result
            # Concurrent write detected: fold verified_state into incoming_state and retry.
            incoming_state = merge_security_states(verified_state, merged)
        else:
            github_request(
                "POST",
                f"/repos/{repo}/issues",
                token=token,
                payload={
                    "title": "Security Release Train — Durable CVE Deadline State",
                    "body": body,
                    "labels": ["security-release-state"],
                },
            )
            return merged, prep_result
    raise RuntimeSecurityError("Durable security state OCC retry limit exceeded due to concurrent writes")


def assess_two_hour_target(
    *,
    version: str,
    revision: str,
    detection_timestamp: str,
    upstream_fix_timestamp: str,
    ci_start_timestamp: str,
    ci_end_timestamp: str,
    publish_timestamp: str,
    verified_packages: dict[str, dict[str, str]],
    digests: dict[str, str],
    blockers: list[dict[str, str]] | None = None,
    is_rehearsal: bool = False,
) -> dict[str, object]:
    """Assess two-hour security release lead time without masking external blockers."""
    if not SHA40_RE.fullmatch(revision):
        raise ValueError("Invalid revision SHA for release SLA record")
    if not isinstance(verified_packages, dict) or not verified_packages.get("amd64") or not verified_packages.get("arm64"):
        raise ValueError("Per-architecture verified_packages (amd64 and arm64) are required")
    for key in ("index", "amd64", "arm64"):
        if not DIGEST_RE.fullmatch(str((digests or {}).get(key) or "")):
            raise ValueError(f"Missing or invalid {key} registry digest")

    detected_dt = _parse_utc_timestamp(detection_timestamp)
    ci_start_dt = _parse_utc_timestamp(ci_start_timestamp)
    ci_end_dt = _parse_utc_timestamp(ci_end_timestamp)
    publish_dt = _parse_utc_timestamp(publish_timestamp)
    if not (ci_start_dt <= ci_end_dt <= publish_dt):
        raise ValueError("CI and publish timestamps must satisfy ci_start <= ci_end <= publish")
    if detected_dt > publish_dt:
        raise ValueError("Detection timestamp cannot follow publish timestamp")

    normalized_blockers: list[dict[str, str]] = []
    for entry in blockers or []:
        if not isinstance(entry, dict):
            raise ValueError("Invalid blocker entry")
        b_id = str(entry.get("id") or "").strip()
        b_owner = str(entry.get("owner") or "").strip()
        b_desc = str(entry.get("description") or "").strip()
        if not b_id or not b_owner or not b_desc:
            raise ValueError("Every blocker must declare id, owner, and description")
        normalized_blockers.append({"id": b_id, "owner": b_owner, "description": b_desc})

    ci_duration_seconds = int((ci_end_dt - ci_start_dt).total_seconds())
    if upstream_fix_timestamp == "unresolved":
        if not normalized_blockers:
            raise ValueError("Unresolved external dependencies require at least one documented blocker with owner")
        return {
            "schema_version": 1,
            "version": version,
            "revision": revision,
            "is_rehearsal": bool(is_rehearsal),
            "detection_timestamp": _format_utc(detected_dt),
            "upstream_fix_timestamp": "unresolved",
            "ci_start_timestamp": _format_utc(ci_start_dt),
            "ci_end_timestamp": _format_utc(ci_end_dt),
            "publish_timestamp": _format_utc(publish_dt),
            "ci_duration_seconds": ci_duration_seconds,
            "lead_time_seconds": None,
            "target_seconds": MAX_TWO_HOUR_SECONDS,
            "meets_two_hour_target": False,
            "status": "blocked_external_dependency",
            "guarantee_claimed": False,
            "verified_packages": verified_packages,
            "digests": digests,
            "blockers": normalized_blockers,
        }

    upstream_dt = _parse_utc_timestamp(upstream_fix_timestamp)
    if upstream_dt > publish_dt:
        raise ValueError("Upstream fix timestamp cannot follow publish timestamp")
    clock_start = max(detected_dt, upstream_dt)
    lead_time_seconds = int((publish_dt - clock_start).total_seconds())
    meets_target = lead_time_seconds <= MAX_TWO_HOUR_SECONDS
    if not meets_target and not normalized_blockers:
        raise ValueError("Lead time exceeded 7200s; document blocker(s) with owners")

    status = (
        ("met_in_rehearsal" if is_rehearsal else "met_in_release")
        if meets_target
        else "exceeded_two_hour_target"
    )
    return {
        "schema_version": 1,
        "version": version,
        "revision": revision,
        "is_rehearsal": bool(is_rehearsal),
        "detection_timestamp": _format_utc(detected_dt),
        "upstream_fix_timestamp": _format_utc(upstream_dt),
        "ci_start_timestamp": _format_utc(ci_start_dt),
        "ci_end_timestamp": _format_utc(ci_end_dt),
        "publish_timestamp": _format_utc(publish_dt),
        "ci_duration_seconds": ci_duration_seconds,
        "lead_time_seconds": lead_time_seconds,
        "target_seconds": MAX_TWO_HOUR_SECONDS,
        "meets_two_hour_target": meets_target,
        "status": status,
        "guarantee_claimed": False,
        "verified_packages": verified_packages,
        "digests": digests,
        "blockers": normalized_blockers,
    }


def _env_keys(text: str) -> set[str]:
    return set(re.findall(r"(?m)^([A-Z][A-Z0-9_]+)=", text))


def verify_rollback_compatibility(
    repo_dir: Path,
    *,
    base_ref: str,
    target_ref: str,
    archive_path: Path | None = None,
    identity_path: Path | None = None,
    target_supports_pq: bool = True,
) -> dict[str, object]:
    """Ensure security releases preserve schema, config, and age rollback compatibility."""
    base_sha = _run_git(repo_dir, "rev-parse", "--verify", f"{base_ref}^{{commit}}")
    target_sha = _run_git(repo_dir, "rev-parse", "--verify", f"{target_ref}^{{commit}}")
    schema_diff = [
        line
        for line in _run_git(
            repo_dir, "diff", "--name-only", f"{base_sha}..{target_sha}", "--", "migrations/", "alembic.ini", "deploy/alembic.ini"
        ).splitlines()
        if line.strip()
    ]
    if schema_diff:
        raise RuntimeError(f"Security release cannot alter schema migrations: {schema_diff}")

    def revision_env(revision):
        paths = _run_git(repo_dir, "ls-tree", "--name-only", "-r", revision,
                         "--", ".env.example", "deploy/.env.example").splitlines()
        if len(paths) != 1:
            raise RuntimeError("Missing or ambiguous environment example")
        return _env_keys(_run_git(repo_dir, "show", f"{revision}:{paths[0]}"))

    base_env = revision_env(base_sha)
    target_env = revision_env(target_sha)
    removed_keys = sorted(base_env - target_env)
    if removed_keys:
        raise RuntimeError(f"Security release removed configuration keys required for rollback: {removed_keys}")

    age_result: dict[str, object] | None = None
    if archive_path is not None or identity_path is not None:
        age_result = verify_rollback_age_compatibility(
            archive_path=archive_path,
            identity_path=identity_path,
            target_supports_pq=target_supports_pq,
        )

    return {
        "compatible": True,
        "base_sha": base_sha,
        "target_sha": target_sha,
        "schema_unchanged": True,
        "config_compatible": True,
        "age_compatibility": age_result,
    }


def _write_json(path: Path | None, payload: dict[str, object]) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _append_summary(path: Path | None, lines: list[str]) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write("\n".join(lines) + "\n")


def _parse_blocker_arg(raw: str) -> dict[str, str]:
    parts = raw.split("|", 2)
    if len(parts) != 3:
        raise ValueError("Blocker must follow 'id|owner|description'")
    return {"id": parts[0].strip(), "owner": parts[1].strip(), "description": parts[2].strip()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_mon = subparsers.add_parser("monitor", help="Monitor Tumbleweed digest drift and RPM security state")
    p_mon.add_argument("--dockerfile", type=Path, default=ROOT / "Dockerfile")
    p_mon.add_argument("--amd64-evidence", type=Path, required=True)
    p_mon.add_argument("--arm64-evidence", type=Path, required=True)
    p_mon.add_argument("--detection-timestamp")
    p_mon.add_argument("--upstream-digest")
    p_mon.add_argument("--check-upstream", action="store_true")
    p_mon.add_argument("--require-upstream", action="store_true")
    p_mon.add_argument("--state-file", type=Path, help="Local pending CVE deadline state JSON file")
    p_mon.add_argument("--github-state-repo", help="GitHub owner/repo for durable Issue-backed CVE deadline state and preparation trigger")
    p_mon.add_argument("--output", type=Path)
    p_mon.add_argument("--summary", type=Path)

    p_sla = subparsers.add_parser("lead-time", help="Record and evaluate 2-hour security release lead time")
    p_sla.add_argument("--version", required=True)
    p_sla.add_argument("--revision", required=True)
    p_sla.add_argument("--detection-timestamp", required=True)
    p_sla.add_argument("--upstream-fix-timestamp", required=True)
    p_sla.add_argument("--ci-start-timestamp", required=True)
    p_sla.add_argument("--ci-end-timestamp", required=True)
    p_sla.add_argument("--publish-timestamp")
    p_sla.add_argument("--index-digest", required=True)
    p_sla.add_argument("--amd64-digest", required=True)
    p_sla.add_argument("--arm64-digest", required=True)
    p_sla.add_argument("--amd64-rpm-inventory", type=Path)
    p_sla.add_argument("--arm64-rpm-inventory", type=Path)
    p_sla.add_argument("--verified-packages-json")
    p_sla.add_argument("--blocker", action="append", default=[])
    p_sla.add_argument("--rehearsal", action="store_true")
    p_sla.add_argument("--output", type=Path)
    p_sla.add_argument("--summary", type=Path)

    p_rb = subparsers.add_parser("rollback-check", help="Verify schema, config, and age rollback compatibility")
    p_rb.add_argument("--repo-dir", type=Path, default=ROOT)
    p_rb.add_argument("--base-ref", required=True)
    p_rb.add_argument("--target-ref", required=True)
    p_rb.add_argument("--archive-path", type=Path)
    p_rb.add_argument("--identity-path", type=Path)
    p_rb.add_argument("--target-lacks-pq", action="store_true")
    p_rb.add_argument("--output", type=Path)

    p_prop = subparsers.add_parser("verify-propagation", help="Verify security branch isolation and dev/beta propagation")
    p_prop.add_argument("--repo-dir", type=Path, default=ROOT)
    p_prop.add_argument("--main-ref", default="main")
    p_prop.add_argument("--security-ref", required=True)
    p_prop.add_argument("--dev-ref", default="dev")
    p_prop.add_argument("--beta-ref", default="beta")
    p_prop.add_argument("--require-beta", action="store_true",
                        help="Fail unless beta already contains every cherry-picked fix")
    p_prop.add_argument("--output", type=Path)

    p_plan = subparsers.add_parser("plan-release", help="Generate architecture-independent security release manifest and notes")
    p_plan.add_argument("--version", required=True)
    p_plan.add_argument("--revision", required=True)
    p_plan.add_argument("--previous-release-tag", required=True)
    p_plan.add_argument("--index-digest")
    p_plan.add_argument("--architectures-json", required=True)
    p_plan.add_argument("--output", type=Path)
    p_plan.add_argument("--summary", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "monitor":
            result = evaluate_upstream_watch(
                dockerfile_path=args.dockerfile,
                amd64_evidence=args.amd64_evidence,
                arm64_evidence=args.arm64_evidence,
                detection_timestamp=args.detection_timestamp,
                upstream_digest=args.upstream_digest,
                check_upstream=args.check_upstream,
                require_upstream=args.require_upstream,
            )
            if args.state_file is not None or args.github_state_repo:
                existing_state = (
                    json.loads(args.state_file.read_text(encoding="utf-8"))
                    if args.state_file is not None and args.state_file.is_file()
                    else None
                )
                state = existing_state
                for arch_name in ("amd64", "arm64"):
                    arch_findings = [
                        {
                            "id": item["id"],
                            "package": item["package"],
                            "severity": item["severity"],
                            "detection_timestamp": result["detection_timestamp"],
                            "fix_available_timestamp": (
                                result["detection_timestamp"]
                                if result["architecture_release_plan"]["per_architecture"][arch_name]["fix_available"]
                                else None
                            ),
                        }
                        for item in result["architectures"][arch_name]["high_critical_ids"]
                    ]
                    state = update_pending_security_state(
                        state,
                        arch=arch_name,
                        findings=arch_findings,
                        now_timestamp=str(result["detection_timestamp"]),
                    )
                prep_result: dict[str, object] | None = None
                if args.github_state_repo:
                    import os
                    gh_token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
                    if not gh_token:
                        raise RuntimeSecurityError("GH_TOKEN/GITHUB_TOKEN required for --github-state-repo")
                    state, prep_result = sync_durable_github_state(
                        repo=args.github_state_repo,
                        token=gh_token,
                        incoming_state=state,
                        release_plan=result["architecture_release_plan"],
                    )
                    result["preparation_action"] = prep_result
                if args.state_file is not None:
                    _write_json(args.state_file, state)
                result["pending_security_state"] = state
                result["preparation_required"] = any(
                    bool((state["architectures"].get(a) or {}).get("release_required"))
                    for a in ("amd64", "arm64")
                )
            _write_json(args.output, result)
            _append_summary(
                args.summary,
                [
                    "### Tumbleweed security watch",
                    f"- Detection timestamp (UTC): `{result['detection_timestamp']}`",
                    f"- Pinned base digest: `{result['pinned_base_digest']}`",
                    f"- Upstream base digest ({result['upstream_check_status']}): `{result['upstream_base_digest'] or 'unavailable'}`",
                    f"- Base digest drift detected: `{result['digest_drift_detected']}`",
                    f"- Architecture release mode: `{result['architecture_release_plan']['mode']}`",
                    f"- AMD64 packages: `{json.dumps(result['verified_packages']['amd64'], sort_keys=True)}`",
                    f"- ARM64 packages: `{json.dumps(result['verified_packages']['arm64'], sort_keys=True)}`",
                    f"- HIGH/CRITICAL findings: amd64={result['architectures']['amd64']['high_critical_findings']}, "
                    f"arm64={result['architectures']['arm64']['high_critical_findings']}",
                    f"- Action required: `{result['action_required']}` | Preparation required: `{result.get('preparation_required', False)}`",
                ],
            )
            if result["digest_drift_detected"]:
                print("::warning::Tumbleweed base image digest drift detected; review a security-only rebuild")
            for arch in ("amd64", "arm64"):
                count = result["architectures"][arch]["high_critical_findings"]
                if count:
                    print(f"::warning::{count} HIGH/CRITICAL finding(s) in {arch} image evidence")
        elif args.command == "lead-time":
            if args.verified_packages_json:
                verified_packages = json.loads(args.verified_packages_json)
            elif args.amd64_rpm_inventory and args.arm64_rpm_inventory:
                verified_packages = {
                    "amd64": extract_verified_packages(rpm_inventory(args.amd64_rpm_inventory.read_text(encoding="utf-8"))),
                    "arm64": extract_verified_packages(rpm_inventory(args.arm64_rpm_inventory.read_text(encoding="utf-8"))),
                }
            else:
                raise ValueError("Provide --verified-packages-json or both --amd64-rpm-inventory and --arm64-rpm-inventory")
            publish_ts = args.publish_timestamp or _format_utc(datetime.now(timezone.utc))
            result = assess_two_hour_target(
                version=args.version,
                revision=args.revision,
                detection_timestamp=args.detection_timestamp,
                upstream_fix_timestamp=args.upstream_fix_timestamp,
                ci_start_timestamp=args.ci_start_timestamp,
                ci_end_timestamp=args.ci_end_timestamp,
                publish_timestamp=publish_ts,
                verified_packages=verified_packages,
                digests={
                    "index": args.index_digest,
                    "amd64": args.amd64_digest,
                    "arm64": args.arm64_digest,
                },
                blockers=[_parse_blocker_arg(item) for item in args.blocker],
                is_rehearsal=args.rehearsal,
            )
            _write_json(args.output, result)
            blocker_lines = [
                f"- Blocker `{b['id']}` (owner: {b['owner']}): {b['description']}"
                for b in result["blockers"]
            ]
            _append_summary(
                args.summary,
                [
                    "### Security release lead-time & digest disclosure",
                    f"- Version: `{result['version']}` (rehearsal: `{result['is_rehearsal']}`) | Commit: `{result['revision']}`",
                    f"- Status: `{result['status']}` | Meets 2h target: `{result['meets_two_hour_target']}` | Unconditional SLA guarantee claimed: `{result['guarantee_claimed']}`",
                    f"- Detection UTC: `{result['detection_timestamp']}` | Upstream fix UTC: `{result['upstream_fix_timestamp']}`",
                    f"- CI window UTC: `{result['ci_start_timestamp']}` -> `{result['ci_end_timestamp']}` ({result['ci_duration_seconds']}s)",
                    f"- Publish UTC: `{result['publish_timestamp']}` | Lead time: `{result['lead_time_seconds']}`s (target <= {result['target_seconds']}s)",
                    f"- Index digest: `{result['digests']['index']}`",
                    f"- AMD64 digest: `{result['digests']['amd64']}` | Packages: `{json.dumps(result['verified_packages']['amd64'], sort_keys=True)}`",
                    f"- ARM64 digest: `{result['digests']['arm64']}` | Packages: `{json.dumps(result['verified_packages']['arm64'], sort_keys=True)}`",
                    *blocker_lines,
                ],
            )
        elif args.command == "rollback-check":
            result = verify_rollback_compatibility(
                args.repo_dir,
                base_ref=args.base_ref,
                target_ref=args.target_ref,
                archive_path=args.archive_path,
                identity_path=args.identity_path,
                target_supports_pq=not args.target_lacks_pq,
            )
            _write_json(args.output, result)
        elif args.command == "plan-release":
            result = plan_architecture_security_release(
                version=args.version,
                revision=args.revision,
                previous_release_tag=args.previous_release_tag,
                architectures=json.loads(args.architectures_json),
                index_digest=args.index_digest,
            )
            _write_json(args.output, result)
            _append_summary(args.summary, [str(result["release_notes"])])
        else:
            result = verify_local_git_propagation(
                args.repo_dir,
                main_ref=args.main_ref,
                security_ref=args.security_ref,
                dev_ref=args.dev_ref,
                beta_ref=args.beta_ref,
            )
            _write_json(args.output, result)
            if args.require_beta and not result["beta_contains_all"]:
                raise ValueError(
                    f"beta does not yet contain security fixes: {result['missing_in_beta']}"
                )
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, KeyError, OSError, RuntimeError, Exception) as exc:
        print(f"SECURITY RELEASE TRAIN BLOCKED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
