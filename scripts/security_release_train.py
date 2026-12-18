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

SECURITY_BRANCH_RE = re.compile(
    r"^security/(20\d\d\.(?:0[1-9]|1[0-2]))(?:-sec([1-9]\d*)|\.([1-9]\d*))$"
)
CHERRY_PICK_RE = re.compile(r"\(cherry picked from commit ([0-9a-f]{40})\)")
DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
ALLOWED_MIRROR_HOSTS = frozenset({"download.opensuse.org", "downloadcontent.opensuse.org"})
ALLOWED_REGISTRY_HOSTS = frozenset({"registry.opensuse.org", "auth.opensuse.org"})
FORBIDDEN_SECURITY_PATCH_FILES = frozenset({"alembic.ini"})
FORBIDDEN_SECURITY_PATCH_DIRS = ("migrations/", "experiments/")
FORBIDDEN_SECURITY_PATCH_PREFIXES = ("migrations/", "alembic.ini", "experiments/")
ALLOWED_SECURITY_PATCH_FILES = frozenset({
    "Dockerfile",
    "requirements.txt",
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
    """Require matching digest pins and signed official openSUSE mirrors only."""
    from_match = re.search(
        r"(?m)^FROM\s+registry\.opensuse\.org/opensuse/tumbleweed@(sha256:[0-9a-f]{64})\s+AS\s+osw-builder\b",
        dockerfile_text,
    )
    label_match = re.search(
        r'org\.opencontainers\.image\.base\.digest="(sha256:[0-9a-f]{64})"',
        dockerfile_text,
    )
    if not from_match or not label_match:
        raise RuntimeSecurityError("Dockerfile must digest-pin registry.opensuse.org/opensuse/tumbleweed and label it")
    from_digest = from_match.group(1)
    label_digest = label_match.group(1)
    if from_digest != label_digest:
        raise RuntimeSecurityError(
            f"Dockerfile base digest mismatch: FROM={from_digest} label={label_digest}"
        )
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
    return {"base_image": "registry.opensuse.org/opensuse/tumbleweed", "pinned_base_digest": from_digest}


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
            repo_dir, "diff", "--name-only", f"{base_sha}..{target_sha}", "--", "migrations/", "alembic.ini"
        ).splitlines()
        if line.strip()
    ]
    if schema_diff:
        raise RuntimeError(f"Security release cannot alter schema migrations: {schema_diff}")

    base_env = _env_keys(_run_git(repo_dir, "show", f"{base_sha}:.env.example"))
    target_env = _env_keys(_run_git(repo_dir, "show", f"{target_sha}:.env.example"))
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
            _write_json(args.output, result)
            _append_summary(
                args.summary,
                [
                    "### Tumbleweed security watch",
                    f"- Detection timestamp (UTC): `{result['detection_timestamp']}`",
                    f"- Pinned base digest: `{result['pinned_base_digest']}`",
                    f"- Upstream base digest ({result['upstream_check_status']}): `{result['upstream_base_digest'] or 'unavailable'}`",
                    f"- Base digest drift detected: `{result['digest_drift_detected']}`",
                    f"- AMD64 packages: `{json.dumps(result['verified_packages']['amd64'], sort_keys=True)}`",
                    f"- ARM64 packages: `{json.dumps(result['verified_packages']['arm64'], sort_keys=True)}`",
                    f"- HIGH/CRITICAL findings: amd64={result['architectures']['amd64']['high_critical_findings']}, "
                    f"arm64={result['architectures']['arm64']['high_critical_findings']}",
                    f"- Action required: `{result['action_required']}`",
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
