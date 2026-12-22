"""Regression & disposable Git rehearsal tests for the security-only release train (#82)."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.check_tumbleweed_security import RuntimeSecurityError
from scripts.security_release_train import (
    assess_two_hour_target,
    evaluate_upstream_watch,
    plan_architecture_security_release,
    validate_security_patch_paths,
    verify_dockerfile_pin_and_mirror_policy,
    verify_local_git_propagation,
    verify_rollback_compatibility,
)

ROOT = Path(__file__).resolve().parents[1]
PINNED_DIGEST = verify_dockerfile_pin_and_mirror_policy(
    (ROOT / "Dockerfile").read_text(encoding="utf-8")
)["pinned_base_digest"]


def _write_arch_evidence(
    folder: Path,
    *,
    krb5_version: str = "1.22.3-2.1",
    include_gpg: bool = True,
) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    trivy = {
        "Metadata": {"OS": {"Family": "opensuse-tumbleweed", "Name": "20261215"}},
        "Results": [
            {"Class": "os-pkgs", "Vulnerabilities": []},
            {"Class": "lang-pkgs", "Vulnerabilities": []},
        ],
    }
    packages = {
        "krb5": krb5_version,
        "age": "1.4.0-1.1",
        "python315": "3.15.3-1.1",
        "postgresql17": "17.12-1.3",
        "openssl": "3.5.0-1.1",
    }
    packages.update({f"lib-{i}": "1.0.0-1" for i in range(32)})
    rows = [f"{name}\t{ver}\tx86_64\t{name}.src.rpm" for name, ver in packages.items()]
    if include_gpg:
        rows.append("gpg-pubkey\t1.1-1\tnoarch\t(none)")
    sbom = {
        "bomFormat": "CycloneDX",
        "components": [{"name": name} for name in packages],
    }
    kdc_surface = {
        "checked_paths": [
            "/usr/sbin/krb5kdc",
            "/usr/lib/mit/krb5kdc",
            "/usr/local/sbin/krb5kdc",
        ],
        "server_binaries_found": [],
        "path_krb5kdc": None,
    }
    (folder / "trivy.json").write_text(json.dumps(trivy), encoding="utf-8")
    (folder / "rpm-packages.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    (folder / "sbom.cdx.json").write_text(json.dumps(sbom), encoding="utf-8")
    (folder / "kerberos-kdc-surface.json").write_text(json.dumps(kdc_surface), encoding="utf-8")


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    if completed.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {completed.stderr}\n{completed.stdout}")
    return completed.stdout.strip()


class SecurityReleaseTrainTests(unittest.TestCase):
    def test_validate_security_patch_paths_blocks_migrations_and_traversal(self):
        validate_security_patch_paths(["Dockerfile", "requirements.txt", "src/main_helper.py"])
        for bad in (
            [],
            ["migrations/versions/0020_bad.py"],
            ["alembic.ini"],
            ["deploy/alembic.ini"],
            ["experiments/runtime-os/Dockerfile"],
            ["../outside.py"],
            ["/etc/passwd"],
            ["random_root_file.txt"],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_security_patch_paths(bad)

    def test_real_dockerfile_passes_pin_and_mirror_policy(self):
        result = verify_dockerfile_pin_and_mirror_policy(
            (ROOT / "Dockerfile").read_text(encoding="utf-8")
        )
        self.assertEqual(result["base_image"], "registry.opensuse.org/opensuse/tumbleweed")
        self.assertTrue(result["pinned_base_digest"].startswith("sha256:"))

        good = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        with self.assertRaises(RuntimeSecurityError):
            verify_dockerfile_pin_and_mirror_policy(good + "\nRUN zypper --no-gpg-checks dup\n")
        with self.assertRaises(RuntimeSecurityError):
            verify_dockerfile_pin_and_mirror_policy(good + "\n# http://mirror.untrusted.example.test/repo\n")
        with self.assertRaises(RuntimeSecurityError):
            verify_dockerfile_pin_and_mirror_policy(
                good.replace(
                    'org.opencontainers.image.base.digest="' + result["pinned_base_digest"] + '"',
                    'org.opencontainers.image.base.digest="sha256:' + "0" * 64 + '"',
                )
            )

    def test_evaluate_upstream_watch_checks_drift_gpg_and_arch_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            amd64 = work / "amd64"
            arm64 = work / "arm64"
            _write_arch_evidence(amd64)
            _write_arch_evidence(arm64)
            dockerfile = ROOT / "Dockerfile"

            clean = evaluate_upstream_watch(
                dockerfile_path=dockerfile,
                amd64_evidence=amd64,
                arm64_evidence=arm64,
                detection_timestamp="2026-12-17T10:00:00Z",
                upstream_digest=PINNED_DIGEST,
            )
            self.assertFalse(clean["digest_drift_detected"])
            self.assertEqual(clean["mirror_image"], "ghcr.io/veiglbergtech/opensigweave-tumbleweed-base")
            self.assertEqual(clean["detection_timestamp"], "2026-12-17T10:00:00Z")
            self.assertEqual(clean["verified_packages"]["amd64"]["krb5"], "1.22.3-2.1")

            drifted = evaluate_upstream_watch(
                dockerfile_path=dockerfile,
                amd64_evidence=amd64,
                arm64_evidence=arm64,
                detection_timestamp="2026-12-17T10:00:00Z",
                upstream_digest="sha256:" + "1" * 64,
            )
            self.assertTrue(drifted["digest_drift_detected"])
            self.assertTrue(drifted["action_required"])

            _write_arch_evidence(arm64, include_gpg=False)
            with self.assertRaisesRegex(RuntimeSecurityError, "gpg-pubkey"):
                evaluate_upstream_watch(
                    dockerfile_path=dockerfile,
                    amd64_evidence=amd64,
                    arm64_evidence=arm64,
                    upstream_digest=PINNED_DIGEST,
                )

            _write_arch_evidence(arm64, krb5_version="1.22.4-1.1", include_gpg=True)
            asymmetric = evaluate_upstream_watch(
                dockerfile_path=dockerfile,
                amd64_evidence=amd64,
                arm64_evidence=arm64,
                upstream_digest=PINNED_DIGEST,
            )
            self.assertTrue(asymmetric["asymmetric_fix_availability"])
            self.assertEqual(asymmetric["architecture_release_plan"]["mode"], "arm64_only")
            self.assertEqual(asymmetric["architecture_release_plan"]["architectures_to_rebuild"], ["arm64"])
            self.assertEqual(asymmetric["architecture_release_plan"]["architectures_to_retain"], ["amd64"])
            self.assertTrue(asymmetric["action_required"])

    def test_exact_file_names_do_not_match_by_prefix(self):
        for bad in (["Dockerfile.bad"], ["main.py.bak"], ["requirements.txt.orig"], ["alembic.ini.bak"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_security_patch_paths(bad)
        validate_security_patch_paths(["compose.native-https.yaml", "core/adapter_manifest.py"])

    def test_watch_reports_cve_findings_instead_of_aborting(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            amd64 = work / "amd64"
            arm64 = work / "arm64"
            _write_arch_evidence(amd64)
            _write_arch_evidence(arm64)
            trivy_path = amd64 / "trivy.json"
            trivy = json.loads(trivy_path.read_text(encoding="utf-8"))
            trivy["Results"][0]["Vulnerabilities"] = [
                {"VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl", "Severity": "CRITICAL"},
                {"VulnerabilityID": "CVE-2026-0002", "PkgName": "zlib", "Severity": "LOW"},
            ]
            trivy_path.write_text(json.dumps(trivy), encoding="utf-8")
            report = evaluate_upstream_watch(
                dockerfile_path=ROOT / "Dockerfile",
                amd64_evidence=amd64,
                arm64_evidence=arm64,
                detection_timestamp="2026-12-17T10:00:00Z",
                upstream_digest=PINNED_DIGEST,
            )
            self.assertFalse(report["digest_drift_detected"])
            self.assertTrue(report["action_required"])
            self.assertEqual(report["architectures"]["amd64"]["high_critical_findings"], 1)
            self.assertEqual(
                report["architectures"]["amd64"]["high_critical_ids"],
                [{"id": "CVE-2026-0001", "package": "openssl", "severity": "CRITICAL"}],
            )
            self.assertEqual(report["architectures"]["arm64"]["high_critical_findings"], 0)
            from contextlib import redirect_stdout
            import io
            from scripts.security_release_train import main as train_main
            summary_path = work / "watch-summary.md"
            cli_out = io.StringIO()
            with redirect_stdout(cli_out):
                rc = train_main([
                    "monitor",
                    "--dockerfile", str(ROOT / "Dockerfile"),
                    "--amd64-evidence", str(amd64),
                    "--arm64-evidence", str(arm64),
                    "--upstream-digest", "sha256:" + "1" * 64,
                    "--summary", str(summary_path),
                ])
            self.assertEqual(rc, 0)
            self.assertIn("::warning::Tumbleweed base image digest drift detected", cli_out.getvalue())
            self.assertIn("::warning::1 HIGH/CRITICAL finding(s) in amd64 image evidence", cli_out.getvalue())
            self.assertIn("Action required: `True`", summary_path.read_text(encoding="utf-8"))
            # Structural evidence gaps still fail closed.
            trivy["Results"] = [{"Class": "os-pkgs"}]
            trivy_path.write_text(json.dumps(trivy), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeSecurityError, "coverage"):
                evaluate_upstream_watch(
                    dockerfile_path=ROOT / "Dockerfile",
                    amd64_evidence=amd64,
                    arm64_evidence=arm64,
                    upstream_digest=PINNED_DIGEST,
                )

    def test_registry_token_query_is_urlencoded_and_realm_query_rejected(self):
        from unittest.mock import patch
        import scripts.security_release_train as train

        calls = []

        class Response:
            def __init__(self, status, headers=None, body=b""):
                self.status = status
                self._headers = headers or {}
                self._body = body

            def read(self, _limit):
                return self._body

            def getheader(self, name):
                return self._headers.get(name)

        class Connection:
            def __init__(self, host, timeout):
                self.host = host

            def request(self, method, path, headers=None):
                calls.append((self.host, method, path, dict(headers or {})))

            def getresponse(self):
                host, method, path, headers = calls[-1]
                if host == "auth.opensuse.org":
                    return Response(200, body=b'{"token": "t"}')
                if "Authorization" in headers:
                    return Response(200, {"Docker-Content-Digest": PINNED_DIGEST})
                return Response(401, {"WWW-Authenticate": challenge})

            def close(self):
                pass

        challenge = ('Bearer realm="https://auth.opensuse.org/api/v2/token",'
                     'service="SUSE Linux Docker Registry",scope="repository:opensuse/tumbleweed:pull"')
        with patch.object(train, "HTTPSConnection", Connection):
            self.assertEqual(train._fetch_upstream_tumbleweed_digest(), PINNED_DIGEST)
        token_path = [c[2] for c in calls if c[0] == "auth.opensuse.org"][0]
        self.assertEqual(
            token_path,
            "/api/v2/token?service=SUSE+Linux+Docker+Registry&scope=repository%3Aopensuse%2Ftumbleweed%3Apull",
        )
        challenge = 'Bearer realm="https://auth.opensuse.org/token?x=1",service="s"'
        calls.clear()
        with patch.object(train, "HTTPSConnection", Connection), self.assertRaises(RuntimeError):
            train._fetch_upstream_tumbleweed_digest()
        with self.assertRaises(RuntimeError):
            train._parse_bearer_challenge('Bearer realm="https://evil.example.test/token"')

    def test_assess_two_hour_target_and_external_dependency_disclosure(self):
        pkgs = {
            "amd64": {"krb5": "1.22.4-1.1"},
            "arm64": {"krb5": "1.22.4-1.1"},
        }
        digests = {
            "index": "sha256:" + "a" * 64,
            "amd64": "sha256:" + "b" * 64,
            "arm64": "sha256:" + "c" * 64,
        }
        met = assess_two_hour_target(
            version="2026.11-sec1-rehearsal1",
            revision="d" * 40,
            detection_timestamp="2026-12-17T10:00:00Z",
            upstream_fix_timestamp="2026-12-17T10:05:00Z",
            ci_start_timestamp="2026-12-17T10:15:00Z",
            ci_end_timestamp="2026-12-17T10:45:00Z",
            publish_timestamp="2026-12-17T11:05:00Z",
            verified_packages=pkgs,
            digests=digests,
            is_rehearsal=True,
        )
        self.assertTrue(met["meets_two_hour_target"])
        self.assertEqual(met["status"], "met_in_rehearsal")
        self.assertEqual(met["lead_time_seconds"], 3600)
        self.assertFalse(met["guarantee_claimed"])

        unresolved = assess_two_hour_target(
            version="2026.11-sec1",
            revision="d" * 40,
            detection_timestamp="2026-12-17T10:00:00Z",
            upstream_fix_timestamp="unresolved",
            ci_start_timestamp="2026-12-17T10:15:00Z",
            ci_end_timestamp="2026-12-17T10:45:00Z",
            publish_timestamp="2026-12-17T11:05:00Z",
            verified_packages=pkgs,
            digests=digests,
            blockers=[{
                "id": "upstream-krb5",
                "owner": "Upstream openSUSE",
                "description": "Waiting for signed upstream RPM",
            }],
        )
        self.assertEqual(unresolved["status"], "blocked_external_dependency")
        self.assertFalse(unresolved["meets_two_hour_target"])
        self.assertFalse(unresolved["guarantee_claimed"])

        with self.assertRaisesRegex(ValueError, "blocker"):
            assess_two_hour_target(
                version="2026.11-sec1",
                revision="d" * 40,
                detection_timestamp="2026-12-17T10:00:00Z",
                upstream_fix_timestamp="2026-12-17T10:05:00Z",
                ci_start_timestamp="2026-12-17T10:15:00Z",
                ci_end_timestamp="2026-12-17T12:20:00Z",
                publish_timestamp="2026-12-17T12:30:00Z",
                verified_packages=pkgs,
                digests=digests,
            )

        exceeded = assess_two_hour_target(
            version="2026.11-sec1",
            revision="d" * 40,
            detection_timestamp="2026-12-17T10:00:00Z",
            upstream_fix_timestamp="2026-12-17T10:05:00Z",
            ci_start_timestamp="2026-12-17T10:15:00Z",
            ci_end_timestamp="2026-12-17T12:20:00Z",
            publish_timestamp="2026-12-17T12:30:00Z",
            verified_packages=pkgs,
            digests=digests,
            blockers=[{
                "id": "manual-approval",
                "owner": "Release Maintainer",
                "description": "Delayed ghcr-release environment approval",
            }],
        )
        self.assertFalse(exceeded["meets_two_hour_target"])
        self.assertEqual(exceeded["status"], "exceeded_two_hour_target")

    def test_disposable_git_rehearsal_propagation_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.email", "ci@example.test")
            _git(repo, "config", "user.name", "CI Bot")

            (repo / "Dockerfile").write_text("FROM tumbleweed\n", encoding="utf-8")
            (repo / "requirements.txt").write_text("urllib3==2.8.0\n", encoding="utf-8")
            (repo / ".env.example").write_text("SECRET_KEY=replace\nENGINE_API_KEY=replace\n", encoding="utf-8")
            (repo / "migrations").mkdir()
            (repo / "migrations" / "0001.py").write_text("# v1\n", encoding="utf-8")
            (repo / "alembic.ini").write_text("[alembic]\n", encoding="utf-8")
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("VERSION = '1.0'\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "chore: base 2026.11 release")
            _git(repo, "tag", "2026.11")

            # Unreleased beta feature on dev and beta.
            _git(repo, "checkout", "-b", "dev")
            (repo / "src" / "feature.py").write_text("BETA_FEATURE = True\n", encoding="utf-8")
            _git(repo, "add", "src/feature.py")
            _git(repo, "commit", "-m", "feat: unreleased beta feature")
            _git(repo, "branch", "beta", "dev")

            # CVE fix 1 on dev (beta still lacks it initially).
            (repo / "requirements.txt").write_text("urllib3==2.8.1\n", encoding="utf-8")
            _git(repo, "add", "requirements.txt")
            _git(repo, "commit", "-m", "fix(deps): patch CVE in urllib3")
            sec1_dev = _git(repo, "rev-parse", "HEAD")

            # Security branch off main cherry-picking ONLY sec1_dev.
            _git(repo, "checkout", "-b", "security/2026.11-sec1", "main")
            _git(repo, "cherry-pick", "-x", sec1_dev)
            self.assertFalse((repo / "src" / "feature.py").exists())

            before_beta_prop = verify_local_git_propagation(
                repo,
                main_ref="main",
                security_ref="security/2026.11-sec1",
                dev_ref="dev",
                beta_ref="beta",
            )
            self.assertTrue(before_beta_prop["dev_contains_all"])
            self.assertFalse(before_beta_prop["beta_contains_all"])

            # Propagate CVE fix 1 into beta via the only allowed path:
            # the verified dev -> beta fast-forward.
            _git(repo, "checkout", "beta")
            _git(repo, "merge", "--ff-only", "dev")
            after_beta_prop = verify_local_git_propagation(
                repo,
                main_ref="main",
                security_ref="security/2026.11-sec1",
                dev_ref="dev",
                beta_ref="beta",
            )
            self.assertTrue(after_beta_prop["beta_contains_all"])

            # Verify rollback compatibility (schema/config unchanged, classic age OK).
            classic_age = repo / "classic.age"
            classic_age.write_bytes(b"age-encryption.org/v1\n-> X25519 abc\n--- mac\npayload")
            rb = verify_rollback_compatibility(
                repo,
                base_ref="main",
                target_ref="security/2026.11-sec1",
                archive_path=classic_age,
                target_supports_pq=False,
            )
            self.assertTrue(rb["compatible"])

            # Simulate sec1 merged to main, then sec2 cherry-picked onto main cleanly.
            _git(repo, "checkout", "main")
            _git(repo, "merge", "--ff-only", "security/2026.11-sec1")
            _git(repo, "checkout", "dev")
            (repo / "Dockerfile").write_text("FROM tumbleweed-updated\n", encoding="utf-8")
            _git(repo, "add", "Dockerfile")
            _git(repo, "commit", "-m", "build(runtime): update pinned base digest for CVE")
            sec2_dev = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "security/2026.11-sec2", "main")
            _git(repo, "cherry-pick", "-x", sec2_dev)
            consecutive = verify_local_git_propagation(
                repo,
                main_ref="main",
                security_ref="security/2026.11-sec2",
                dev_ref="dev",
                beta_ref="beta",
            )
            self.assertTrue(consecutive["dev_contains_all"])
            self.assertFalse(consecutive["beta_contains_all"])

            from scripts.security_release_train import main as train_main
            from contextlib import redirect_stderr, redirect_stdout
            import io
            cli = ["verify-propagation", "--repo-dir", str(repo), "--security-ref", "security/2026.11-sec2"]
            with redirect_stdout(io.StringIO()):
                self.assertEqual(train_main(cli), 0)
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                self.assertEqual(train_main(cli + ["--require-beta"]), 1)
            self.assertIn("beta does not yet contain", err.getvalue())

            # Negative check: renaming a migration out of migrations/ is still detected.
            _git(repo, "checkout", "-b", "security/2026.11-sec5", "main")
            _git(repo, "mv", "migrations/0001.py", "src/moved.py")
            _git(repo, "commit", "-m", f"fix: rename\n\n(cherry picked from commit {sec2_dev})")
            with self.assertRaisesRegex(ValueError, "restricted path: migrations/0001.py"):
                verify_local_git_propagation(
                    repo,
                    main_ref="main",
                    security_ref="security/2026.11-sec5",
                    dev_ref="dev",
                    beta_ref="beta",
                )

            # Negative check: smuggled extra content in the same file is rejected.
            _git(repo, "checkout", "-b", "security/2026.11-sec5b", "main")
            (repo / "Dockerfile").write_text("FROM tumbleweed-updated\n# smuggled change\n", encoding="utf-8")
            _git(repo, "add", "Dockerfile")
            _git(repo, "commit", "-m", f"build(runtime): tampered cherry-pick\n\n(cherry picked from commit {sec2_dev})")
            with self.assertRaisesRegex(ValueError, "patch content differs"):
                verify_local_git_propagation(
                    repo,
                    main_ref="main",
                    security_ref="security/2026.11-sec5b",
                    dev_ref="dev",
                    beta_ref="beta",
                )

            # Confirm main has the security fix without the unrelated beta feature,
            # while dev and beta have both.
            self.assertEqual(_git(repo, "show", "main:requirements.txt"), "urllib3==2.8.1")
            self.assertEqual(_git(repo, "show", "beta:requirements.txt"), "urllib3==2.8.1")
            self.assertEqual(_git(repo, "show", "dev:requirements.txt"), "urllib3==2.8.1")
            self.assertEqual(_git(repo, "show", "dev:src/feature.py"), "BETA_FEATURE = True")
            self.assertEqual(_git(repo, "show", "beta:src/feature.py"), "BETA_FEATURE = True")
            with self.assertRaises(AssertionError):
                _git(repo, "show", "main:src/feature.py")

            # Negative check: identical +/- line applied to a different code location
            # in the same file must be rejected because surrounding context differs.
            _git(repo, "checkout", "main")
            (repo / "src" / "app.py").write_text(
                "def auth_gate():\n    allow = False\n    return allow\n\n\n"
                "def helper_flag():\n    allow = False\n    return allow\n",
                encoding="utf-8",
            )
            _git(repo, "add", "src/app.py")
            _git(repo, "commit", "-m", "chore: add two functions")
            _git(repo, "checkout", "dev")
            (repo / "src" / "app.py").write_text(
                "def auth_gate():\n    allow = False\n    return allow\n\n\n"
                "def helper_flag():\n    allow = True\n    return allow\n",
                encoding="utf-8",
            )
            _git(repo, "add", "src/app.py")
            _git(repo, "commit", "-m", "fix: enable helper_flag")
            helper_dev = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-b", "security/2026.11-sec5c", "main")
            (repo / "src" / "app.py").write_text(
                "def auth_gate():\n    allow = True\n    return allow\n\n\n"
                "def helper_flag():\n    allow = False\n    return allow\n",
                encoding="utf-8",
            )
            _git(repo, "add", "src/app.py")
            _git(repo, "commit", "-m", f"fix: wrong location\n\n(cherry picked from commit {helper_dev})")
            with self.assertRaisesRegex(ValueError, "patch content differs"):
                verify_local_git_propagation(
                    repo,
                    main_ref="main",
                    security_ref="security/2026.11-sec5c",
                    dev_ref="dev",
                    beta_ref="beta",
                )

            # Negative check 1: branching security directly from beta fails ancestry check.
            _git(repo, "checkout", "-b", "security/2026.11-sec3", "beta")
            with self.assertRaisesRegex(ValueError, "branch cleanly from main"):
                verify_local_git_propagation(
                    repo,
                    main_ref="main",
                    security_ref="security/2026.11-sec3",
                    dev_ref="dev",
                    beta_ref="beta",
                )

            # Negative check 2: merging beta into a branch from main fails beta isolation.
            _git(repo, "checkout", "-b", "security/2026.11-sec3b", "main")
            _git(repo, "merge", "--no-edit", "beta")
            with self.assertRaisesRegex(ValueError, "unapproved commits with beta"):
                verify_local_git_propagation(
                    repo,
                    main_ref="main",
                    security_ref="security/2026.11-sec3b",
                    dev_ref="dev",
                    beta_ref="beta",
                )

            # Negative check: schema migration in security patch fails rollback check.
            _git(repo, "checkout", "-b", "security/2026.11-sec4", "main")
            (repo / "migrations" / "0002.py").write_text("# schema\n", encoding="utf-8")
            _git(repo, "add", "migrations/0002.py")
            _git(repo, "commit", "-m", "bad migration")
            with self.assertRaisesRegex(RuntimeError, "schema migrations"):
                verify_rollback_compatibility(
                    repo,
                    base_ref="main",
                    target_ref="security/2026.11-sec4",
                )

            # Negative check: removing a .env.example key breaks rollback compatibility.
            _git(repo, "checkout", "-b", "security/2026.11-sec6", "main")
            (repo / ".env.example").write_text("SECRET_KEY=replace\n", encoding="utf-8")
            _git(repo, "add", ".env.example")
            _git(repo, "commit", "-m", "bad env removal")
            with self.assertRaisesRegex(RuntimeError, "removed configuration keys"):
                verify_rollback_compatibility(
                    repo,
                    base_ref="main",
                    target_ref="security/2026.11-sec6",
                )

    def test_security_release_train_documentation_coverage(self):
        doc_path = ROOT / "docs" / "SECURITY_RELEASE_TRAIN.md"
        self.assertTrue(doc_path.is_file())
        guide = doc_path.read_text(encoding="utf-8")
        for required_phrase in (
            "Release conditions",
            "ghcr-release",
            "Emergency rollback",
            "two-hour",
            "does not claim an unconditional",
            "not yet promoted to `main`",
            "has not yet executed",
            "mlkem768x25519",
            "Owner",
        ):
            self.assertIn(required_phrase, guide)

        for linked_file in (
            "README.md",
            "docs/README.md",
            "docs/RELEASE_PROCESS.md",
            "docs/BRANCH_STRATEGY.md",
            "docs/CI_WORKFLOWS.md",
            "docs/UPGRADE.md",
            "docs/TUMBLEWEED_RUNTIME_MIGRATION.md",
        ):
            with self.subTest(linked_file=linked_file):
                text = (ROOT / linked_file).read_text(encoding="utf-8")
                self.assertIn("SECURITY_RELEASE_TRAIN.md", text)

    def test_architecture_independent_security_release_modes_and_subsequent_completion(self):
        rev = "a" * 40
        amd64_prev = "sha256:" + "1" * 64
        arm64_prev = "sha256:" + "2" * 64
        amd64_new = "sha256:" + "3" * 64
        arm64_new = "sha256:" + "4" * 64
        idx_sec1 = "sha256:" + "5" * 64
        idx_sec2 = "sha256:" + "6" * 64

        # 1. AMD64-only fix available: rebuild AMD64, retain ARM64 unchanged
        amd64_only = plan_architecture_security_release(
            version="2026.12-sec1",
            revision=rev,
            previous_release_tag="2026.12",
            index_digest=idx_sec1,
            architectures={
                "amd64": {
                    "fix_available": True,
                    "image_digest": amd64_new,
                    "build_timestamp": "2026-12-18T05:30:00Z",
                    "detection_timestamp": "2026-12-18T05:00:00Z",
                    "upstream_fix_timestamp": "2026-12-18T05:05:00Z",
                    "publish_timestamp": "2026-12-18T05:45:00Z",
                    "packages": {"krb5": "1.22.4-1.1"},
                    "patched_cves": ["CVE-2026-137717"],
                    "outstanding_cves": [],
                },
                "arm64": {
                    "fix_available": False,
                    "image_digest": arm64_prev,
                    "build_timestamp": "2026-12-01T10:00:00Z",
                    "source_release_tag": "2026.12",
                    "packages": {"krb5": "1.22.3-2.1"},
                    "outstanding_cves": ["CVE-2026-137717"],
                },
            },
        )
        self.assertEqual(amd64_only["mode"], "amd64_only")
        self.assertTrue(amd64_only["publishable"])
        self.assertEqual(amd64_only["rebuilt_architectures"], ["amd64"])
        self.assertEqual(amd64_only["retained_architectures"], ["arm64"])
        self.assertTrue(amd64_only["architectures"]["amd64"]["patched"])
        self.assertTrue(amd64_only["architectures"]["amd64"]["two_hour_objective"]["meets_two_hour_target"])
        self.assertFalse(amd64_only["architectures"]["arm64"]["patched"])
        self.assertEqual(amd64_only["architectures"]["arm64"]["patch_status"], "unpatched_upstream_unavailable")
        self.assertEqual(amd64_only["architectures"]["arm64"]["outstanding_cves"], ["CVE-2026-137717"])
        self.assertIn("unpatched_upstream_unavailable", amd64_only["release_notes"])
        self.assertIn("retained the previously published unchanged image", amd64_only["release_notes"])

        # 2. Subsequent completion release: ARM64 fix arrives, AMD64 retained from 2026.12-sec1
        arm64_only = plan_architecture_security_release(
            version="2026.12-sec2",
            revision=rev,
            previous_release_tag="2026.12-sec1",
            index_digest=idx_sec2,
            architectures={
                "amd64": {
                    "fix_available": False,
                    "image_digest": amd64_new,
                    "build_timestamp": "2026-12-18T05:30:00Z",
                    "source_release_tag": "2026.12-sec1",
                    "packages": {"krb5": "1.22.4-1.1"},
                    "outstanding_cves": [],
                },
                "arm64": {
                    "fix_available": True,
                    "image_digest": arm64_new,
                    "build_timestamp": "2026-12-18T07:20:00Z",
                    "detection_timestamp": "2026-12-18T07:00:00Z",
                    "upstream_fix_timestamp": "2026-12-18T07:00:00Z",
                    "publish_timestamp": "2026-12-18T07:35:00Z",
                    "packages": {"krb5": "1.22.4-1.1"},
                    "patched_cves": ["CVE-2026-137717"],
                    "outstanding_cves": [],
                },
            },
        )
        self.assertEqual(arm64_only["mode"], "arm64_only")
        self.assertTrue(arm64_only["publishable"])
        self.assertEqual(arm64_only["rebuilt_architectures"], ["arm64"])
        self.assertEqual(arm64_only["retained_architectures"], ["amd64"])
        self.assertEqual(arm64_only["architectures"]["amd64"]["source_release_tag"], "2026.12-sec1")
        self.assertTrue(arm64_only["architectures"]["arm64"]["patched"])
        self.assertTrue(arm64_only["architectures"]["arm64"]["two_hour_objective"]["meets_two_hour_target"])

        # 3. Dual-architecture fix available: rebuild both
        both = plan_architecture_security_release(
            version="2026.12-sec3",
            revision=rev,
            previous_release_tag="2026.12",
            architectures={
                "amd64": {
                    "fix_available": True,
                    "image_digest": amd64_new,
                    "build_timestamp": "2026-12-18T05:30:00Z",
                    "packages": {"krb5": "1.22.4-1.1"},
                    "patched_cves": ["CVE-2026-137717"],
                },
                "arm64": {
                    "fix_available": True,
                    "image_digest": arm64_new,
                    "build_timestamp": "2026-12-18T05:31:00Z",
                    "packages": {"krb5": "1.22.4-1.1"},
                    "patched_cves": ["CVE-2026-137717"],
                },
            },
        )
        self.assertEqual(both["mode"], "both")
        self.assertTrue(both["publishable"])
        self.assertEqual(both["retained_architectures"], [])

        # 4. Neither architecture has a fix available
        unavailable = plan_architecture_security_release(
            version="2026.12-sec4",
            revision=rev,
            previous_release_tag="2026.12",
            architectures={
                "amd64": {
                    "fix_available": False,
                    "image_digest": amd64_prev,
                    "build_timestamp": "2026-12-01T10:00:00Z",
                    "outstanding_cves": ["CVE-2026-137717"],
                },
                "arm64": {
                    "fix_available": False,
                    "image_digest": arm64_prev,
                    "build_timestamp": "2026-12-01T10:00:00Z",
                    "outstanding_cves": ["CVE-2026-137717"],
                },
            },
        )
        self.assertEqual(unavailable["mode"], "none")
        self.assertFalse(unavailable["publishable"])

        # 5. Security gate blocks fixable HIGH/CRITICAL CVEs on rebuilt arch
        with self.assertRaisesRegex(RuntimeSecurityError, "Security gate blocked amd64"):
            plan_architecture_security_release(
                version="2026.12-sec5",
                revision=rev,
                previous_release_tag="2026.12",
                architectures={
                    "amd64": {
                        "fix_available": True,
                        "image_digest": amd64_new,
                        "build_timestamp": "2026-12-18T05:30:00Z",
                        "fixable_high_critical_cves": ["CVE-2026-9999"],
                    },
                    "arm64": {
                        "fix_available": False,
                        "image_digest": arm64_prev,
                        "build_timestamp": "2026-12-01T10:00:00Z",
                    },
                },
            )

        # 6. Retained unpatched architecture cannot claim patched_cves
        with self.assertRaisesRegex(ValueError, "cannot claim patched_cves"):
            plan_architecture_security_release(
                version="2026.12-sec6",
                revision=rev,
                previous_release_tag="2026.12",
                architectures={
                    "amd64": {
                        "fix_available": True,
                        "image_digest": amd64_new,
                        "build_timestamp": "2026-12-18T05:30:00Z",
                    },
                    "arm64": {
                        "fix_available": False,
                        "image_digest": arm64_prev,
                        "build_timestamp": "2026-12-01T10:00:00Z",
                        "patched_cves": ["CVE-2026-137717"],
                    },
                },
            )

    def test_branch_specific_ci_security_policy(self):
        workflow = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
        gate_expr = (
            "github.event_name != 'push' || github.ref == 'refs/heads/dev' "
            "|| github.ref == 'refs/heads/beta' || github.ref == 'refs/heads/main'"
        )
        # Full CVE scans are gated on PRs targeting dev/beta/main, protected branch pushes,
        # schedule, and workflow_dispatch, so ordinary dev-branch pushes skip CVE scans
        # while PRs targeting dev always execute the complete security gate.
        self.assertGreaterEqual(workflow.count(gate_expr), 5)
        self.assertIn("pull_request:\n    branches: [dev, beta, main]", workflow)
        self.assertIn("cron: '*/30 * * * *'", workflow)
        # Non-CVE scanners (Gitleaks, CodeQL, Bandit, Trivy misconfig/secret) remain active.
        self.assertIn("secret-history:", workflow)
        self.assertIn("codeql:", workflow)
        self.assertIn("'misconfig,secret'", workflow)

    def test_severity_targets_active_exploitation_and_persistent_batching(self):
        from scripts.security_release_train import (
            classify_severity_target,
            update_pending_security_state,
        )

        self.assertEqual(classify_severity_target("CRITICAL")["max_seconds"], 7200)
        self.assertEqual(classify_severity_target("HIGH")["max_seconds"], 7200)
        med = classify_severity_target("MEDIUM")
        self.assertEqual((med["aim_seconds"], med["max_seconds"]), (86400, 172800))
        low = classify_severity_target("LOW")
        self.assertEqual(low["policy"], "next_regular_release")
        self.assertIsNone(low["max_seconds"])
        # Active exploitation overrides severity to 2h regardless of CVSS
        self.assertEqual(classify_severity_target("LOW", actively_exploited=True)["max_seconds"], 7200)
        self.assertEqual(classify_severity_target("MEDIUM", actively_exploited=True)["max_seconds"], 7200)

        # Low-only finding defers to next regular release
        state0 = update_pending_security_state(
            None,
            arch="amd64",
            findings=[{
                "id": "CVE-2027-0001",
                "package": "zlib",
                "severity": "LOW",
                "detection_timestamp": "2027-05-01T00:00:00Z",
                "fix_available_timestamp": "2027-05-01T00:30:00Z",
            }],
            now_timestamp="2027-05-01T01:00:00Z",
        )
        self.assertFalse(state0["architectures"]["amd64"]["release_required"])
        self.assertEqual(state0["architectures"]["amd64"]["deferred_to_next_regular_release"], ["CVE-2027-0001"])

        # Medium finding arrives: 48h deadline; LOW is automatically batched into it
        state1 = update_pending_security_state(
            state0,
            arch="amd64",
            findings=[{
                "id": "CVE-2027-0002",
                "package": "openssl",
                "severity": "MEDIUM",
                "detection_timestamp": "2027-05-01T02:00:00Z",
                "fix_available_timestamp": "2027-05-01T02:00:00Z",
            }],
            now_timestamp="2027-05-01T02:05:00Z",
        )
        amd64_s1 = state1["architectures"]["amd64"]
        self.assertTrue(amd64_s1["release_required"])
        self.assertEqual(amd64_s1["batch_deadline_at"], "2027-05-03T02:00:00Z")
        self.assertEqual(amd64_s1["batched_cve_ids"], ["CVE-2027-0001", "CVE-2027-0002"])

        # Retry/new finding later MUST NOT reset existing deadline; HIGH tightens batch deadline
        state2 = update_pending_security_state(
            state1,
            arch="amd64",
            findings=[
                {
                    "id": "CVE-2027-0002",
                    "package": "openssl",
                    "severity": "MEDIUM",
                    "detection_timestamp": "2027-05-01T10:00:00Z",
                    "fix_available_timestamp": "2027-05-01T10:00:00Z",
                },
                {
                    "id": "CVE-2027-0003",
                    "package": "krb5",
                    "severity": "HIGH",
                    "detection_timestamp": "2027-05-01T10:00:00Z",
                    "fix_available_timestamp": "2027-05-01T10:00:00Z",
                },
            ],
            now_timestamp="2027-05-01T10:05:00Z",
        )
        amd64_s2 = state2["architectures"]["amd64"]
        # Existing MEDIUM deadline was NOT reset to 2027-05-03T10:00:00Z
        self.assertEqual(amd64_s2["pending"]["CVE-2027-0002::openssl"]["deadline_at"], "2027-05-03T02:00:00Z")
        # Batch deadline tightened to earliest (HIGH: 10:00 + 2h = 12:00)
        self.assertEqual(amd64_s2["batch_deadline_at"], "2027-05-01T12:00:00Z")
        self.assertEqual(amd64_s2["batched_cve_ids"], ["CVE-2027-0001", "CVE-2027-0002", "CVE-2027-0003"])

    def test_release_workflow_integrates_arch_independent_publication(self):
        release_yml = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("rebuild_amd64: ${{ steps.arch_plan.outputs.rebuild_amd64 }}", release_yml)
        self.assertIn("rebuild_arm64: ${{ steps.arch_plan.outputs.rebuild_arm64 }}", release_yml)
        self.assertIn("needs.verify.outputs.rebuild_amd64 == 'true'", release_yml)
        self.assertIn("needs.verify.outputs.rebuild_arm64 == 'true'", release_yml)
        self.assertIn("Security-Retain-Arch:", release_yml)
        self.assertIn("scripts/security_release_train.py plan-release", release_yml)

    def test_version_naming_convention_and_security_fix_preservation(self):
        from scripts.release_tags import (
            classify_release_tag,
            verify_regular_release_preserves_security_fixes,
            version_sort_key,
        )
        from scripts.update_manager import stable_tag_key

        sec_minor = classify_release_tag("2027.05.2-sec11")
        self.assertTrue(sec_minor["is_security_patch"])
        self.assertEqual(sec_minor["base_stable_tag"], "2027.05.2")
        self.assertEqual(sec_minor["alias"], "latest")

        sec_base = classify_release_tag("2027.05-sec21")
        self.assertTrue(sec_base["is_security_patch"])
        self.assertEqual(sec_base["base_stable_tag"], "2027.05")

        regular_minor = classify_release_tag("2027.05.2")
        self.assertFalse(regular_minor["is_security_patch"])
        self.assertEqual(regular_minor["base_stable_tag"], "2027.05.2")

        # Numeric comparison across all components
        ordered = ["2027.05", "2027.05-sec2", "2027.05-sec11", "2027.05-sec21", "2027.05.2", "2027.05.2-sec11"]
        self.assertEqual(sorted(reversed(ordered), key=version_sort_key), ordered)
        self.assertEqual(sorted(reversed(ordered), key=stable_tag_key), ordered)

        # Prevent new regular release from losing previously published security fixes
        with self.assertRaisesRegex(RuntimeError, "does not include previously published security release 2027.05-sec21"):
            verify_regular_release_preserves_security_fixes(
                "2027.06",
                "a" * 40,
                ["2027.05", "2027.05-sec2", "2027.05-sec21"],
                is_ancestor=lambda _tag, _rev: False,
            )
        verify_regular_release_preserves_security_fixes(
            "2027.06",
            "a" * 40,
            ["2027.05", "2027.05-sec21"],
            is_ancestor=lambda tag, _rev: tag == "2027.05-sec21",
        )

    def test_durable_monitor_state_file_and_workflow_wiring(self):
        from contextlib import redirect_stdout
        import io
        from scripts.security_release_train import main as train_main

        sec_yml = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
        # GitHub Actions Cache must NOT be treated as the authoritative CVE deadline store.
        self.assertNotIn("actions/cache@", sec_yml)
        self.assertIn("--github-state-repo", sec_yml)
        self.assertIn("issues: write", sec_yml)
        self.assertIn("group: osw-security-release-state-writer", sec_yml)
        self.assertIn("cancel-in-progress: false", sec_yml)

        rel_tags_py = (ROOT / "scripts" / "release_tags.py").read_text(encoding="utf-8")
        self.assertIn("verify_regular_release_preserves_security_fixes(", rel_tags_py)

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            amd64 = work / "amd64"
            arm64 = work / "arm64"
            _write_arch_evidence(amd64, krb5_version="1.22.4-1.1")
            _write_arch_evidence(arm64, krb5_version="1.22.3-2.1")
            trivy_path = amd64 / "trivy.json"
            trivy = json.loads(trivy_path.read_text(encoding="utf-8"))
            trivy["Results"][0]["Vulnerabilities"] = [
                {"VulnerabilityID": "CVE-2027-9001", "PkgName": "openssl", "Severity": "HIGH"},
            ]
            trivy_path.write_text(json.dumps(trivy), encoding="utf-8")
            state_file = work / "pending-security-state.json"

            # First run records deadline at 01:00 + 2h = 03:00
            out1 = io.StringIO()
            with redirect_stdout(out1):
                rc1 = train_main([
                    "monitor",
                    "--dockerfile", str(ROOT / "Dockerfile"),
                    "--amd64-evidence", str(amd64),
                    "--arm64-evidence", str(arm64),
                    "--detection-timestamp", "2027-05-01T01:00:00Z",
                    "--upstream-digest", PINNED_DIGEST,
                    "--state-file", str(state_file),
                ])
            self.assertEqual(rc1, 0)
            res1 = json.loads(out1.getvalue().splitlines()[-1])
            self.assertTrue(res1["preparation_required"])
            self.assertEqual(
                res1["pending_security_state"]["architectures"]["amd64"]["batch_deadline_at"],
                "2027-05-01T03:00:00Z",
            )

            # Second independent run 30 minutes later MUST preserve original 03:00 deadline
            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc2 = train_main([
                    "monitor",
                    "--dockerfile", str(ROOT / "Dockerfile"),
                    "--amd64-evidence", str(amd64),
                    "--arm64-evidence", str(arm64),
                    "--detection-timestamp", "2027-05-01T01:30:00Z",
                    "--upstream-digest", PINNED_DIGEST,
                    "--state-file", str(state_file),
                ])
            self.assertEqual(rc2, 0)
            res2 = json.loads(out2.getvalue().splitlines()[-1])
            self.assertEqual(
                res2["pending_security_state"]["architectures"]["amd64"]["batch_deadline_at"],
                "2027-05-01T03:00:00Z",
            )

    def test_durable_github_state_concurrency_dedup_and_state_loss_protection(self):
        from scripts.security_release_train import (
            merge_security_states,
            parse_state_issue_body,
            sync_durable_github_state,
            update_pending_security_state,
        )

        # 1. State corruption / missing markers fail closed instead of resetting deadlines
        with self.assertRaisesRegex(RuntimeSecurityError, "missing state markers"):
            parse_state_issue_body("corrupted issue body without markers")
        with self.assertRaisesRegex(RuntimeSecurityError, "Corrupted durable security state JSON"):
            parse_state_issue_body("<!-- osw-security-state:BEGIN -->\n{bad json\n<!-- osw-security-state:END -->")

        # 2. Concurrent executions merging monotonically never reset deadlines
        run_a = update_pending_security_state(
            None,
            arch="amd64",
            findings=[{
                "id": "CVE-2027-7001",
                "package": "openssl",
                "severity": "HIGH",
                "detection_timestamp": "2027-05-01T01:00:00Z",
                "fix_available_timestamp": "2027-05-01T01:00:00Z",
            }],
            now_timestamp="2027-05-01T01:05:00Z",
        )
        run_b = update_pending_security_state(
            None,
            arch="amd64",
            findings=[
                {
                    "id": "CVE-2027-7001",
                    "package": "openssl",
                    "severity": "HIGH",
                    "detection_timestamp": "2027-05-01T02:00:00Z",
                    "fix_available_timestamp": "2027-05-01T02:00:00Z",
                },
                {
                    "id": "CVE-2027-7002",
                    "package": "krb5",
                    "severity": "MEDIUM",
                    "detection_timestamp": "2027-05-01T02:00:00Z",
                    "fix_available_timestamp": "2027-05-01T02:00:00Z",
                },
            ],
            now_timestamp="2027-05-01T02:05:00Z",
        )
        merged = merge_security_states(run_a, run_b)
        self.assertEqual(merged["architectures"]["amd64"]["batch_deadline_at"], "2027-05-01T03:00:00Z")
        self.assertEqual(merged["architectures"]["amd64"]["batched_cve_ids"], ["CVE-2027-7001", "CVE-2027-7002"])

        # 3. Automatic preparation triggering + duplicate release prevention via mock GitHub API
        store: dict[str, object] = {"state_issue": None, "prep_issues": [], "next_num": 100}

        def fake_gh(method, path, *, token, payload=None):
            if method == "GET" and "labels=security-release-state" in path:
                return [store["state_issue"]] if store["state_issue"] else []
            if method == "GET" and "/issues/" in path:
                num = int(path.rsplit("/", 1)[1])
                if store["state_issue"] and store["state_issue"]["number"] == num:
                    return store["state_issue"]
                for p in store["prep_issues"]:
                    if p["number"] == num:
                        return p
            if method == "POST" and path.endswith("/issues"):
                num = store["next_num"]
                store["next_num"] = int(num) + 1
                issue = {"number": num, "body": payload["body"], "labels": payload.get("labels", [])}
                if "security-release-state" in issue["labels"]:
                    store["state_issue"] = issue
                else:
                    store["prep_issues"].append(issue)
                return issue
            if method == "PATCH" and "/issues/" in path:
                num = int(path.rsplit("/", 1)[1])
                if store["state_issue"] and store["state_issue"]["number"] == num:
                    store["state_issue"]["body"] = payload["body"]
                    return store["state_issue"]
                for p in store["prep_issues"]:
                    if p["number"] == num:
                        p["body"] = payload["body"]
                        return p
            raise AssertionError(f"Unexpected call: {method} {path}")

        plan = {"mode": "amd64_only", "architectures_to_rebuild": ["amd64"], "architectures_to_retain": ["arm64"]}
        s1, prep1 = sync_durable_github_state(
            repo="VeiglbergTech/OpenSigWeave",
            token="test-token",
            incoming_state=run_a,
            release_plan=plan,
            github_request=fake_gh,
        )
        self.assertEqual(prep1["action"], "created_preparation_issue")
        self.assertEqual(len(store["prep_issues"]), 1)

        # Retry / second run with same batch MUST deduplicate and NOT create a second prep issue
        s2, prep2 = sync_durable_github_state(
            repo="VeiglbergTech/OpenSigWeave",
            token="test-token",
            incoming_state=run_a,
            release_plan=plan,
            github_request=fake_gh,
        )
        self.assertEqual(prep2["action"], "deduplicated_existing")
        self.assertEqual(len(store["prep_issues"]), 1)
        self.assertEqual(s2["architectures"]["amd64"]["batch_deadline_at"], "2027-05-01T03:00:00Z")

        # Subsequent run with an additional batched CVE updates existing prep issue in-place
        s3, prep3 = sync_durable_github_state(
            repo="VeiglbergTech/OpenSigWeave",
            token="test-token",
            incoming_state=run_b,
            release_plan=plan,
            github_request=fake_gh,
        )
        self.assertEqual(prep3["action"], "updated_preparation_issue")
        self.assertEqual(len(store["prep_issues"]), 1)
        self.assertEqual(s3["architectures"]["amd64"]["batch_deadline_at"], "2027-05-01T03:00:00Z")

    def test_deterministic_security_pr_manual_routing_and_occ_retry(self):
        import base64
        from scripts.security_release_train import (
            classify_update_determinism,
            prepare_deterministic_security_pr,
            serialize_state_issue_body,
            sync_durable_github_state,
            update_pending_security_state,
        )

        new_digest = "sha256:" + "9" * 64
        # 1. Deterministic base-image update vs non-deterministic application vulnerability routing
        det = classify_update_determinism(
            findings=[{"id": "CVE-2027-1001", "package": "openssl", "kind": "os_package"}],
            pinned_base_digest=PINNED_DIGEST,
            upstream_base_digest=new_digest,
            retained_base_digests={new_digest},
        )
        self.assertTrue(det["auto_pr_eligible"])
        self.assertFalse(det["requires_manual_review"])

        manual = classify_update_determinism(
            findings=[{"id": "CVE-2027-2002", "package": "opensigweave", "kind": "application"}],
            pinned_base_digest=PINNED_DIGEST,
            upstream_base_digest=new_digest,
            retained_base_digests={new_digest},
        )
        self.assertFalse(manual["auto_pr_eligible"])
        self.assertTrue(manual["requires_manual_review"])
        unretained = classify_update_determinism(
            findings=[{"id": "CVE-2027-1001", "package": "openssl", "kind": "os_package"}],
            pinned_base_digest=PINNED_DIGEST,
            upstream_base_digest=new_digest,
            retained_base_digests={PINNED_DIGEST},
        )
        self.assertTrue(unretained["deterministic_base_image_update"])
        self.assertFalse(unretained["mirror_digest_approved"])
        self.assertFalse(unretained["auto_pr_eligible"])
        with self.assertRaisesRegex(RuntimeSecurityError, "approved retained mirror pin"):
            prepare_deterministic_security_pr(
                {},
                repo="VeiglbergTech/OpenSigWeave",
                token="test-token",
                base_branch="dev",
                base_version="2027.05.2",
                pinned_base_digest=PINNED_DIGEST,
                upstream_base_digest=new_digest,
                release_plan={"mode": "both"},
                detection_timestamp="2027-05-01T01:00:00Z",
                upstream_fix_timestamp="2027-05-01T01:05:00Z",
                batch_key="unretained-upstream-digest",
                github_request=lambda *_args, **_kwargs: self.fail("Unretained upstream digest must not write GitHub state"),
            )

        # 2. Automated deterministic security branch + PR creation with deduplication
        df_bytes = (ROOT / "Dockerfile").read_bytes()
        gh_state: dict[str, object] = {"branches": [], "prs": [], "commits": []}

        def fake_pr_gh(method, path, *, token, payload=None):
            if method == "GET" and "/git/matching-refs/heads/security/2027.05.2-sec" in path:
                return [{"ref": "refs/heads/security/2027.05.2-sec11"}]
            if method == "GET" and "/pulls?state=open" in path:
                return list(gh_state["prs"])
            if method == "GET" and "/git/ref/heads/dev" in path:
                return {"object": {"sha": "b" * 40}}
            if method == "POST" and path.endswith("/git/refs"):
                gh_state["branches"].append(payload["ref"])
                return {"ref": payload["ref"]}
            if method == "GET" and "/contents/Dockerfile" in path:
                return {"sha": "c" * 40, "content": base64.b64encode(df_bytes).decode("ascii")}
            if method == "PUT" and "/contents/Dockerfile" in path:
                gh_state["commits"].append(payload["message"])
                return {"commit": {"sha": "d" * 40}}
            if method == "POST" and path.endswith("/pulls"):
                pr = {"number": 500 + len(gh_state["prs"]), "head": {"ref": payload["head"]}, "body": payload["body"]}
                gh_state["prs"].append(pr)
                return pr
            raise AssertionError(f"Unexpected call: {method} {path}")

        state: dict[str, object] = {}
        plan = {"mode": "amd64_only", "architectures_to_rebuild": ["amd64"], "architectures_to_retain": ["arm64"]}
        res1 = prepare_deterministic_security_pr(
            state,
            repo="VeiglbergTech/OpenSigWeave",
            token="test-token",
            base_branch="dev",
            base_version="2027.05.2",
            pinned_base_digest=PINNED_DIGEST,
            upstream_base_digest=PINNED_DIGEST,
            release_plan=plan,
            detection_timestamp="2027-05-01T01:00:00Z",
            upstream_fix_timestamp="2027-05-01T01:05:00Z",
            batch_key="amd64_only|amd64:CVE-2027-1001",
            retain_arch_trailer="arm64=2027.05.2@sha256:" + "8" * 64,
            github_request=fake_pr_gh,
        )
        self.assertEqual(res1["action"], "created_security_pr")
        self.assertEqual(res1["branch"], "security/2027.05.2-sec12")
        self.assertEqual(len(gh_state["branches"]), 1)
        self.assertEqual(len(gh_state["prs"]), 1)
        self.assertIn("Security-Retain-Arch: arm64=2027.05.2@sha256:", gh_state["commits"][0])

        # Second invocation with same batch_key deduplicates without creating a second branch/PR
        res2 = prepare_deterministic_security_pr(
            state,
            repo="VeiglbergTech/OpenSigWeave",
            token="test-token",
            base_branch="dev",
            base_version="2027.05.2",
            pinned_base_digest=PINNED_DIGEST,
            upstream_base_digest=PINNED_DIGEST,
            release_plan=plan,
            detection_timestamp="2027-05-01T01:30:00Z",
            upstream_fix_timestamp="2027-05-01T01:05:00Z",
            batch_key="amd64_only|amd64:CVE-2027-1001",
            github_request=fake_pr_gh,
        )
        self.assertEqual(res2["action"], "deduplicated_existing_pr")
        self.assertEqual(len(gh_state["branches"]), 1)
        self.assertEqual(len(gh_state["prs"]), 1)

        # 3. OCC concurrent-write conflict triggers re-merge and retry without losing deadlines
        initial = update_pending_security_state(
            None,
            arch="amd64",
            findings=[{
                "id": "CVE-2027-8001",
                "package": "openssl",
                "severity": "HIGH",
                "detection_timestamp": "2027-05-01T01:00:00Z",
                "fix_available_timestamp": "2027-05-01T01:00:00Z",
            }],
            now_timestamp="2027-05-01T01:05:00Z",
        )
        initial["state_revision"] = 1
        concurrent_body = serialize_state_issue_body({**initial, "state_revision": 99})
        occ = {"issue_body": serialize_state_issue_body(initial), "patch_calls": 0}

        def fake_occ_gh(method, path, *, token, payload=None):
            if method == "GET" and "labels=security-release-state" in path:
                return [{"number": 42, "body": occ["issue_body"]}]
            if method == "POST" and path.endswith("/issues"):
                return {"number": 43, "body": payload["body"]}
            if method == "PATCH" and path.endswith("/issues/43"):
                return {"number": 43, "body": payload["body"]}
            if method == "PATCH" and path.endswith("/issues/42"):
                occ["patch_calls"] += 1
                # Simulate another runner overwriting issue #42 on the first PATCH!
                occ["issue_body"] = concurrent_body if occ["patch_calls"] == 1 else payload["body"]
                return {"number": 42, "body": occ["issue_body"]}
            if method == "GET" and path.endswith("/issues/42"):
                return {"number": 42, "body": occ["issue_body"]}
            raise AssertionError(f"Unexpected call: {method} {path}")

        synced, _prep = sync_durable_github_state(
            repo="VeiglbergTech/OpenSigWeave",
            token="test-token",
            incoming_state=initial,
            release_plan=plan,
            github_request=fake_occ_gh,
        )
        self.assertEqual(occ["patch_calls"], 2)
        self.assertGreater(int(synced["state_revision"]), 99)
        self.assertEqual(synced["architectures"]["amd64"]["batch_deadline_at"], "2027-05-01T03:00:00Z")

        # 4. Targeting main requires verified dev_source_sha for cherry-pick provenance
        with self.assertRaisesRegex(RuntimeSecurityError, "requires a verified 40-char dev_source_sha"):
            prepare_deterministic_security_pr(
                {},
                repo="VeiglbergTech/OpenSigWeave",
                token="test-token",
                base_branch="main",
                base_version="2027.05.2",
                pinned_base_digest=PINNED_DIGEST,
                upstream_base_digest=PINNED_DIGEST,
                release_plan=plan,
                detection_timestamp="2027-05-01T01:00:00Z",
                upstream_fix_timestamp="2027-05-01T01:05:00Z",
                batch_key="amd64_only|amd64:CVE-2027-1001",
                github_request=fake_pr_gh,
            )


if __name__ == "__main__":
    unittest.main()
