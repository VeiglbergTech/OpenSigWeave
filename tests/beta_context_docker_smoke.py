#!/usr/bin/env python3
"""CI-only: build a real container from an exact SHA-256-verified minimal Beta source.

The Git checkout is a packaging input only. Docker gets exclusively the staged
allowlisted archive, NOT the repository working tree. This test never changes
the application or database containers started by other CI checks.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path
import subprocess
import tempfile

from scripts import beta_build_bundle as pkg

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "opensigweave-beta-context-ci:local"
BETA_VERSION = "2026.12-beta"


def command(*args: str, cwd: Path = ROOT, timeout: int = 480) -> str:
    result = subprocess.run(
        list(args), cwd=cwd, capture_output=True, text=True,
        timeout=timeout, check=False,
    )
    if result.returncode:
        # Docker build logs are deliberately not printed: avoid leaking runner
        # environment values, build args, or protected files to CI output.
        raise RuntimeError(f"Beta build-context smoke failed: {args[0]} (code {result.returncode})")
    return result.stdout.strip()


def main() -> int:
    revision = command("git", "rev-parse", "--verify", "HEAD")
    source_image_env = json.loads(command(
        "docker", "image", "inspect", "--format", "{{json .Config.Env}}",
        "opensigweave-source-test:local",
    ))
    assert "OSW_RELEASE_SHA=" + revision in source_image_env
    assert "OSW_RELEASE_TAG=" + BETA_VERSION in source_image_env
    paths = pkg.tracked_checkout(ROOT, revision)
    with tempfile.TemporaryDirectory(prefix="osw-beta-source-proof-") as work:
        sandbox = Path(work)
        archive = sandbox / "beta-source.tar.gz"
        digest = pkg.build(ROOT, revision, archive, paths)
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest
        stage = sandbox / "verified-context"
        manifest = pkg.verify_and_stage(archive, digest, revision, stage)
        assert manifest["revision"] == revision
        assert set(manifest["files"]) == {
            path for path in paths if pkg._allowed(path)
        }
        for absent in (
            ".git", ".github", "tests", "docs", ".env",
            ".admin-setup-token", ".admin-recovery-credentials",
            "scripts/adapter_bootstrap.py",
        ):
            assert not (stage / absent).exists(), absent
        assert (stage / "Dockerfile").is_file()
        assert (stage / "scripts/runtime_entrypoint.py").is_file()
        assert (stage / "core/adapter_build_manifest.py").is_file()
        assert (stage / "migrations/versions").is_dir()
        assert (stage / "src/main.py").stat().st_mode & 0o004
        assert (stage / "core").stat().st_mode & 0o005 == 0o005
        assert (stage / "scripts/osw-adapter.sh").stat().st_mode & 0o111
        assert (stage / "adapters/mailcow/osw-adapter.sh").stat().st_mode & 0o111

        # The previous CI step already built an identical base/runtime from
        # the full source; Docker can reuse layers. --pull=false keeps the
        # immutable Tumbleweed parent digest selected in Dockerfile.
        try:
            command(
                "docker", "build", "--pull=false",
                "--build-arg", f"OSW_RELEASE_SHA={revision}",
                "--build-arg", f"OSW_RELEASE_TAG={BETA_VERSION}",
                "--tag", IMAGE, "--file", "Dockerfile", ".",
                cwd=stage, timeout=600,
            )
            config = json.loads(command("docker", "image", "inspect",
                                        "--format", "{{json .Config.Env}}", IMAGE))
            assert "OSW_RELEASE_SHA=" + revision in config
            assert "OSW_RELEASE_TAG=" + BETA_VERSION in config
            # This executes inside the *new* image and verifies runtime,
            # Alembic inputs and the build-time adapter inventory.
            command(
                "docker", "run", "--rm", "--entrypoint", "sh",
                "-e", "APP_ALLOWED_HOSTS=localhost",
                "-e", "SIGNATURE_STORAGE_PATH=/data/signatures",
                "-e", "SECRET_KEY=" + secrets.token_urlsafe(48),
                "-e", "=".join(("ENGINE_API_KEY", secrets.token_urlsafe(48))),
                "-e", "LOCAL_ADMIN_BOOTSTRAP_HASH=" + ("a" * 64),
                IMAGE, "-ec",
                'test -s /app/src/main.py; test -s /app/alembic.ini; '
                'test -s /app/scripts/runtime_entrypoint.py; '
                'test -s /app/branding/logo.svg; '
                'test -s /app/adapters/mailcow/rspamd/opensigweave_runtime.lua; '
                'test -s /app/adapters/mailcow/osw-adapter.sh; '
                'test -s /usr/local/share/opensigweave/adapter-manifest.json; '
                'test ! -e /app/tests; test ! -e /app/docs; '
                'test ! -e /app/.git; test ! -e /app/.env; '
                'python -c "import main; import core.adapter_build_manifest"',
                timeout=60,
            )
        finally:
            subprocess.run(
                ["docker", "image", "rm", IMAGE],
                cwd=ROOT, check=False, capture_output=True, timeout=90,
            )
    print("PASS: verified exact-commit minimal Beta context built a valid runtime image")
    print("No application service, database volume or production channel was modified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
