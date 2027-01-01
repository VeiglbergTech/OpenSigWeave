#!/usr/bin/env python3
"""Exercise the complete stale-updater Beta lifecycle against real Docker.

This test creates a disposable checkout from the real pre-bootstrap dev ancestor
fa4ec853959a20be973e987687e725e0c17a76bd, builds and runs that revision's
application image, and gives it an isolated local Git remote whose Beta branch
contains the exact source tree under test. Docker, Compose, Git object/blob
verification, PostgreSQL, Alembic and the application containers are real.

Test adapters map `git remote get-url origin` to the canonical public
repository URL and prepare an isolated image build. All Git objects and
fetches still come from the disposable local bare remote. The build adapter
uses the current repository's verified Tumbleweed digest in the temporary
Dockerfile, because historical registry manifests can expire; the legacy
application and updater source remain unchanged.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap


REPO = Path(__file__).resolve().parents[1]
# Keep this fixture on dev ancestry: PR rebases discard branch-only object IDs.
LEGACY_COMMIT = "fa4ec853959a20be973e987687e725e0c17a76bd"
LEGACY_IMAGE = "opensigweave-source-test:local"
PINNED_IMAGE = "opensigweave-beta:local"
APPROVED_ORIGIN = "https://github.com/VeiglbergTech/OpenSigWeave.git"
SIGNATURE_ID = "a49e0c23423c4f3886bda8a7a5ce0001"
SIGNATURE_VERSION = "ac2c0f7a10a3433d9022ba280c94fbd1"
SIGNATURE_HTML = "<p>Legacy Beta signature survives update.</p>"
CLEANUP: dict[str, object] = {}

sys.path.insert(0, str(REPO))
from scripts.deploy_common import BETA_ENGINE_TAG  # noqa: E402
from scripts.security_release_train import verify_dockerfile_pin_and_mirror_policy  # noqa: E402


class IntegrationFailure(RuntimeError):
    pass


def _git(*args: str, cwd: Path, env: dict[str, str] | None = None) -> str:
    result = subprocess.run([shutil.which("git") or "git", *args], cwd=cwd,
                            env=env, text=True, capture_output=True, check=False)
    if result.returncode:
        raise IntegrationFailure(f"Git fixture command failed ({result.returncode})")
    return result.stdout.strip()


def _run(args: list[str], *, cwd: Path, env: dict[str, str], timeout: int = 1800,
         description: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, cwd=cwd, env=env, text=True,
                            capture_output=True, timeout=timeout, check=False)
    if check and result.returncode:
        detail = result.stdout + "\n" + result.stderr
        for secret in CLEANUP.get("secret_values", []):
            if secret:
                detail = detail.replace(secret, "[redacted]")
        tail = "\n".join(detail.strip().splitlines()[-100:])
        suffix = "\n" + tail if tail else ""
        raise IntegrationFailure(f"{description} failed (exit {result.returncode}){suffix}")
    return result


def _docker(*args: str, cwd: Path, env: dict[str, str] | None = None,
            timeout: int = 1800, check: bool = True) -> subprocess.CompletedProcess[str]:
    return _run([shutil.which("docker") or "docker", "--host=unix:///var/run/docker.sock", *args], cwd=cwd,
                env=env or os.environ.copy(), timeout=timeout,
                description="Docker " + " ".join(args[:3]), check=check)


def _compose(root: Path, *args: str, env: dict[str, str] | None = None,
             timeout: int = 1800, check: bool = True) -> subprocess.CompletedProcess[str]:
    return _docker("compose", *args, cwd=root, env=env, timeout=timeout, check=check)


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise IntegrationFailure(message)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _image_id(ref: str, *, cwd: Path) -> str | None:
    result = _docker("image", "inspect", "--format", "{{.Id}}", ref,
                     cwd=cwd, check=False)
    return result.stdout.strip() if result.returncode == 0 else None


def _volume_mounts(root: Path, service: str, *,
                   env: dict[str, str] | None = None) -> tuple[tuple[str, str], ...]:
    cid = _compose(root, "ps", "-q", service, env=env).stdout.strip()
    _assert(bool(cid), f"Compose service {service} has no running container")
    raw = _docker("inspect", "--format", "{{json .Mounts}}", cid, cwd=root).stdout
    mounts = json.loads(raw)
    return tuple(sorted((item["Name"], item["Destination"])
                        for item in mounts if item.get("Type") == "volume"))


def _exec(root: Path, service: str, *args: str, timeout: int = 300) -> str:
    return _compose(root, "exec", "-T", service, *args, timeout=timeout).stdout.strip()


def _write_snapshot_source(source: Path, legacy_sha: str) -> None:
    archive = subprocess.run(
        [shutil.which("git") or "git", "-C", str(REPO), "archive", "--format=tar", legacy_sha],
        capture_output=True, check=False,
    )
    if archive.returncode:
        raise IntegrationFailure("Required pre-bootstrap Git revision is unavailable")
    import io
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as bundle:
        bundle.extractall(source, filter="data")


def _current_source_files() -> list[tuple[str, Path]]:
    raw = _git("ls-files", "--cached", "--others", "--exclude-standard", "-z", cwd=REPO)
    names = raw.split("\0")
    result: list[tuple[str, Path]] = []
    excluded = {".git", ".venv", "venv", "work", "test-artifacts", "__pycache__"}
    for name in names:
        if not name or name in (".env",) or name.startswith(".env.") and name != ".env.example":
            continue
        path = Path(name)
        if any(part in excluded for part in path.parts):
            continue
        source = REPO / path
        if source.is_file() and not source.is_symlink():
            result.append((name, source))
    return result


def _install_target_source(source: Path, files: list[tuple[str, Path]]) -> None:
    tracked = _git("ls-files", "-z", cwd=source).split("\0")
    remove = [item for item in tracked if item]
    if remove:
        _run([shutil.which("git") or "git", "rm", "-q", "-f", "--", *remove],
             cwd=source, env=os.environ.copy(), description="Reset temporary Git source")
    for name, origin in files:
        destination = source / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(origin, destination)
    _git("add", "--all", cwd=source)


def _setup_git_fixture(work: Path) -> tuple[Path, Path, str, str]:
    source = work / "source-worktree"
    source.mkdir()
    _write_snapshot_source(source, LEGACY_COMMIT)
    _git("init", "--initial-branch=beta", cwd=source)
    _git("config", "user.name", "OpenSigWeave Docker integration fixture", cwd=source)
    _git("config", "user.email", "osw-docker-fixture@example.test", cwd=source)
    _git("add", "--all", cwd=source)
    _git("commit", "-q", "-m", "Legacy Beta updater fixture", cwd=source)
    legacy_sha = _git("rev-parse", "HEAD", cwd=source)

    remote = work / "origin.git"
    _git("init", "--bare", "--initial-branch=beta", str(remote), cwd=work)
    _git("remote", "add", "origin", str(remote), cwd=source)
    _git("push", "-q", "origin", "beta", cwd=source)

    _install_target_source(source, _current_source_files())
    _git("commit", "-q", "-m", "Verified Beta updater and migration target", cwd=source)
    target_sha = _git("rev-parse", "HEAD", cwd=source)
    _git("push", "-q", "origin", "beta", cwd=source)

    install = work / ("oswlegacy" + secrets.token_hex(5))
    _git("clone", "-q", "--no-hardlinks", str(remote), str(install), cwd=work)
    _git("config", "user.name", "OpenSigWeave test installation", cwd=install)
    _git("config", "user.email", "osw-docker-install@example.test", cwd=install)
    _git("checkout", "-q", "-B", "beta", legacy_sha, cwd=install)
    _git("branch", "--set-upstream-to=origin/beta", "beta", cwd=install)
    _git("remote", "set-url", "origin", str(remote), cwd=install)
    _assert(_git("rev-parse", "HEAD", cwd=install) == legacy_sha,
            "Legacy checkout did not start at its exact old commit")
    return source, install, legacy_sha, target_sha


def _write_env(root: Path) -> dict[str, str]:
    config = {
        "POSTGRES_DB": "opensigweave",
        "POSTGRES_USER": "opensigweave",
        "POSTGRES_PASSWORD": secrets.token_urlsafe(36),
        "SECRET_KEY": secrets.token_urlsafe(48),
        "ENGINE_API_KEY": secrets.token_urlsafe(48),
        "LOCAL_ADMIN_BOOTSTRAP_HASH": secrets.token_hex(32),
        "APP_ALLOWED_HOSTS": "signature.example.test,localhost",
        "APP_PORT": "18089",
        "APP_BIND_ADDRESS": "127.0.0.1",
        "SESSION_COOKIE_NAME": "osw-legacy-integration-session",
        "SESSION_COOKIE_SECURE": "false",
    }
    payload = "".join(f'{key}="{value}"\n' for key, value in config.items())
    env_file = root / ".env"
    env_file.write_text(payload, encoding="utf-8")
    os.chmod(env_file, 0o600)
    CLEANUP["secret_values"] = [config["LOCAL_ADMIN_BOOTSTRAP_HASH"]]
    CLEANUP["secret_values"].extend(config[key] for key in (
        "POSTGRES_PASSWORD", "SECRET_KEY", "ENGINE_API_KEY",
    ))
    return config


def _fixture_environment(root: Path, tool_dir: Path, trace: Path, docker_bin: str,
                         git_bin: str, work: Path) -> dict[str, str]:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("COMPOSE_", "OSW_")) or key in (
            "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY",
            "DOCKER_CERT_PATH",
        ):
            env.pop(key, None)
    env["PATH"] = str(tool_dir) + os.pathsep + env.get("PATH", "")
    env["OSW_IT_TRACE"] = str(trace)
    env["OSW_IT_REAL_DOCKER"] = docker_bin
    env["OSW_IT_REAL_GIT"] = git_bin
    env["OSW_IT_APPROVED_ORIGIN"] = APPROVED_ORIGIN
    env["OSW_IT_PYTHON"] = sys.executable
    env["OSW_IT_PREPARE_DOCKERFILE"] = str(tool_dir / "prepare-dockerfile.py")
    current_pin = verify_dockerfile_pin_and_mirror_policy(
        (REPO / "Dockerfile").read_text(encoding="utf-8")
    )
    env["OSW_IT_VERIFIED_TUMBLEWEED_DIGEST"] = current_pin["pinned_base_digest"]
    env["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    proxy_cert = env.get("CODEX_PROXY_CERT")
    if proxy_cert and Path(proxy_cert).is_file():
        ca_bundle = work / "docker-build-ca-bundle.pem"
        system_bundle = Path("/etc/ssl/certs/ca-certificates.crt")
        _assert(system_bundle.is_file(), "System CA bundle is unavailable for Docker builds")
        ca_bundle.write_bytes(system_bundle.read_bytes() + b"\n" + Path(proxy_cert).read_bytes())
        os.chmod(ca_bundle, 0o600)
        env["OSW_IT_CA_BUNDLE"] = str(ca_bundle)
    env["COMPOSE_FILE"] = "compose.yaml:compose.build.yaml:compose.integration.yaml"
    env["PYTHONPATH"] = os.pathsep.join((str(root), str(root / "src")))
    return env


def _write_build_adapter(tool_dir: Path) -> None:
    helper = textwrap.dedent("""\
        #!/usr/bin/env python3
        from pathlib import Path
        import os
        import re
        import sys

        root = Path(sys.argv[1])
        dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
        base_digest = os.environ.get("OSW_IT_VERIFIED_TUMBLEWEED_DIGEST", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", base_digest):
            raise SystemExit("Verified Tumbleweed base digest is missing")
        dockerfile, from_count = re.subn(
            r"(?m)^(FROM registry\\.opensuse\\.org/opensuse/tumbleweed@)sha256:[0-9a-f]{64}( AS osw-builder)$",
            lambda match: match.group(1) + base_digest + match.group(2), dockerfile,
        )
        dockerfile, label_count = re.subn(
            r'(?m)^(\\s+org\\.opencontainers\\.image\\.base\\.digest=\")sha256:[0-9a-f]{64}(\"$)',
            lambda match: match.group(1) + base_digest + match.group(2), dockerfile,
        )
        if from_count != 1 or label_count != 1:
            raise SystemExit("Historical Dockerfile base digest could not be safely refreshed")
        newline = chr(10)
        secret = bool(os.environ.get("OSW_IT_CA_BUNDLE"))
        if secret:
            npm = "RUN npm install --prefix"
            pip = "RUN /usr/bin/python3 -m pip --python"
            if npm not in dockerfile or pip not in dockerfile:
                raise SystemExit("Dockerfile build commands differ from the integration adapter")
            dockerfile = dockerfile.replace(
                npm,
                "RUN --mount=type=secret,id=proxy_ca,required=true "
                "NODE_EXTRA_CA_CERTS=/run/secrets/proxy_ca npm install --prefix",
                1,
            )
            dockerfile = dockerfile.replace(
                pip,
                "RUN --mount=type=secret,id=proxy_ca,required=true "
                "PIP_CERT=/run/secrets/proxy_ca SSL_CERT_FILE=/run/secrets/proxy_ca "
                "/usr/bin/python3 -m pip --python",
                1,
            )
        if not dockerfile.splitlines()[0].startswith("# syntax="):
            dockerfile = "# syntax=docker/dockerfile:1.7" + newline + dockerfile
        copy = "COPY . ." + newline + "COPY deploy/alembic.ini ./alembic.ini"
        if copy not in dockerfile:
            raise SystemExit("Dockerfile source copy point could not be located")
        dockerfile = dockerfile.replace(
            copy,
            "COPY . ." + newline
            + "RUN rm -f /app/Dockerfile.integration /app/compose.integration.yaml" + newline
            + "COPY deploy/alembic.ini ./alembic.ini",
            1,
        )
        (root / "Dockerfile.integration").write_text(dockerfile, encoding="utf-8")
        override = [
            "services:", "  opensigweave:", "    build:",
            "      dockerfile: Dockerfile.integration",
        ]
        if secret:
            override.extend([
                "      secrets:", "        - proxy_ca", "secrets:", "  proxy_ca:",
                "    file: ${OSW_IT_CA_BUNDLE:?OSW_IT_CA_BUNDLE is required}",
            ])
        (root / "compose.integration.yaml").write_text(
            newline.join(override) + newline, encoding="utf-8",
        )
    """)
    path = tool_dir / "prepare-dockerfile.py"
    path.write_text(helper, encoding="utf-8")
    os.chmod(path, 0o700)


def _prepare_build_context(root: Path, env: dict[str, str]) -> None:
    helper = env["OSW_IT_PREPARE_DOCKERFILE"]
    result = subprocess.run([env["OSW_IT_PYTHON"], helper, str(root)], cwd=root, env=env,
                            text=True, capture_output=True, check=False)
    if result.returncode:
        raise IntegrationFailure("Could not prepare TLS-verified Docker build fixture")


def _make_wrappers(tool_dir: Path) -> tuple[str, str]:
    docker_bin = shutil.which("docker") or "docker"
    git_bin = shutil.which("git") or "git"
    docker_wrapper = textwrap.dedent("""\
        #!/bin/sh
        real="$OSW_IT_REAL_DOCKER"
        if [ "$1" = image ] && [ "$2" = tag ] && [ "$4" = opensigweave-beta:local ]; then
          "$real" "$@"
          status=$?
          [ "$status" -eq 0 ] || exit "$status"
          printf 'docker image tag %s %s\\n' "$3" "$4" >> "$OSW_IT_TRACE"
          if [ -n "${OSW_IT_FAIL_AFTER_TAG_MARKER:-}" ] && [ -f "$OSW_IT_FAIL_AFTER_TAG_MARKER" ]; then
            rm -f "$OSW_IT_FAIL_AFTER_TAG_MARKER"
            exit 97
          fi
          if [ -n "${OSW_IT_CRASH_AFTER_TAG_MARKER:-}" ] && [ -f "$OSW_IT_CRASH_AFTER_TAG_MARKER" ]; then
            rm -f "$OSW_IT_CRASH_AFTER_TAG_MARKER"
            kill -KILL "$PPID"
            exit 98
          fi
          exit 0
        fi
        is_compose_build() {
          [ "$1" = compose ] || return 1
          shift
          while [ "$#" -gt 0 ]; do
            case "$1" in
              --progress=*|--ansi=*|-f=*|--file=*) shift ;;
              --progress|--ansi|-f|--file) shift 2 ;;
              *) break ;;
            esac
          done
          [ "$1" = build ]
        }
        if is_compose_build "$@"; then
          "$OSW_IT_PYTHON" "$OSW_IT_PREPARE_DOCKERFILE" "$PWD" || exit 99
          printf 'docker compose build\\n' >> "$OSW_IT_TRACE"
        fi
        exec "$real" "$@"
    """)
    git_wrapper = textwrap.dedent("""\
        #!/bin/sh
        if [ "$1" = remote ] && [ "$2" = get-url ] && [ "$3" = origin ]; then
          printf '%s\\n' "$OSW_IT_APPROVED_ORIGIN"
          exit 0
        fi
        if [ "$1" = merge ] || [ "$1" = checkout ] || [ "$1" = switch ]; then
          printf 'git %s\\n' "$*" >> "$OSW_IT_TRACE"
        fi
        "$OSW_IT_REAL_GIT" "$@"
        status=$?
        if [ "$status" -ne 0 ]; then
          printf 'git failed exit=%s command=%s\\n' "$status" "$*" >> "$OSW_IT_TRACE"
        fi
        exit "$status"
    """)
    for name, contents in (("docker", docker_wrapper), ("git", git_wrapper)):
        path = tool_dir / name
        path.write_text(contents, encoding="utf-8")
        os.chmod(path, 0o700)
        _assert(contents.splitlines()[0] == "#!/bin/sh",
                f"The {name} integration adapter lost its executable shebang")
        syntax = subprocess.run(["sh", "-n", str(path)], text=True,
                                capture_output=True, check=False)
        _assert(syntax.returncode == 0,
                f"The {name} integration adapter is invalid shell syntax")
    return docker_bin, git_bin


def _bootstrap(root: Path, target: str, payload: Path, args: list[str], env: dict[str, str],
               *, check: bool = True, timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(payload / "scripts" / "updater_bootstrap.py"),
               "--root", str(root), "--channel", "beta", "--run-update", *args]
    scoped = dict(env)
    scoped["PYTHONPATH"] = os.pathsep.join(
        (str(payload), str(root), str(root / "src"), scoped.get("PYTHONPATH", ""))
    )
    result = _run(command, cwd=root, env=scoped, timeout=timeout,
                  description="Verified one-time legacy updater bootstrap", check=False)
    active_path = root / ".opensigweave" / "updater-bootstrap-active.json"
    if active_path.is_file():
        active = json.loads(active_path.read_text(encoding="utf-8"))
        _assert(active.get("channel") == "beta" and active.get("target") == target,
                "Bootstrap activated an updater outside the verified Beta target")
    if check and result.returncode:
        raise IntegrationFailure(
            f"Verified legacy Beta update failed (exit {result.returncode})"
        )
    return result


def _root_update(root: Path, args: list[str], env: dict[str, str], *,
                 check: bool = True, timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    result = _run([str(root / "osw.sh"), "update", *args], cwd=root,
                  env=env, timeout=timeout, description="Managed Beta update", check=False)
    if check and result.returncode:
        raise IntegrationFailure(f"Managed Beta update failed (exit {result.returncode})")
    return result


def _capture_stdout(result: subprocess.CompletedProcess[str]) -> None:
    if result.stdout:
        print(result.stdout.rstrip())


def _seed_persistent_state(root: Path, config: dict[str, str]) -> dict[str, str]:
    sql = (
        "INSERT INTO signatures(id,name,scope,mode,is_active) "
        f"VALUES('{SIGNATURE_ID}','WAL legacy signature','GLOBAL','UNUSED',true)"
    )
    _exec(root, "postgres", "psql", "-v", "ON_ERROR_STOP=1", "-U", config["POSTGRES_USER"],
          "-d", config["POSTGRES_DB"], "-c", sql)
    code = (
        "import uuid; from signature_storage import SignatureFileStore; "
        f"SignatureFileStore('/data/signatures').write(uuid.UUID(hex='{SIGNATURE_VERSION}'), "
        f"'WAL Legacy', {SIGNATURE_HTML!r})"
    )
    _exec(root, "opensigweave", "python", "-c", code)
    idp_secret = secrets.token_urlsafe(40)
    CLEANUP.setdefault("secret_values", []).append(idp_secret)
    idp_code = (
        "from pathlib import Path; import hashlib,os; "
        "p=Path(os.environ['IDP_CONFIG_DIR'])/'legacy-provider.json'; "
        f"p.write_text({idp_secret!r},encoding='utf-8'); "
        "print(hashlib.sha256(p.read_bytes()).hexdigest())"
    )
    idp_hash = _exec(root, "opensigweave", "python", "-c", idp_code)
    backup_text = "OSW-TEST-01 legacy backup volume sentinel\n"
    backup_code = (
        "from pathlib import Path; import hashlib,os; "
        "p=Path(os.environ['BACKUP_LOCAL_ROOT'])/'legacy-volume-sentinel.txt'; "
        f"p.write_text({backup_text!r},encoding='utf-8'); "
        "print(hashlib.sha256(p.read_bytes()).hexdigest())"
    )
    backup_hash = _exec(root, "opensigweave", "python", "-c", backup_code)
    signature_code = (
        "from pathlib import Path; import hashlib; "
        "p=Path('/data/signatures/signatur/WAL Legacy/signature.html'); "
        "print(hashlib.sha256(p.read_bytes()).hexdigest())"
    )
    signature_hash = _exec(root, "opensigweave", "python", "-c", signature_code)
    _assert(signature_hash == _sha(SIGNATURE_HTML.encode()),
            "Legacy signature fixture was not written to the persistent signature volume")
    _assert(bool(idp_hash) and bool(backup_hash), "Persistent credential/backup fixtures were not seeded")
    return {"idp_hash": idp_hash, "backup_hash": backup_hash,
            "signature_hash": signature_hash, "idp_secret": idp_secret}


def _assert_data(root: Path, config: dict[str, str], expected: dict[str, str]) -> None:
    found = _exec(
        root, "postgres", "psql", "-At", "-v", "ON_ERROR_STOP=1", "-U",
        config["POSTGRES_USER"], "-d", config["POSTGRES_DB"], "-c",
        f"SELECT name FROM signatures WHERE id='{SIGNATURE_ID}'",
    )
    _assert(found == "WAL legacy signature", "Persistent PostgreSQL signature row was lost")
    signature_hash = _exec(
        root, "opensigweave", "python", "-c",
        "from pathlib import Path; import hashlib; "
        "p=Path('/data/signatures/signatur/WAL Legacy/signature.html'); "
        "print(hashlib.sha256(p.read_bytes()).hexdigest())",
    )
    idp_hash = _exec(
        root, "opensigweave", "python", "-c",
        "from pathlib import Path; import hashlib,os; "
        "p=Path(os.environ['IDP_CONFIG_DIR'])/'legacy-provider.json'; "
        "print(hashlib.sha256(p.read_bytes()).hexdigest())",
    )
    backup_hash = _exec(
        root, "opensigweave", "python", "-c",
        "from pathlib import Path; import hashlib,os; "
        "p=Path(os.environ['BACKUP_LOCAL_ROOT'])/'legacy-volume-sentinel.txt'; "
        "print(hashlib.sha256(p.read_bytes()).hexdigest())",
    )
    _assert(signature_hash == expected["signature_hash"], "Persistent signature file changed")
    _assert(idp_hash == expected["idp_hash"], "Persistent IdP credentials changed")
    _assert(backup_hash == expected["backup_hash"], "Persistent backup volume changed")


def _parse_env(path: Path) -> dict[str, str]:
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        result[key] = value
    return result


def _assert_original_configuration(root: Path, config: dict[str, str]) -> None:
    current = _parse_env(root / ".env")
    for key, value in config.items():
        _assert(current.get(key) == value, f"Protected configuration value changed: {key}")
    _assert((root / ".env").stat().st_mode & 0o777 == 0o600,
            "Protected .env mode changed")


def _publish_followup_commit(source: Path) -> str:
    bootstrap = source / "scripts" / "updater_bootstrap.py"
    with bootstrap.open("a", encoding="utf-8") as handle:
        handle.write("\n# Follow-up fixture revision for automatic updater refresh verification.\n")
    _git("add", "scripts/updater_bootstrap.py", cwd=source)
    _git("commit", "-q", "-m", "Advance Beta updater bootstrap fixture", cwd=source)
    sha = _git("rev-parse", "HEAD", cwd=source)
    _git("push", "-q", "origin", "beta", cwd=source)
    return sha


def run() -> None:
    _assert(sys.platform.startswith("linux"), "Docker lifecycle integration requires Linux")
    _assert(_git("cat-file", "-e", f"{LEGACY_COMMIT}^{{commit}}", cwd=REPO) == "",
            "Pre-bootstrap historical fixture commit is unavailable")
    _assert(_docker("info", "--format", "{{.ServerVersion}}", cwd=REPO).stdout.strip(),
            "Docker engine is not available")
    _docker("compose", "version", cwd=REPO)
    _assert(_image_id(LEGACY_IMAGE, cwd=REPO) is None,
            "Disposable Docker daemon already has opensigweave-source-test:local")
    _assert(_image_id(PINNED_IMAGE, cwd=REPO) is None,
            "Disposable Docker daemon already has opensigweave-beta:local")
    CLEANUP["owned_tags"] = True

    base = Path(os.environ.get("RUNNER_TEMP", str(REPO.parent / "work")))
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    trace = base / ("osw-beta-lifecycle-trace-" + secrets.token_hex(8))
    CLEANUP["trace"] = trace
    work = Path(tempfile.mkdtemp(prefix="osw-beta-lifecycle-", dir=base))
    CLEANUP["work"] = work
    with contextlib.nullcontext(work) as scratch:
        work = Path(scratch)
        tool_dir = work / "fixture-bin"
        tool_dir.mkdir(mode=0o700)
        _write_build_adapter(tool_dir)
        docker_bin, git_bin = _make_wrappers(tool_dir)
        source, root, legacy_sha, target_sha = _setup_git_fixture(work)
        payload = work / "bootstrap-payload"
        payload.mkdir(mode=0o700)
        import io
        archive = subprocess.run(
            [git_bin, "-C", str(root), "archive", "--format=tar", target_sha, "scripts"],
            cwd=root, capture_output=True, check=False, timeout=120,
        )
        if archive.returncode:
            raise IntegrationFailure("Could not export verified target updater payload")
        with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as bundle:
            bundle.extractall(payload, filter="data")

        config = _write_env(root)
        env = _fixture_environment(root, tool_dir, trace, docker_bin, git_bin, work)
        CLEANUP["root"] = root
        CLEANUP["env"] = env
        _prepare_build_context(root, env)
        initial_env_bytes = (root / ".env").read_bytes()
        initial_config = dict(config)
        build_env = dict(env)
        build_env.update({"OSW_BUILD_REVISION": legacy_sha, "OSW_BUILD_TAG": BETA_ENGINE_TAG})
        _compose(root, "--progress", "plain", "build", "opensigweave",
                 env=build_env, timeout=3600)
        legacy_image_id = _image_id(LEGACY_IMAGE, cwd=root)
        _assert(legacy_image_id and legacy_image_id.startswith("sha256:"),
                "Legacy Beta application image did not build")
        label = _docker(
            "image", "inspect", "--format",
            '{{ index .Config.Labels "org.opencontainers.image.revision" }}', LEGACY_IMAGE,
            cwd=root,
        ).stdout.strip()
        variables = _docker(
            "image", "inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}",
            LEGACY_IMAGE, cwd=root,
        ).stdout.splitlines()
        _assert(label == legacy_sha and "OSW_RELEASE_SHA=" + legacy_sha in variables
                and "OSW_RELEASE_TAG=" + BETA_ENGINE_TAG in variables,
                "Built legacy image is missing exact Beta source provenance")

        try:
            _compose(root, "up", "-d", "--no-build", "--wait", "--wait-timeout", "300",
                     env=env, timeout=600)
        except IntegrationFailure as exc:
            logs = _compose(root, "logs", "--no-color", "--timestamps", env=env,
                            timeout=120, check=False)
            detail = logs.stdout + "\n" + logs.stderr
            for secret in CLEANUP.get("secret_values", []):
                if secret:
                    detail = detail.replace(secret, "[redacted]")
            tail = "\n".join(detail.strip().splitlines()[-100:])
            raise IntegrationFailure(f"Legacy deployment did not become healthy: {exc}\n{tail}") from exc
        legacy_cid = _compose(root, "ps", "-q", "opensigweave", env=env).stdout.strip()
        _assert(bool(legacy_cid), "Isolated legacy Beta application container did not start")
        running_image = _docker("container", "inspect", "--format", "{{.Image}}", legacy_cid,
                                cwd=root).stdout.strip()
        _assert(running_image == legacy_image_id,
                "Running legacy Beta container differs from its verified local image")
        expected = _seed_persistent_state(root, config)
        postgres_cid = _compose(root, "ps", "-q", "postgres", env=env).stdout.strip()
        before_app_volumes = _volume_mounts(root, "opensigweave", env=env)
        before_db_volumes = _volume_mounts(root, "postgres", env=env)
        _assert(len(before_app_volumes) == 3 and len(before_db_volumes) == 1,
                "Unexpected number of persistent Compose volumes in the isolated install")
        _assert(not (root / ".opensigweave" / "lifecycle.json").exists(),
                "Legacy fixture unexpectedly contains lifecycle metadata")

        # A Stable request must fail before pinning or writing lifecycle state.
        channel = _bootstrap(root, target_sha, payload, ["update", "--stable"], env, check=False)
        channel_detail = channel.stdout + "\n" + channel.stderr
        for secret in CLEANUP.get("secret_values", []):
            if secret:
                channel_detail = channel_detail.replace(secret, "[redacted]")
        trace_lines = trace.read_text(encoding="utf-8").splitlines() if trace.exists() else []
        git_failures = "\n".join(line for line in trace_lines if line.startswith("git failed "))
        _assert(channel.returncode == 4,
                "Stable request did not reach the expected fail-closed lifecycle rejection "
                f"(exit={channel.returncode})\n{channel_detail.strip()}\n{git_failures}")
        _assert((root / ".env").read_bytes() == initial_env_bytes
                and not (root / ".opensigweave" / "lifecycle.json").exists()
                and _image_id(PINNED_IMAGE, cwd=root) is None,
                "Rejected Stable request changed deployment state")
        _assert(_compose(root, "ps", "-q", "postgres", env=env).stdout.strip() == postgres_cid,
                "Rejected Stable request changed the PostgreSQL container")
        print("PASS: one-time stale-updater bootstrap and unauthorized channel-switch rejection")

        # Change only the selected legacy tag to a different real Docker image.
        postgres_image = _docker("container", "inspect", "--format", "{{.Image}}",
                                 postgres_cid, cwd=root).stdout.strip()
        _docker("image", "tag", postgres_image, LEGACY_IMAGE, cwd=root)
        tampered_id = _image_id(LEGACY_IMAGE, cwd=root)
        _assert(tampered_id != legacy_image_id, "Provenance tamper fixture did not change image identity")
        tampered = _bootstrap(root, target_sha, payload, ["update", "--check"], env, check=False)
        _assert(tampered.returncode == 4, "Mismatched legacy image provenance was accepted")
        _assert(_image_id(PINNED_IMAGE, cwd=root) is None
                and (root / ".env").read_bytes() == initial_env_bytes
                and not (root / ".opensigweave" / "lifecycle.json").exists(),
                "Rejected image provenance changed deployment state")
        _docker("image", "tag", legacy_image_id, LEGACY_IMAGE, cwd=root)
        _assert(_image_id(LEGACY_IMAGE, cwd=root) == legacy_image_id,
                "Could not restore the genuine legacy image fixture")
        print("PASS: manipulated image identity rejected before migration")

        # Fail after the real Docker tag operation. The application image tag
        # and protected configuration must be restored by the migration code.
        failed_tag = work / "fail-after-image-tag"
        failed_tag.touch(mode=0o600)
        failed_env = dict(env, OSW_IT_FAIL_AFTER_TAG_MARKER=str(failed_tag))
        failed = _bootstrap(root, target_sha, payload, ["update", "--check"],
                            failed_env, check=False)
        _assert(failed.returncode != 0, "Injected image-tagging failure was ignored")
        _assert((root / ".env").read_bytes() == initial_env_bytes
                and not (root / ".opensigweave" / "lifecycle.json").exists()
                and not (root / ".opensigweave" / "beta-pin-migration.json").exists()
                and not (root / ".opensigweave" / "beta-pin-migration.env.backup").exists()
                and _image_id(PINNED_IMAGE, cwd=root) is None
                and _image_id(LEGACY_IMAGE, cwd=root) == legacy_image_id,
                "Automatic failed-migration rollback did not restore the full legacy state")
        _assert(_volume_mounts(root, "opensigweave", env=env) == before_app_volumes
                and _volume_mounts(root, "postgres", env=env) == before_db_volumes,
                "Failed migration changed persistent Docker volumes")
        _assert_data(root, config, expected)
        print("PASS: failed image-pinning migration automatically rolled back")

        # Kill the lifecycle process immediately after Docker performs the
        # actual image tag, leaving its durable transaction journal in place.
        crash_marker = work / "crash-after-image-tag"
        crash_marker.touch(mode=0o600)
        crashed = _bootstrap(
            root, target_sha, payload, ["update", "--yes", "--approve-breaking"],
            dict(env, OSW_IT_CRASH_AFTER_TAG_MARKER=str(crash_marker)), check=False,
        )
        _assert(crashed.returncode != 0, "Image-tag process-abort fixture did not terminate lifecycle")
        journal_path = root / ".opensigweave" / "beta-pin-migration.json"
        backup_path = root / ".opensigweave" / "beta-pin-migration.env.backup"
        _assert(journal_path.is_file() and backup_path.is_file()
                and stat.S_IMODE(journal_path.stat().st_mode) == 0o600
                and stat.S_IMODE(backup_path.stat().st_mode) == 0o600,
                "Process abort did not leave its protected journal and backup")
        interrupted = json.loads(journal_path.read_text(encoding="utf-8"))
        _assert(interrupted.get("stage") == "image-tagging"
                and _image_id(PINNED_IMAGE, cwd=root) == legacy_image_id,
                "Process abort did not stop between durable intent and image-tag verification")
        trace_start = len(trace.read_text(encoding="utf-8").splitlines()) if trace.exists() else 0

        # The verified one-time bootstrap command restarts the staged updater;
        # its first lifecycle action is journal recovery, after which this same
        # invocation completes migration and the ordinary Beta update.
        completed = _bootstrap(root, target_sha, payload,
                               ["update", "--yes", "--approve-breaking"], env,
                               check=True, timeout=3600)
        _capture_stdout(completed)
        _assert(not journal_path.exists() and not backup_path.exists(),
                "Successful recovery did not verify and clear migration journal/backup")
        metadata_path = root / ".opensigweave" / "lifecycle.json"
        _assert(metadata_path.is_file(), "Successful legacy adoption did not write lifecycle metadata")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        _assert(metadata.get("channel") == "beta" and metadata.get("git_commit") == target_sha,
                "Default update did not preserve Beta channel through verified migration")
        _assert(_git("rev-parse", "HEAD", cwd=root) == target_sha,
                "Regular Beta update did not fast-forward the legacy checkout")
        compose_config = json.loads(_compose(root, "config", "--format", "json", env=env).stdout)
        app_config = compose_config["services"]["opensigweave"]
        _assert(app_config.get("image") == PINNED_IMAGE and app_config.get("pull_policy") == "never",
                "Legacy Compose migration did not persist the verified local image pin")
        _assert(_image_id(PINNED_IMAGE, cwd=root) == metadata.get("image_id"),
                "Lifecycle metadata image identity differs from the verified Beta pin")
        _assert(_image_id(LEGACY_IMAGE, cwd=root) == legacy_image_id,
                "Successful migration removed or retagged the original legacy image")
        _assert(_compose(root, "ps", "-q", "postgres", env=env).stdout.strip() == postgres_cid,
                "Regular Beta update recreated PostgreSQL instead of preserving the existing database")
        _assert(_volume_mounts(root, "opensigweave", env=env) == before_app_volumes
                and _volume_mounts(root, "postgres", env=env) == before_db_volumes,
                "Regular Beta update changed persistent volume identity")
        _assert_original_configuration(root, initial_config)
        _assert_data(root, config, expected)
        trace_lines = trace.read_text(encoding="utf-8").splitlines() if trace.exists() else []
        successful_trace = trace_lines[trace_start:]
        tag_index = next((i for i, line in enumerate(successful_trace)
                          if line.startswith("docker image tag ")), None)
        merge_index = next((i for i, line in enumerate(successful_trace)
                           if line.startswith("git merge ")), None)
        build_index = next((i for i, line in enumerate(successful_trace)
                           if line.startswith("docker compose ")
                           and line.split()[-1] == "build"), None)
        _assert(tag_index is not None and merge_index is not None and build_index is not None
                and tag_index < merge_index < build_index,
                "Migration, source fast-forward and regular image build ran in an unsafe order")
        print("PASS: interrupted migration recovered, pinned image, and completed real Beta update")

        # A second ordinary invocation requires no one-time bootstrap or other
        # administrator action and leaves every persistent sentinel intact.
        repeated = _root_update(root, ["--yes"], env, check=True, timeout=3600)
        _capture_stdout(repeated)
        _assert(_git("rev-parse", "HEAD", cwd=root) == target_sha,
                "Repeated same-channel update changed the installed source unexpectedly")
        _assert_original_configuration(root, initial_config)
        _assert_data(root, config, expected)
        _assert(_volume_mounts(root, "opensigweave", env=env) == before_app_volumes
                and _volume_mounts(root, "postgres", env=env) == before_db_volumes,
                "Repeated update changed persistent volume identity")
        print("PASS: repeated `./osw.sh update` preserved database, signatures, credentials, config and volumes")

        # Publish one more exact Beta commit changing updater code. The regular
        # installed entrypoint must verify and activate it before updating.
        followup_sha = _publish_followup_commit(source)
        followup = _root_update(root, ["--yes", "--approve-breaking"], env,
                                check=True, timeout=3600)
        _capture_stdout(followup)
        _assert(_git("rev-parse", "HEAD", cwd=root) == followup_sha,
                "Follow-up update did not install the new approved Beta source")
        followup_image_id = _image_id(PINNED_IMAGE, cwd=root)
        _assert(bool(followup_image_id), "Follow-up Beta image is unavailable")
        active_path = root / ".opensigweave" / "updater-bootstrap-active.json"
        _assert(active_path.is_file(), "Follow-up updater refresh did not retain a verifiable activation record")
        active = json.loads(active_path.read_text(encoding="utf-8"))
        _assert(active.get("channel") == "beta" and active.get("target") == followup_sha,
                "Updater bootstrap staged a different source revision or channel")
        _assert_original_configuration(root, initial_config)
        _assert_data(root, config, expected)
        _assert(_volume_mounts(root, "opensigweave", env=env) == before_app_volumes
                and _volume_mounts(root, "postgres", env=env) == before_db_volumes,
                "Updater follow-up changed persistent volume identity")
        # Retire the verified toolchain only on the next normal invocation,
        # after it sees that the source checkout now contains the staged SHA.
        _root_update(root, ["--yes"], env, check=True, timeout=3600)
        _assert(not active_path.exists(), "Completed updater activation was not safely retired")
        _assert_data(root, config, expected)
        print("PASS: follow-on update refreshed the verified updater automatically")

        print("PASS: all legacy Beta Docker lifecycle scenarios used a real isolated Compose deployment")
        print(f"Verified fixture revisions: legacy={legacy_sha}, beta={target_sha}, follow-up={followup_sha}")

def _cleanup() -> None:
    root = CLEANUP.get("root")
    env = CLEANUP.get("env")
    if isinstance(root, Path) and root.exists() and isinstance(env, dict):
        _compose(root, "down", "--volumes", "--remove-orphans", env=env,
                 timeout=600, check=False)
        if CLEANUP.get("owned_tags"):
            for ref in (LEGACY_IMAGE, PINNED_IMAGE):
                if _image_id(ref, cwd=root) is not None:
                    _docker("image", "rm", ref, cwd=root, check=False)
    work = CLEANUP.get("work")
    if isinstance(work, Path):
        shutil.rmtree(work, ignore_errors=True)
    trace = CLEANUP.get("trace")
    if isinstance(trace, Path):
        trace.unlink(missing_ok=True)
    CLEANUP.clear()


def main() -> int:
    try:
        run()
        return 0
    except IntegrationFailure as exc:
        print(f"[FAIL] Legacy Beta Docker lifecycle integration: {exc}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired as exc:
        print(f"[FAIL] Legacy Beta Docker lifecycle integration: timed out during {exc.cmd[0]}",
              file=sys.stderr)
        return 1
    finally:
        _cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
