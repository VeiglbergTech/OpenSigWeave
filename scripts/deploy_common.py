"""Shared, dependency-free host helpers for the OpenSigWeave deployment tools."""
from __future__ import annotations

import fcntl
import ipaddress
import json
import os
from pathlib import Path
import platform
import queue
import re
import shutil
import socket
import stat
import subprocess
import threading
import sys
import time
from contextlib import contextmanager
from http.client import HTTPConnection

def _runtime_root() -> Path:
    """Honor alternate roots only for an active, private bootstrap toolchain."""
    default = Path(__file__).resolve().parents[1]
    target = os.environ.get("OSW_UPDATER_BOOTSTRAP_TARGET")
    if not target:
        return default
    requested = os.environ.get("OSW_ROOT")
    code = os.environ.get("OSW_CODE_ROOT")
    if (not requested or not code or not re.fullmatch(r"[a-f0-9]{40}", target)):
        raise RuntimeError("Invalid updater bootstrap runtime")
    root = Path(requested).resolve()
    expected_code = root / ".opensigweave" / "updater-toolchains" / target
    if Path(code).resolve() != expected_code:
        raise RuntimeError("Updater bootstrap code root does not match its installation")
    state = root / ".opensigweave"
    active = state / "updater-bootstrap-active.json"
    try:
        if (state.is_symlink() or state.stat().st_mode & 0o077
                or state.stat().st_uid != os.geteuid() or active.is_symlink()):
            raise ValueError("unsafe bootstrap state")
        fd = os.open(active, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            metadata = os.fstat(fd)
            if (not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o600
                    or metadata.st_size > 8192):
                raise ValueError("invalid activation file")
            with os.fdopen(fd, "r", encoding="utf-8") as stream:
                fd = -1
                record = json.load(stream)
        finally:
            if fd != -1:
                os.close(fd)
        if (not isinstance(record, dict) or record.get("format") != "osw-updater-active-v1"
                or record.get("target") != target or record.get("channel") not in ("beta", "main")):
            raise ValueError("activation record mismatch")
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        raise RuntimeError("Updater bootstrap activation is invalid") from exc
    return root


ROOT = _runtime_root()
CHANNELS = ("dev", "beta", "main")
_LOCK_STATE = threading.local()
_INHERITED_LOCK_ENV = "OSW_DEPLOYMENT_LOCK_FD"
_REPORTED_FINDINGS_ENV = "OSW_REPORTED_FINDINGS"
BETA_ENGINE_TAG = "2026.12-beta"  # Compatibility line for protected beta source builds.
CONFIG_KEYS = (
    "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD", "DATABASE_URL",
    "SIGNATURE_STORAGE_PATH", "APP_BIND_ADDRESS", "APP_PORT",
    "SECRET_KEY", "ENGINE_API_KEY", "MANAGEMENT_API_KEY",
    "STALWART_HOOK_TOKEN", "APP_ALLOWED_HOSTS", "LOCAL_ADMIN_EMAIL",
    "LOCAL_ADMIN_PASSWORD_HASH", "LOCAL_ADMIN_BOOTSTRAP_HASH", "LOGIN_RATE_LIMIT",
    "AUTH_CALLBACK_RATE_LIMIT", "ENGINE_RATE_LIMIT", "TRUSTED_PROXY_CIDRS",
)
VERSION_RE = re.compile(r"\d+")


class DeploymentError(Exception):
    def __init__(self, message: str, code: int = 2):
        super().__init__(message)
        self.code = code


def info(message: str) -> None:
    print(f"[INFO] {message}", flush=True)


def ok(message: str) -> None:
    print(f"[ OK ] {message}", flush=True)


def warn(message: str) -> None:
    print(f"[WARN] {message}", flush=True)


def _reported_findings() -> dict[str, str]:
    try:
        value = json.loads(os.environ.get(_REPORTED_FINDINGS_ENV, "{}"))
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _record_finding(topic: str, message: str | None) -> bool:
    """Remember the latest finding for a topic; return whether it changed."""
    findings = _reported_findings()
    if findings.get(topic) == message:
        return False
    if message is None:
        findings.pop(topic, None)
    else:
        findings[topic] = message
    # The managers run as child processes of the lifecycle command. The
    # environment carries fixed, non-secret messages for this invocation only.
    os.environ[_REPORTED_FINDINGS_ENV] = json.dumps(findings, sort_keys=True)
    return True


def _report_finding(topic: str, message: str | None, emit) -> None:
    """Print a new or changed finding once. Callers always run the check."""
    if _record_finding(topic, message) and message is not None:
        emit(message)


def _local_admin_database_state() -> str:
    """Return only whether the web-provisioned local administrator exists."""
    probe = (
        "from sqlalchemy import text\n"
        "from database import engine\n"
        "with engine.connect() as connection:\n"
        "    exists = connection.execute(text('SELECT EXISTS "
        "(SELECT 1 FROM local_admin WHERE id = 1)')).scalar()\n"
        "print('present' if exists else 'absent')"
    )
    try:
        output = compose(
            "exec", "-T", "opensigweave", "python", "-c", probe, timeout=30
        ).strip().lower()
    except DeploymentError:
        # Unavailable or inconclusive DB state must not be reported as disabled.
        return "unknown"
    return output if output in {"present", "absent"} else "unknown"


def _local_admin_finding(env: dict[str, str]) -> str | None:
    state = _local_admin_database_state()
    if state == "present":
        return None
    if state == "absent":
        if env.get("LOCAL_ADMIN_PASSWORD_HASH"):
            return None
        return "Local administrator login is disabled; ensure an external identity provider remains available"
    return "Local administrator status is unknown; database account check could not be completed"


def _health_finding(env: dict[str, str]) -> str:
    if env.get("APP_WEB_MODE") == "native":
        return "Native HTTPS, PostgreSQL, Alembic and storage checks passed"
    return "PostgreSQL, application, Alembic, signature and IDP storage checks passed"


def note_manager_findings(env: dict[str, str]) -> None:
    """Adopt findings a successful child manager has already printed."""
    _record_finding("local-admin", _local_admin_finding(env))
    _record_finding("health", _health_finding(env))


def run(*args: str, timeout: int = 300, cwd: Path | None = None) -> str:
    """Never echo arguments or captured stderr; they may contain credentials."""
    # Resolve ROOT when the command is run. The bootstrap imports this module
    # from a temporary verified toolchain, then points ROOT at the existing
    # installation before running Git admission checks. A default argument
    # bound at import time would keep using the temporary toolchain directory.
    if cwd is None:
        cwd = ROOT
    try:
        completed = subprocess.run(
            list(args), cwd=cwd, capture_output=True, text=True, timeout=timeout,
            # Every call through this helper is a captured, noninteractive
            # host probe. In particular, Compose exec's -T disables pseudo-TTY
            # allocation but still attaches stdin by default. Leaving stdin
            # inherited lets a preflight container command consume an answer
            # typed for the updater's later confirmation prompt.
            stdin=subprocess.DEVNULL, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DeploymentError(f"Cannot run {args[0]} (missing or timed out)", 3) from exc
    if completed.returncode:
        raise DeploymentError(
            f"{args[0]} failed (exit {completed.returncode}); check its service logs securely", 3
        )
    return completed.stdout.strip()


def _compose_build_phase(line: str) -> str | None:
    """Return only a safe phase label or a step count reported by BuildKit."""
    clean = line.strip()
    match = re.match(r"^#\d+\s+\[([^\]]+)\]\s*(.*)$", clean)
    if match:
        stage, detail = match.groups()
        step = re.search(r"(?<!\d)(\d+)/(\d+)(?!\d)", stage)
        if step:
            current, total = map(int, step.groups())
            if total > 0 and 0 <= current <= total:
                return f"BuildKit step {current}/{total}"
        description = f"{stage} {detail}".lower()
        if any(value in description for value in (
            "load build definition", "load .dockerignore", "load build context",
        )):
            return "Preparing build context"
        if any(value in description for value in (
            "load metadata", "resolve image config", "pulling from",
        )):
            return "Resolving base image"
        if any(value in description for value in (
            "importing cache", "load cache",
        )):
            return "Loading build cache"
        if any(value in description for value in (
            "exporting", "naming to", "unpacking to",
        )):
            return "Finalizing image"
        return "Building image"
    if re.match(r"^\[\+\]\s+Building\b", clean, re.IGNORECASE):
        return "Building image"
    if re.match(r"^#\d+\s+(?:DONE|CACHED)\b", clean, re.IGNORECASE):
        return "Finalizing image"
    return None


def run_with_progress(*args: str, timeout: int = 300, cwd: Path | None = None) -> str:
    """Drain build output privately while showing a compact, safe progress view."""
    if cwd is None:
        cwd = ROOT
    command = args[0] if args else "command"
    started = time.monotonic()
    stream = sys.stdout
    interactive = bool(getattr(stream, "isatty", lambda: False)())
    phases: queue.Queue[str | None] = queue.Queue()
    try:
        process = subprocess.Popen(
            list(args), cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
        )
    except OSError as exc:
        raise DeploymentError(f"Cannot run {command} (missing or timed out)", 3) from exc

    def drain_output() -> None:
        try:
            if process.stdout is not None:
                for output_line in process.stdout:
                    # Build output can contain private values. Only parsed,
                    # allow-listed phase labels are ever written to the CLI.
                    phases.put(output_line)
        finally:
            phases.put(None)

    reader = threading.Thread(target=drain_output, daemon=True)
    reader.start()
    phase = "Waiting for Docker/BuildKit"
    spinner_chars = "|/-\\"
    spinner_index = 0
    last_render = started
    last_text_update = started - 5.0
    if not interactive:
        print(f"Build progress: {phase}; elapsed 0s", file=stream, flush=True)

    def render_interactive(now: float) -> None:
        nonlocal spinner_index, last_render
        elapsed = max(0, int(now - started))
        marker = spinner_chars[spinner_index % len(spinner_chars)]
        spinner_index += 1
        stream.write(f"\rBuild {marker} {phase}; elapsed {elapsed}s")
        stream.flush()
        last_render = now

    if interactive:
        render_interactive(started)

    try:
        while True:
            now = time.monotonic()
            remaining = timeout - (now - started)
            if remaining <= 0:
                raise subprocess.TimeoutExpired(args, timeout)
            try:
                line = phases.get(timeout=min(1.0, remaining))
            except queue.Empty:
                now = time.monotonic()
                if interactive and now - last_render >= 1.0:
                    render_interactive(now)
                elif not interactive and now - last_text_update >= 15.0:
                    elapsed = max(0, int(now - started))
                    print(f"Build progress: {phase}; elapsed {elapsed}s", file=stream, flush=True)
                    last_text_update = now
                continue
            if line is None:
                break
            next_phase = _compose_build_phase(line)
            if next_phase and next_phase != phase:
                phase = next_phase
                now = time.monotonic()
                if interactive:
                    render_interactive(now)
                elif now - last_text_update >= 5.0:
                    elapsed = max(0, int(now - started))
                    print(f"Build progress: {phase}; elapsed {elapsed}s", file=stream, flush=True)
                    last_text_update = now
            elif interactive and time.monotonic() - last_render >= 1.0:
                render_interactive(time.monotonic())
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise subprocess.TimeoutExpired(args, timeout)
        return_code = process.wait(timeout=remaining)
    except subprocess.TimeoutExpired as exc:
        try:
            process.kill()
        except OSError:
            pass
        process.wait()
        reader.join()
        raise DeploymentError(f"Cannot run {command} (missing or timed out)", 3) from exc
    except BaseException:
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
        process.wait()
        reader.join()
        raise
    finally:
        reader.join()
        if interactive:
            stream.write("\r\033[K")
            stream.flush()
    if return_code:
        raise DeploymentError(
            f"{command} failed (exit {return_code}); check its service logs securely", 3
        )
    return ""


def git(*args: str) -> str:
    return run("git", *args, timeout=120)


def docker(*args: str, timeout: int = 600) -> str:
    return run("docker", *args, timeout=timeout)


def _compose_file_args() -> list[str]:
    # CI can supply an explicit complete Compose configuration.
    if os.environ.get("COMPOSE_FILE"):
        return []
    files = ["-f", "compose.yaml"]
    env_path = ROOT / ".env"
    if env_path.is_file() and not env_path.is_symlink():
        settings = parse_env(env_path)
        if settings.get("APP_WEB_MODE") == "native":
            files.extend(["-f", "compose.native-https.yaml"])
    # On dev/beta unreleased source is built only by an explicit overlay.
    if current_channel() in ("dev", "beta"):
        files.extend(["-f", "compose.build.yaml"])
    return files


def _compose_has_local_build(args: tuple[str, ...]) -> bool:
    return bool(args) and (
        args[0] == "build"
        or (args[0] == "up" and "--build" in args and "--no-build" not in args)
    )


def compose(*args: str, timeout: int = 600) -> str:
    files = _compose_file_args()
    if _compose_has_local_build(args):
        return run_with_progress(
            "docker", "compose", "--progress=plain", "--ansi=never",
            *files, *args, timeout=timeout,
        )
    return docker("compose", *files, *args, timeout=timeout)


GHCR_REPO = "ghcr.io/veiglbergtech/opensigweave"


def release_image_ref(env: dict[str, str]) -> str:
    configured = env.get("OSW_IMAGE_TAG")
    if bundle_mode():
        try:
            from release_bundle import TAG
        except ModuleNotFoundError:
            from scripts.release_bundle import TAG
        if not isinstance(configured, str) or not TAG.fullmatch(configured):
            raise DeploymentError("A verified stable release requires an explicit stable OSW_IMAGE_TAG", 4)
    tag = configured or "alpha"  # Legacy Git checkout default; never used by bundle mode.
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag):
        raise DeploymentError("Invalid OSW_IMAGE_TAG; use a published release tag", 4)
    return f"{GHCR_REPO}:{tag}"


def verify_release_image(env: dict[str, str], revision: str) -> None:
    """Require release-specific tag, OCI revision/version and build-time identity.

    This proves the locally pulled image matches the selected release metadata;
    it is NOT the separately required GHCR registry manifest-digest gate (#36).
    """
    from release_target import TAG
    tag = env.get("OSW_IMAGE_TAG", "")
    if not isinstance(tag, str) or not TAG.fullmatch(tag) or tag in ("alpha", "beta"):
        raise DeploymentError("Main requires an exact published version tag, not a mutable channel alias", 4)
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise DeploymentError("Invalid approved release revision", 4)
    image = release_image_ref(env)
    actual = docker("image", "inspect", "--format",
                    '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
                    image).strip()
    version = docker("image", "inspect", "--format",
                     '{{ index .Config.Labels "org.opencontainers.image.version" }}',
                     image).strip()
    environment = docker("image", "inspect", "--format",
                         '{{range .Config.Env}}{{println .}}{{end}}', image).splitlines()
    if (actual != revision or version != tag or
            "OSW_RELEASE_SHA=" + revision not in environment or
            "OSW_RELEASE_TAG=" + tag not in environment):
        raise DeploymentError(
            "Published GHCR image metadata differs from approved release tag/revision; "
            "refusing to start or migrate.", 4
        )


def verify_running_release_container(env: dict[str, str]) -> None:
    """The actual Compose container must use the exact locally verified image ID."""
    image = release_image_ref(env)
    image_id = docker("image", "inspect", "--format", "{{.Id}}", image).strip()
    cid = compose("ps", "-q", "opensigweave").strip()
    if not cid or not re.fullmatch(r"[0-9a-f]{12,64}", cid):
        raise DeploymentError("Cannot identify the running OpenSigWeave container", 6)
    running_id = docker("container", "inspect", "--format", "{{.Image}}", cid).strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
        raise DeploymentError("Cannot verify the exact pulled image ID", 6)
    if running_id != image_id:
        raise DeploymentError("Running container does not use the verified GHCR image", 6)


def parse_env(path: Path) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise DeploymentError(f"Configuration is missing or a symlink: {path}")
    if path.name == ".env" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise DeploymentError("Insecure .env permissions; run chmod 600 .env", 4)
    result: dict[str, str] = {}
    for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"(?:export\s+)?([A-Za-z_][A-Za-z_0-9]*)\s*=\s*(.*)", line)
        if not match:
            raise DeploymentError(f"Invalid environment line {index} in {path}")
        key, value = match.groups()
        if key in result:
            raise DeploymentError(f"Duplicate environment key {key} in {path}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        result[key] = value
    return result


def dotenv_quote(value: str) -> str:
    if any(c in value for c in '\r\n"\\'):
        raise DeploymentError("Unsafe configuration character")
    return '"' + value + '"'


def bundle_mode() -> bool:
    """A verified minimal main installer has no Git checkout."""
    return (ROOT / ".opensigweave-release.json").exists()


def _bundle_manifest() -> dict:
    try:
        from release_bundle import read_manifest
    except ModuleNotFoundError:
        from scripts.release_bundle import read_manifest
    try:
        return read_manifest(ROOT)
    except (ValueError, OSError, KeyError) as exc:
        raise DeploymentError("Unverified or damaged minimal release package", 4) from exc


def current_channel() -> str:
    if bundle_mode():
        return "main"
    branch = git("symbolic-ref", "--quiet", "--short", "HEAD")
    if branch not in CHANNELS:
        raise DeploymentError(f"Unsupported checkout channel: {branch}", 4)
    return branch


def current_sha() -> str:
    if bundle_mode():
        return _bundle_manifest()["revision"]
    return git("rev-parse", "--verify", "HEAD")


def pristine() -> None:
    if bundle_mode():
        _bundle_manifest()
        return
    if git("status", "--porcelain", "--untracked-files=no"):
        raise DeploymentError("Tracked Git changes exist; commit or move them before updating", 4)
    if git("rev-parse", "--is-shallow-repository") == "true":
        raise DeploymentError("Shallow checkout: unshallow it manually before updating", 4)
    origin = git("remote", "get-url", "origin")
    permitted = (
        "https://github.com/VeiglbergTech/OpenSigWeave.git",
        "https://github.com/VeiglbergTech/OpenSigWeave",
        "git@github.com:VeiglbergTech/OpenSigWeave.git",
        "ssh://git@github.com/VeiglbergTech/OpenSigWeave.git",
    )
    if origin not in permitted:
        raise DeploymentError("Git origin is not the approved OpenSigWeave repository", 4)


def remote_sha(channel: str) -> str:
    result = git("ls-remote", "--exit-code", "origin", f"refs/heads/{channel}")
    parts = result.split()
    if len(parts) != 2 or not re.fullmatch("[0-9a-f]{40,64}", parts[0]):
        raise DeploymentError("Cannot validate remote branch head", 4)
    return parts[0]


def system_checks() -> None:
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "aarch64"):
        raise DeploymentError("A supported Linux x86_64/aarch64 host is required", 4)
    # The approved Tumbleweed release image is intended to publish an
    # AMD64/ARM64 manifest. Keep independent kernel/architecture checks and
    # let Docker validate actual registry platform availability.
    # This applies to the host installer, not to the app container OS.
    required_programs = ("python3", "docker") if bundle_mode() else ("git", "python3", "docker")
    for program in required_programs:
        if not shutil.which(program):
            raise DeploymentError(f"Missing dependency: {program}", 4)
    for label, command, minimum in (
        ("Docker Engine", ("docker", "--version"), (24, 0)),
        ("Docker Compose", ("docker", "compose", "version", "--short"), (2, 20)),
    ):
        version = run(*command)
        match = VERSION_RE.findall(version)
        if len(match) < 2 or tuple(map(int, match[:2])) < minimum:
            raise DeploymentError(f"{label} >= {'.'.join(map(str, minimum))} required; found {version}", 4)
    docker("info", "--format", "{{.ServerVersion}}")
    disk = shutil.disk_usage(ROOT)
    if disk.free < 6 * 1024**3:
        raise DeploymentError("At least 6 GiB free disk space required (more for backups)", 4)
    memory_kib = 0
    with Path("/proc/meminfo").open() as handle:
        for line in handle:
            if line.startswith("MemTotal:"):
                memory_kib = int(line.split()[1])
                break
    if memory_kib < 2 * 1024**2:
        raise DeploymentError("At least 2 GiB RAM required", 4)
    ok("Linux, Docker, Compose, Python, permissions, memory and disk checks passed"
       + (" (Git-free verified release package)" if bundle_mode() else " (Git source checkout)"))


MIN_UPDATE_FREE_BYTES = 6 * 1024**3


def verify_upgrade_storage_and_project(*, env: dict[str, str],
                                       app_id: str, db_id: str,
                                       mounts: list[dict],
                                       db_mounts: list[dict]) -> None:
    """Pre-migration read-only check of actual Compose ownership and disk space.

    Docker may keep named volumes on a different filesystem from the
    application checkout. Never infer that sufficient checkout space means
    PostgreSQL or signature volumes have enough room.
    """
    raw = compose("config", "--format", "json")
    try:
        project = json.loads(raw)["name"]
    except (ValueError, KeyError, TypeError) as exc:
        raise DeploymentError("Cannot verify effective Docker Compose project name", 6) from exc
    if not isinstance(project, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project):
        raise DeploymentError("Invalid effective Docker Compose project name", 6)
    if env.get("COMPOSE_PROJECT_NAME") and env["COMPOSE_PROJECT_NAME"] != project:
        raise DeploymentError("Effective Compose project differs from protected .env", 6)
    for cid in (app_id, db_id):
        raw_labels = docker("inspect", "--format", "{{json .Config.Labels}}", cid)
        try:
            labels = json.loads(raw_labels)
        except (ValueError, TypeError) as exc:
            raise DeploymentError("Cannot verify Docker Compose container ownership", 6) from exc
        if not isinstance(labels, dict) or labels.get("com.docker.compose.project") != project:
            raise DeploymentError("Running container belongs to a different Compose project", 6)
    root = docker("info", "--format", "{{.DockerRootDir}}").strip()
    candidates = [Path(root)]
    for mount in (*mounts, *db_mounts):
        if mount.get("Type") != "volume":
            continue
        name, source = mount.get("Name"), mount.get("Source")
        if not isinstance(name, str) or not name.startswith(project + "_"):
            raise DeploymentError("Unexpected or foreign Docker named volume", 6)
        if not isinstance(source, str):
            raise DeploymentError("Docker volume source cannot be verified", 6)
        candidates.append(Path(source))
    docker_root = Path(root)
    if not docker_root.is_absolute() or docker_root.is_symlink() or not docker_root.is_dir():
        raise DeploymentError("Docker storage root is unavailable on the updater host", 6)
    for location in candidates:
        if not location.is_absolute() or location.is_symlink():
            raise DeploymentError("Docker volume source path is unsafe", 6)
        # Standard Docker named volumes live below DockerRootDir. The host
        # operator may have Docker socket permissions but not root-only search
        # permission in /var/lib/docker/volumes. The daemon-owned root and
        # Compose ownership are independently verified above.
        if location != docker_root and location.is_relative_to(docker_root):
            continue
        if not location.is_dir():
            raise DeploymentError("External Docker volume source is unavailable", 6)
        try:
            free = shutil.disk_usage(location).free
        except OSError as exc:
            raise DeploymentError("Cannot measure Docker volume storage capacity", 6) from exc
        if free < MIN_UPDATE_FREE_BYTES:
            raise DeploymentError(
                "Insufficient free disk on Docker/volume filesystem (6 GiB minimum); "
                "no files, containers or database were changed", 6
            )
    ok("Effective Compose project, owned data volumes and Docker storage headroom verified")


def validate_config(env: dict[str, str]) -> None:
    import sys
    sys.path.insert(0, str(ROOT))
    sys.path.insert(1, str(ROOT / "src"))
    from auth_config import is_valid_email, is_valid_password_hash

    required = ("POSTGRES_PASSWORD", "SECRET_KEY", "ENGINE_API_KEY", "APP_ALLOWED_HOSTS")
    for key in required:
        if not env.get(key) or "REPLACE_" in env[key]:
            raise DeploymentError(f"Missing or placeholder value: {key}", 4)
    if len(set(env[key] for key in ("POSTGRES_PASSWORD", "SECRET_KEY", "ENGINE_API_KEY"))) != 3:
        raise DeploymentError("Database and application secrets must be independent", 4)
    if any(len(env[key]) < 32 for key in ("POSTGRES_PASSWORD", "SECRET_KEY", "ENGINE_API_KEY")):
        raise DeploymentError("Application secrets must contain at least 32 characters", 4)
    # The existing application permits OIDC/LDAP-only deployments without a
    # local administrator. Never create or rotate a local password during updates.
    # Fresh installations still provision an emergency local administrator.
    email = env.get("LOCAL_ADMIN_EMAIL", "")
    admin_hash = env.get("LOCAL_ADMIN_PASSWORD_HASH", "")
    if admin_hash and (not is_valid_email(email) or not is_valid_password_hash(admin_hash)):
        raise DeploymentError("Invalid local administrator email or scrypt hash", 4)
    if email and not is_valid_email(email):
        raise DeploymentError("Invalid local administrator email", 4)
    _report_finding("local-admin", _local_admin_finding(env), warn)
    hosts = env["APP_ALLOWED_HOSTS"].split(",")
    if not hosts or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", x) for x in hosts):
        raise DeploymentError("APP_ALLOWED_HOSTS must contain explicit hostnames", 4)
    proxies = env.get("TRUSTED_PROXY_CIDRS", "")
    if proxies:
        for item in proxies.split(","):
            try:
                network = ipaddress.ip_network(item.strip(), strict=False)
            except ValueError as exc:
                raise DeploymentError("TRUSTED_PROXY_CIDRS must contain only IP addresses/CIDRs", 4) from exc
            if network.prefixlen == 0:
                raise DeploymentError("TRUSTED_PROXY_CIDRS must not trust every address (/0)", 4)
    bind = env.get("APP_BIND_ADDRESS", "0.0.0.0")  # nosec B104 - validated explicit bind setting
    try:
        ipaddress.ip_address(bind)
        port = int(env.get("APP_PORT", "8085"))
    except ValueError as exc:
        raise DeploymentError("Invalid bind IP or application port", 4) from exc
    mode = env.get("APP_WEB_MODE", "proxy")
    if mode not in ("proxy", "native"):
        raise DeploymentError("APP_WEB_MODE must be proxy or native", 4)
    if mode == "native":
        try:
            http = int(env["APP_HTTP_PORT"])
            https = int(env["APP_HTTPS_PORT"])
        except (ValueError, KeyError) as exc:
            raise DeploymentError("Native HTTPS requires numeric APP_HTTP_PORT and APP_HTTPS_PORT", 4) from exc
        if not (1 <= http <= 65535 and 1 <= https <= 65535) or http == https or http != port:
            raise DeploymentError("Native HTTPS ports must be different and APP_PORT must match HTTP", 4)
        if env.get("APP_DOCKER_BIND_ADDRESS") != (f"[{bind}]" if ":" in bind else bind):
            raise DeploymentError("Native HTTPS Docker bind address does not match APP_BIND_ADDRESS", 4)
        if env.get("COMPOSE_FILE") != "compose.yaml:compose.native-https.yaml":
            raise DeploymentError("Native HTTPS must include the verified Compose overlay", 4)
        if env.get("SESSION_COOKIE_SECURE", "true").lower() in ("false", "0", "no"):
            raise DeploymentError("Native HTTPS cannot disable secure session cookies", 4)
    elif not 1024 <= port <= 65535:
        raise DeploymentError("Application port must be between 1024 and 65535", 4)


@contextmanager
def exclusive_lock():
    lock_directory = ROOT / (".opensigweave" if bundle_mode() else ".git")
    if bundle_mode():
        if lock_directory.is_symlink():
            raise DeploymentError("Unsafe release state directory", 5)
        lock_directory.mkdir(mode=0o700, exist_ok=True)
        if lock_directory.stat().st_mode & 0o077:
            raise DeploymentError("Release state directory must have permissions 0700", 5)
    lock_path = lock_directory / "opensigweave-deployment.lock"
    if lock_path.is_symlink():
        raise DeploymentError("Unsafe deployment lock path", 4)
    # Nested lifecycle helpers in this process share the original locked open
    # file description. This also avoids self-deadlock in helper call chains.
    depth = getattr(_LOCK_STATE, "depth", 0)
    if depth:
        _LOCK_STATE.depth = depth + 1
        try:
            yield
        finally:
            _LOCK_STATE.depth -= 1
        return
    # The lifecycle parent passes the held descriptor explicitly to its
    # updater child. Verify it names this installation's lock before reusing
    # the inherited flock; never trust an environment variable alone.
    inherited = os.environ.get(_INHERITED_LOCK_ENV)
    if inherited is not None:
        try:
            fd = int(inherited)
            expected = lock_path.stat()
            actual = os.fstat(fd)
            if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino):
                raise ValueError("different lock file")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (ValueError, OSError) as exc:
            raise DeploymentError("Invalid inherited deployment lock", 5) from exc
        yield
        return
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise DeploymentError("Another installation or update is running", 5) from exc
        _LOCK_STATE.depth = 1
        _LOCK_STATE.fd = fd
        yield
    finally:
        _LOCK_STATE.depth = 0
        _LOCK_STATE.fd = None
        os.close(fd)


def service_state(name: str) -> dict:
    container = compose("ps", "-q", name)
    if not container:
        raise DeploymentError(f"Container missing: {name}", 6)
    raw = docker("inspect", "--format", "{{json .State}}", container)
    state = json.loads(raw)
    if not state.get("Running") or (state.get("Health") or {}).get("Status") != "healthy":
        raise DeploymentError(f"Container not healthy: {name}", 6)
    return state


def check_migration() -> str:
    current = compose("exec", "-T", "opensigweave", "alembic", "current")
    heads = compose("exec", "-T", "opensigweave", "alembic", "heads")
    revision = current.split()[0] if current else ""
    expected = heads.split()[0] if heads else ""
    if not revision or revision != expected:
        raise DeploymentError(f"Alembic revision mismatch: current={revision}, head={expected}", 6)
    return revision


def healthcheck(env: dict[str, str]) -> None:
    try:
        _verify_health(env)
    except Exception:
        # A recovery after a failure is a new finding and must be visible.
        _record_finding("health", None)
        raise
    _report_finding("health", _health_finding(env), ok)


def _verify_health(env: dict[str, str]) -> None:
    service_state("postgres")
    service_state("opensigweave")
    check_migration()
    bind = env.get("APP_BIND_ADDRESS", "0.0.0.0")  # nosec B104 - validated explicit bind setting
    parsed = ipaddress.ip_address(bind)
    address = ("::1" if parsed.version == 6 else "127.0.0.1") if parsed.is_unspecified else bind
    port = int(env.get("APP_PORT", "8085"))
    if env.get("APP_WEB_MODE") == "native":
        # Verify the HTTPS readiness endpoint from inside its container against
        # the persisted self-signed certificate. Never disable TLS verification.
        probe = (
            "import os,ssl,urllib.request;"
            "context=ssl.create_default_context(cafile='/app/tls/server.crt');"
            "host=os.environ['APP_ALLOWED_HOSTS'].split(',')[0].strip();"
            "req=urllib.request.Request('https://127.0.0.1:8443/readyz',headers={'Host':host});"
            "response=urllib.request.urlopen(req,timeout=10,context=context);"
            "assert response.status==200;response.close()"
        )
        compose("exec", "-T", "opensigweave", "python", "-c", probe)
        compose("exec", "-T", "opensigweave", "test", "-d", "/data/signatures")
        compose("exec", "-T", "opensigweave", "test", "-d", "/app/.idp")
        return
    # Legacy external reverse-proxy mode retains its original HTTP readiness probe.
    connection = HTTPConnection(address, port, timeout=10)
    try:
        # /login redirects to /setup before the first administrator exists;
        # use the dependency-readiness endpoint for both first installs and
        # subsequent updates instead of treating a valid redirect as failure.
        connection.request("GET", "/readyz", headers={"Host": env["APP_ALLOWED_HOSTS"].split(",")[0]})
        response = connection.getresponse()
        if response.status != 200:
            raise DeploymentError("Application readiness endpoint is not healthy", 6)
        response.read(512)
    except (OSError, ValueError) as exc:
        raise DeploymentError("Cannot reach the application login endpoint", 6) from exc
    finally:
        connection.close()
    compose("exec", "-T", "opensigweave", "test", "-d", "/data/signatures")
    compose("exec", "-T", "opensigweave", "test", "-d", "/app/.idp")
