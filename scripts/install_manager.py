"""Low-touch first install, healthy-install detection and safe partial resume."""
from __future__ import annotations

import argparse
import os
import secrets
import socket
import sys

from deploy_common import (
    ROOT, DeploymentError, CHANNELS, BETA_ENGINE_TAG, compose, current_channel, current_sha,
    exclusive_lock, healthcheck, info, ok, parse_env, pristine, service_state, git,
    system_checks, validate_config, warn, verify_release_image,
    verify_running_release_container, bundle_mode,
)
from config_manager import ENV, create_config, migrate_config, _available
from native_ports import docker_bindings, port_free
from release_target import latest_release, release_tag_sha
from update_manager import pin_release_image_tag, ensure_no_incomplete_update


def port_available(bind: str, port: int) -> bool:
    # Share the safe loopback-only wildcard probe with initial configuration.
    return _available(bind, port)


def _beta_rehearsal_project(*, explicit: bool) -> str:
    """Fresh beta installs must not reuse the default/production Compose namespace."""
    if not explicit:
        raise DeploymentError(
            "Fresh beta installation requires --disposable-rehearsal on a dedicated test host", 4)
    if any(os.environ.get(key) for key in ("COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST",
                                           "DOCKER_CONTEXT")):
        raise DeploymentError(
            "Disposable beta rehearsal refuses external Compose/Docker environment overrides", 4)
    # Docker Compose reads this from .env on every later invocation. The
    # cryptographically random suffix avoids existing projects/volumes.
    return "osw-beta-" + secrets.token_hex(6)


def _check_existing_rehearsal_environment(env: dict[str, str]) -> None:
    name = env.get("COMPOSE_PROJECT_NAME", "")
    if not name.startswith("osw-beta-"):
        # Historical beta checkouts are not silently reclassified as isolated.
        warn("Existing beta installation has no verified disposable project; inspect manually")
        return
    if (len(name) != len("osw-beta-") + 12
            or any(c not in "0123456789abcdef" for c in name[len("osw-beta-"):])):
        raise DeploymentError("Unrecognized disposable beta project name", 4)
    if any(os.environ.get(key) for key in ("COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "DOCKER_HOST",
                                           "DOCKER_CONTEXT")):
        raise DeploymentError("Disposable beta rehearsal refuses external Docker/Compose overrides", 4)


def perform_install(channel: str | None, *, hostname: str | None = None,
                    admin_email: str | None = None,
                    allowed_hosts: str | None = None, trusted_proxy_cidrs: str | None = None,
                    generate_admin_password: bool = False,
                    disposable_rehearsal: bool = False,
                    native_https: bool | None = None) -> None:
    with exclusive_lock():
        if bundle_mode():
            # Check journal before manifest: an interrupted file switch may
            # leave inconsistent allowlisted files, but recovery state wins.
            ensure_no_incomplete_update()
        pristine()
        selected = current_channel()
        chosen = channel or selected
        if chosen not in CHANNELS or chosen != selected:
            raise DeploymentError(
                "Requested channel differs from this deployment; use a separate "
                f"{chosen} source checkout for development/testing", 4
            )
        if selected != "main":
            warn(f"{selected} is not a production-stable release channel")
        # A rehearsal flag cannot turn main or dev into an official beta.
        if disposable_rehearsal and selected != "beta":
            raise DeploymentError("--disposable-rehearsal is exclusively for the beta channel", 4)
        # Decide before creating secrets/files or starting any Docker service.
        rehearsal_project = (
            _beta_rehearsal_project(explicit=disposable_rehearsal)
            if selected == "beta" and not ENV.exists() else None
        )
        system_checks()
        release_tag = None
        if selected == "main" and bundle_mode():
            # Verify even when .env exists (partial fresh install/restart).
            from release_bundle import release_commit_sha, read_manifest
            release_tag = read_manifest(ROOT)["tag"]
            if release_commit_sha(release_tag) != current_sha():
                raise DeploymentError("Minimal installer does not match the approved published release", 4)
        if selected == "main" and not ENV.exists() and not bundle_mode():
            release_tag = latest_release()
            target = release_tag_sha(release_tag)
            git("fetch", "--no-tags", "origin", f"refs/tags/{release_tag}:refs/tags/{release_tag}")
            fetched = git("rev-parse", f"refs/tags/{release_tag}^{{commit}}")
            if fetched != target:
                raise DeploymentError("Release tag moved during installation", 4)
            git("fetch", "--no-tags", "origin", "refs/heads/main:refs/remotes/origin/main")
            if git("merge-base", target, "refs/remotes/origin/main") != target:
                raise DeploymentError("Published tag is not on approved main history", 4)
            if current_sha() != target:
                info(f"Aligning clean first-install main source with published release {release_tag}")
                # Only before .env and persisted deployment state exist.
                # Re-execute the installer FROM that trusted release. Its image
                # and setup behavior must match the published code, including
                # older releases that predate browser bootstrap.
                git("reset", "--keep", target)
                if current_sha() != target:
                    raise DeploymentError("Checkout did not reach the published release", 4)
                installer = ROOT / "install.sh"
                if installer.is_file():
                    os.execv(str(installer), [str(installer), *sys.argv[1:]])
                os.execv(sys.executable, [sys.executable, str(ROOT / "scripts/install_manager.py"), *sys.argv[1:]])
        if ENV.is_symlink():
            raise DeploymentError("Refusing symlinked .env", 4)
        if ENV.exists():
            env = parse_env(ENV)
            validate_config(env)
            if native_https is not None and native_https != (env.get("APP_WEB_MODE") == "native"):
                raise DeploymentError(
                    "Existing HTTP/TLS mode cannot be switched by install.sh; "
                    "review a backed-up, separately authorized migration instead", 4
                )
            if selected == "beta":
                _check_existing_rehearsal_environment(env)
            if bundle_mode() and env.get("OSW_IMAGE_TAG") not in (None, "", release_tag):
                raise DeploymentError(
                    "Existing image version differs from this installer bundle. "
                    "Use ./osw.sh update with the installed version or review the recovery journal; "
                    "refusing to silently switch or downgrade.", 4
                )
            migrate_config()
            env = parse_env(ENV)
            try:
                healthcheck(env)
            except DeploymentError:
                info("Existing configuration detected; inspecting/resuming services without replacing secrets")
            else:
                if not bundle_mode():
                    if selected == "main":
                        verify_release_image(env, current_sha())
                        verify_running_release_container(env)
                    ok("OpenSigWeave is already installed and healthy; no changes needed")
                    return
                if env.get("OSW_IMAGE_TAG") == release_tag:
                    verify_release_image(env, current_sha())
                    ok("Verified release bundle and application image are already healthy")
                    return
                info("Existing services are healthy but image tag differs from the verified release; resuming")
        else:
            # HTTPS is mandatory for every fresh host installation. The existing
            # reverse-proxy-only path remains valid for already installed hosts,
            # but cannot be selected when creating a new deployment.
            if native_https is False:
                raise DeploymentError(
                    "Fresh installations require native HTTPS; proxy-only mode is unsupported", 4
                )
            native_https = True
            if not sys.stdin.isatty():
                raise DeploymentError(
                    "Fresh native HTTPS requires an interactive console for trusted "
                    "proxy IP/CIDR input and HTTP/HTTPS port confirmation", 4
                )
            create_config(hostname=hostname, admin_email=admin_email,
                          allowed_hosts=allowed_hosts, trusted_proxy_cidrs=trusted_proxy_cidrs,
                          generate_admin_password=generate_admin_password,
                          web_setup=admin_email is None and not generate_admin_password,
                          compose_project_name=rehearsal_project,
                          native_https=native_https)
            env = parse_env(ENV)
        if release_tag:
            pin_release_image_tag(release_tag)
            env = parse_env(ENV)
        if selected == "beta" and os.environ.get("OSW_MANAGED_LIFECYCLE") == "1":
            from lifecycle_compose import pin_fresh_beta_env
            pin_fresh_beta_env(ENV)
            env = parse_env(ENV)
        validate_config(env)
        os.chmod(ENV, 0o600)
        bind = env.get("APP_BIND_ADDRESS", "0.0.0.0")  # nosec B104 - configured listening address
        if bind in ("0.0.0.0", "::"):  # nosec B104 - warns about wide host binding
            warn("Application binds to all interfaces: restrict the published ports with a firewall.")
        port = int(env.get("APP_PORT", "8085"))
        if env.get("APP_WEB_MODE") == "native":
            published = docker_bindings()
            for port_to_check in (int(env["APP_HTTP_PORT"]), int(env["APP_HTTPS_PORT"])):
                if not port_free(bind, port_to_check, published):
                    existing = compose("ps", "-q", "opensigweave")
                    if not existing:
                        raise DeploymentError(
                            f"Native HTTPS host port {bind}:{port_to_check} is occupied; "
                            "inspect Docker publications and listeners before activating", 4
                        )
                    info("Published host port may belong to existing Compose project; Compose will validate ownership")
        elif not port_available(bind, port):
            existing = compose("ps", "-q", "opensigweave")
            if not existing:
                raise DeploymentError(
                    f"Application port {bind}:{port} is occupied by another process; "
                    "choose a free port in the protected .env", 4
                )
            info("Application port is already bound by the existing Compose project")
        info("Validating Docker Compose without deleting any named volumes")
        compose("config", "--quiet")
        info("Starting PostgreSQL and checking database readiness")
        compose("up", "-d", "--wait", "--wait-timeout", "180", "postgres", timeout=360)
        service_state("postgres")
        if selected == "main":
            info("Pulling published GHCR image; no local application build")
            compose("pull", "opensigweave", timeout=1800)
            verify_release_image(env, current_sha())
            compose("up", "-d", "--no-build", "--wait", "--wait-timeout",
                    "240", "opensigweave", timeout=1800)
        else:
            if selected == "beta":
                info(f"Building OpenSigWeave Beta {BETA_ENGINE_TAG} from commit {current_sha()}")
            else:
                info(f"Building the {selected} development image from commit {current_sha()}")
            os.environ["OSW_BUILD_REVISION"] = current_sha()
            os.environ["OSW_BUILD_TAG"] = BETA_ENGINE_TAG if selected == "beta" else ""
            try:
                compose("up", "-d", "--build", "--wait", "--wait-timeout", "240",
                        "opensigweave", timeout=1800)
            finally:
                os.environ.pop("OSW_BUILD_REVISION", None)
                os.environ.pop("OSW_BUILD_TAG", None)
        healthcheck(env)
        if selected == "main":
            verify_running_release_container(env)
        if os.environ.get("OSW_MANAGED_LIFECYCLE") != "1":
            ok(f"Installation successful: channel={selected} commit={current_sha()}")
        print(f"Directory: {ROOT}")
        host = env["APP_ALLOWED_HOSTS"].split(",")[0]
        if env.get("APP_WEB_MODE") == "native":
            https_port = int(env["APP_HTTPS_PORT"])
            suffix = "" if https_port == 443 else f":{https_port}"
            print(f"Native HTTPS URL: https://{host}{suffix}")
            print(f"HTTP redirect: {bind}:{env['APP_HTTP_PORT']} -> HTTPS {https_port}")
            print(compose("exec", "-T", "opensigweave", "python",
                          "scripts/web_runtime.py", "--certificate-status"))
        elif host == "localhost":
            print(f"Local URL: http://localhost:{port}")
        else:
            print(f"Public URL after configuring TLS reverse proxy: https://{host}")
        print(f"Container status:\n{compose('ps')}")
        if env.get("APP_WEB_MODE") != "native":
            if bind in ("0.0.0.0", "::"):  # nosec B104 - warns about wide host binding
                print(f"Reverse-proxy upstream: http://<server-private-ip>:{port} (binds {bind})")
            else:
                print(f"Reverse-proxy upstream: http://{bind}:{port}")
        if env.get("LOCAL_ADMIN_BOOTSTRAP_HASH") and not env.get("LOCAL_ADMIN_PASSWORD_HASH"):
            print("First login: open /setup in your browser and use the one-time token in .admin-setup-token (chmod 600)")
        print("Commands: ./generate_config.sh --check | ./osw.sh update --check | ./osw.sh update")
        info("Backups are optional. Configure Backup Locations and Rules in the portal if required.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install or safely resume OpenSigWeave")
    parser.add_argument("--channel", choices=CHANNELS, help="Must equal the checkout branch")
    parser.add_argument("--hostname", help="Public hostname, default: detected FQDN or localhost")
    parser.add_argument("--admin-email", help="Initial administrator email")
    parser.add_argument("--allowed-hosts", help="Comma-separated portal hostnames, without scheme/port/wildcard")
    parser.add_argument("--trusted-proxy-cidrs", help="Comma-separated trusted proxy IPs/CIDRs (empty by default)")
    parser.add_argument("--generate-admin-password", action="store_true",
                        help="Save a generated first-login password in a 0600 file")
    parser.add_argument("--native-https", action="store_true",
                        help="Compatibility flag; native HTTPS is always enabled on fresh installs")
    parser.add_argument("--disposable-rehearsal", action="store_true",
                        help="Explicit, isolated beta first installation; not a stable release")
    args = parser.parse_args(argv)
    try:
        perform_install(args.channel, hostname=args.hostname,
                        admin_email=args.admin_email, allowed_hosts=args.allowed_hosts,
                        trusted_proxy_cidrs=args.trusted_proxy_cidrs,
                        generate_admin_password=args.generate_admin_password,
                        disposable_rehearsal=args.disposable_rehearsal,
                        native_https=True if args.native_https else None)
        return 0
    except (DeploymentError, OSError, EOFError, KeyboardInterrupt, ValueError) as exc:
        code = exc.code if isinstance(exc, DeploymentError) else 4
        print(f"[FAIL] {exc}", file=sys.stderr)
        print("Named data volumes were not removed. Resolve the issue and rerun ./osw.sh install.", file=sys.stderr)
        return code


if __name__ == "__main__":
    raise SystemExit(main())
