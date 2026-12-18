#!/usr/bin/env python3
"""Build a self-contained, independently hash-pinned adapter bootstrap asset.

The generated Python file contains the exact reviewed release management
modules and publisher public key. It performs no arbitrary downloads/imports.
The caller MUST verify its independently supplied SHA-256 before execution.
"""
from __future__ import annotations

import base64
import hashlib
from pathlib import Path
import re

from scripts import adapter_package as pkg
from scripts import adapter_trust as trust

MODULES = tuple(name for name in pkg.ASSETS if name.startswith("scripts/"))
MAX_BOOTSTRAP = 2 * 1024 * 1024

# Executed only in the independently verified generated artifact.
ENTRY = r'''
import argparse
import base64
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


def fail(reason, code=5):
    print("Adapter bootstrap blocked: " + reason, file=sys.stderr)
    return code


def protected_dir(path):
    if not path.is_absolute():
        raise ValueError("absolute directory required")
    current = Path(path.anchor)
    for name in path.parts[1:]:
        current /= name
        try:
            meta = current.lstat()
        except FileNotFoundError:
            current.mkdir(mode=0o700 if current == path else 0o755)
            meta = current.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise ValueError("unsafe bootstrap directory")
        if current == path and meta.st_mode & 0o077:
            raise ValueError("bootstrap directory must be private")


def parse(argv=None):
    p = argparse.ArgumentParser(description="Verified OpenSigWeave adapter bootstrap")
    p.add_argument("--publisher-key-id", required=True,
                   help="Independently verified Ed25519 public key fingerprint")
    p.add_argument("--adapter", choices=("mailcow_rspamd",), default="mailcow_rspamd")
    p.add_argument("--mailserver-root", "--mailcow-root", dest="root")
    p.add_argument("--engine-url")
    p.add_argument("--channel", choices=("stable", "beta"))
    p.add_argument("--action", choices=("auto", "install", "update", "check", "repair", "recover"),
                   default="auto")
    p.add_argument("--key-file", type=Path)
    p.add_argument("--failure-policy", choices=("enabled", "disabled"))
    p.add_argument("--adopt-unmanaged", action="store_true")
    p.add_argument("--switch-channel", action="store_true")
    p.add_argument("--protected-engine-key", action="store_true")
    p.add_argument("--yes", action="store_true")
    return p.parse_args(argv)


def choose_action(requested, state, adopt):
    if state == "interrupted":
        if requested != "recover":
            raise ValueError("INTERRUPTED_TRANSACTION_USE_EXPLICIT_RECOVER")
        return "recover"
    if state == "conflict":
        raise ValueError("LOCAL_RESOURCE_CONFLICT")
    if requested == "recover":
        raise ValueError("NO_INTERRUPTED_TRANSACTION")
    if state == "damaged":
        if requested != "repair":
            raise ValueError("DAMAGED_INSTALLATION_USE_EXPLICIT_REPAIR")
        return "repair"
    if requested == "repair":
        raise ValueError("NO_DAMAGED_INSTALLATION")
    if state == "legacy" and not adopt:
        raise ValueError("EXPLICIT_LEGACY_ADOPTION_REQUIRED")
    if state not in ("absent", "legacy", "managed", "migration_required"):
        raise ValueError("UNKNOWN_INSTALLATION_STATE")
    if requested == "auto":
        return "install" if state in ("absent", "legacy") else "update"
    return requested


def main():
    args = parse()
    if args.publisher_key_id != PUBLISHER_KEY_ID:
        return fail("INDEPENDENT_PUBLISHER_PIN_MISMATCH")
    if args.channel and args.channel != RELEASE_CHANNEL:
        return fail("BOOTSTRAP_RELEASE_CHANNEL_MISMATCH", 4)
    if os.geteuid() != 0:
        return fail("ROOT_REQUIRED", 2)
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        return fail("RUN_WITH_ISOLATED_PYTHON_IB", 2)
    # Private staging is explicitly 0700; Mailcow policy directories must
    # retain their intended traversable modes during activation.
    os.umask(0o022)
    # Do not execute Git, Docker or systemctl from user-controlled paths.
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    for name in tuple(os.environ):
        if name.startswith(("PYTHON", "GIT_", "LD_")) or name in {
                "OSW_ADAPTER_LOCK_FD", "DOCKER_HOST", "DOCKER_CONTEXT",
                "DOCKER_CONFIG", "COMPOSE_FILE", "COMPOSE_PROJECT_NAME",
                "COMPOSE_PROFILES", "COMPOSE_PATH_SEPARATOR"}:
            os.environ.pop(name, None)
    base = Path("/run/opensigweave-adapter-bootstrap")
    try:
        protected_dir(base)
        with tempfile.TemporaryDirectory(prefix="verified-", dir=base) as name:
            root = Path(name)
            for filename, encoded, sha256 in MODULE_DATA:
                if not re.fullmatch(r"[a-z_]+\.py", filename):
                    raise ValueError("invalid embedded module name")
                data = base64.b64decode(encoded, validate=True)
                if hashlib.sha256(data).hexdigest() != sha256:
                    raise ValueError("invalid embedded module digest")
                with (root / filename).open("xb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(data)
            sys.path.insert(0, str(root))
            import osw_adapter as manager
            import adapter_trust as trust
            import adapter_package as pkg
            try:
                with manager.lifecycle_lock():
                    config = manager.read_config()
                    backend = manager.registry()[args.adapter]
                    root_value = args.root or (config["root"] if config else None)
                    root_value = root_value or backend.default_root() or str(Path.cwd())
                    mailroot = backend.resolve_root(root_value)
                    import mailcow_setup as setup
                    local_storage = setup.configure_storage(mailroot, fresh=args.action in ("auto", "install"))
                    if not local_storage:
                        print("Existing legacy storage retained; transactional relocation is not available.", file=sys.stderr)
                    config = manager.read_config()
                    if config and (config["adapter"] != args.adapter or Path(config["root"]) != mailroot):
                        return fail("DIFFERENT_MAILSERVER_ROOT", 4)
                    if config and config["release_channel"] != RELEASE_CHANNEL:
                        if not args.switch_channel:
                            return fail("CHANNEL_SWITCH_REQUIRES_APPROVAL", 4)
                    ctx = manager.Context(args.adapter, mailroot, RELEASE_CHANNEL)
                    state = backend.discover(ctx)
                    print("Detected adapter state: " + state.state)
                    try:
                        action = choose_action(args.action, state.state, args.adopt_unmanaged)
                    except ValueError as exc:
                        return fail(str(exc), 8 if state.state == "interrupted" else 4)
                    if action == "install" and state.state not in ("absent", "legacy", "managed", "migration_required"):
                        return fail("INSTALL_STATE_NOT_SUPPORTED", 4)
                    if action == "update" and state.state not in ("managed", "migration_required"):
                        return fail("MANAGED_INSTALLATION_REQUIRED", 4)
                    if args.protected_engine_key and (action != "install" or state.state != "absent"):
                        return fail("PROTECTED_KEY_FRESH_INSTALL_ONLY", 4)
                    if action not in ("install", "update") and (args.engine_url or args.failure_policy
                            or args.key_file or args.adopt_unmanaged or args.switch_channel):
                        return fail("INSTALL_UPDATE_OPTIONS_ONLY", 2)
                    publisher = trust.read()
                    if publisher is not None and publisher.key_id != PUBLISHER_KEY_ID:
                        return fail("EXISTING_ROOT_REQUIRES_SIGNED_ROTATION")
                    if publisher is None and action != "recover":
                        if action == "check":
                            return fail("PUBLISHER_TRUST_NOT_INITIALIZED")
                        print("Initialize publisher trust: " + PUBLISHER_KEY_ID)
                        manager._approve(args, action="trust-init")
                        trust.initialize(base64.b64decode(PUBLISHER_KEY_B64, validate=True),
                                         PUBLISHER_KEY_ID)
                    command = [action, "--adapter", args.adapter, "--mailserver-root", str(mailroot)]
                    if action != "recover":
                        command += ["--channel", RELEASE_CHANNEL, "--release-version", RELEASE_VERSION]
                    for option, value in (("--engine-url", args.engine_url),
                                          ("--key-file", args.key_file),
                                          ("--failure-policy", args.failure_policy)):
                        if value is not None:
                            command += [option, str(value)]
                    for flag, enabled in (("--yes", args.yes), ("--adopt-unmanaged", args.adopt_unmanaged),
                                          ("--switch-channel", args.switch_channel),
                                          ("--protected-engine-key", args.protected_engine_key)):
                        if enabled:
                            command.append(flag)
                    # In-process invocation retains the verified common lock.
                    return manager.main(command, backends={args.adapter: backend})
            except manager.LifecycleError as exc:
                return fail(exc.reason, int(exc.code))
            except pkg.PackageError as exc:
                return fail(str(exc))
    except ValueError as exc:
        # Only the dedicated ACL verifier may supply an operator-visible path.
        # All other exception payloads remain redacted.
        reason = str(exc)
        if reason.startswith("OSW-BST-002 path=") and len(reason) <= 1200 and all(
                32 <= ord(ch) < 127 for ch in reason):
            return fail(reason)
        return fail("BOOTSTRAP_LOCAL_PREFLIGHT_FAILED")
    except (OSError, UnicodeError, KeyError, TypeError):
        return fail("BOOTSTRAP_LOCAL_PREFLIGHT_FAILED")
    except KeyboardInterrupt:
        return fail("INTERRUPTED_CHECK_LOCAL_JOURNAL", 3)


if __name__ == "__main__":
    raise SystemExit(main())
'''


def build(source: Path, *, version: str, channel: str, public_key: bytes, key_id: str) -> bytes:
    pkg.release_id(version, channel)
    if trust.fingerprint(public_key) != key_id:
        raise pkg.PackageError("BOOTSTRAP_PUBLISHER_PIN_MISMATCH")
    modules = []
    for path in MODULES:
        target = source / path
        if any(parent.is_symlink() for parent in (target.parent, *target.parent.parents)):
            raise pkg.PackageError("SYMLINKED_BOOTSTRAP_SOURCE")
        data = pkg._read_regular(target, pkg.MAX_FILE)
        modules.append((target.name, base64.b64encode(data).decode("ascii"), pkg.digest(data)))
    header = ("#!/usr/bin/python3 -IB\n"
              "# Generated deterministic OpenSigWeave adapter bootstrap. Verify SHA-256 before running.\n"
              + f"RELEASE_VERSION = {version!r}\nRELEASE_CHANNEL = {channel!r}\n"
              + f"PUBLISHER_KEY_ID = {key_id!r}\n"
              + f"PUBLISHER_KEY_B64 = {base64.b64encode(public_key).decode('ascii')!r}\n"
              + "MODULE_DATA = (\n"
              + "".join(f"    {row!r},\n" for row in modules) + ")\n")
    result = (header + ENTRY).encode("utf-8")
    if len(result) > MAX_BOOTSTRAP:
        raise pkg.PackageError("BOOTSTRAP_SIZE_LIMIT")
    compile(result, "<verified-bootstrap>", "exec")
    return result
