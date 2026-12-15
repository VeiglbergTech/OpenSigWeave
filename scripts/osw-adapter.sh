#!/bin/bash
# OpenSigWeave Mailcow administration. No resident process or global launcher.
set +x
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
# Preserve the invoking stdin for noninteractive credentials, not argv/env.
exec /usr/bin/python3 -IB - "$0" "$@" 3<&0 <<'PY'
import argparse
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, HTTPSHandler, Request

REPOSITORY = "VeiglbergTech/OpenSigWeave"
SCRIPT = "scripts/osw-adapter.sh"
FILES = ("rspamd/opensigweave.lua", "rspamd/opensigweave_cid.lua",
         "rspamd/opensigweave_domain_policy.lua", "rspamd/opensigweave_mime.lua", SCRIPT)
HEX = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
VERSION = re.compile(r"20[0-9]{2}\.(0[1-9]|1[0-2])(?:-beta(?:[1-9][0-9]*)?)?\Z")
SUFFIX = "/api/v1/engine/signatures/"
MAX_FILE = 1024 * 1024
MAX_JSON = 64 * 1024
OWNER = 0


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate JSON field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: require(False, "Invalid JSON constant"))


def trusted_directory(path):
    require(path.is_absolute() and ".." not in path.parts, "Expected absolute normalized path")
    for directory in reversed((path, *path.parents)):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER and not info.st_mode & 0o022,
                "Unsafe directory ownership, permissions or symlink")


def regular(path, limit=MAX_FILE, private=False, allow_empty=False):
    trusted_directory(path.parent)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == OWNER and info.st_nlink == 1
                and not info.st_mode & (0o077 if private else 0o022)
                and (0 if allow_empty else 1) <= info.st_size <= limit, "Unsafe managed file")
        data = stream.read(limit + 1)
    require(len(data) == info.st_size, "Managed file changed during read")
    return data


def endpoint(value):
    parsed = urlsplit(value)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment and parsed.path == SUFFIX
            and re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", parsed.netloc)
            and not parsed.netloc.endswith(":") and (parsed.port is None or 1 <= parsed.port <= 65535),
            "Expected full HTTPS Engine signatures endpoint")
    return value.removesuffix(SUFFIX)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, limit, key=None):
    parts = urlsplit(url)
    require(parts.scheme == "https" and parts.hostname and not parts.username and not parts.password
            and not parts.fragment and not parts.query and (parts.port is None or 1 <= parts.port <= 65535),
            "Unapproved HTTPS request")
    headers = {"Accept-Encoding": "identity", "User-Agent": "OpenSigWeave-Adapter"}
    if key is not None:
        headers["X-Engine-Key"] = key
    request = Request(url, headers=headers)
    with build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context(
            cafile="/etc/ssl/certs/ca-certificates.crt"))).open(request, timeout=20) as response:
        require(response.status == 200 and response.headers.get("Content-Encoding", "identity") == "identity",
                "Unexpected HTTPS response")
        raw = response.read(limit + 1)
    require(0 < len(raw) <= limit, "Download exceeds permitted size")
    return raw


def validate_manifest(value):
    require(isinstance(value, dict) and set(value) == {"schema_version", "repository", "adapter_type", "engine_version",
            "channel", "source_commit", "content_sha256", "engine_api", "policy_write", "installable", "files"}
            and type(value.get("schema_version")) is int and value.get("schema_version") == 1
            and value.get("repository") == REPOSITORY and value.get("adapter_type") == "mailcow_rspamd"
            and value.get("engine_api") == "v1" and value.get("policy_write") == "v2",
            "Unsupported Engine manifest")
    revision = value.get("source_commit")
    version = value.get("engine_version")
    require(isinstance(revision, str) and COMMIT.fullmatch(revision)
            and isinstance(version, str) and VERSION.fullmatch(version), "Invalid Engine identity")
    require(value.get("channel") == ("beta" if "-beta" in version else "stable"), "Invalid release channel")
    rows = value.get("files")
    require(isinstance(rows, list) and len(rows) == len(FILES), "Unexpected adapter file inventory")
    for name, row in zip(FILES, rows):
        require(isinstance(row, dict) and set(row) == {"path", "size", "sha256", "url"}
                and row["path"] == name and type(row["size"]) is int and 0 < row["size"] <= MAX_FILE
                and isinstance(row["sha256"], str) and HEX.fullmatch(row["sha256"])
                and row["url"] == f"https://raw.githubusercontent.com/{REPOSITORY}/{revision}/{name}",
                "Invalid or unapproved manifest file")
    identity = [{key: row[key] for key in ("path", "size", "sha256")} for row in rows]
    require(value.get("content_sha256") == sha(canonical(identity)), "Manifest content hash mismatch")
    require(type(value.get("installable")) is bool, "Invalid manifest eligibility")
    return value


def retrieve_manifest(base, key):
    manifest = validate_manifest(strict_json(fetch(base + "/api/v1/engine/adapter-manifest", MAX_JSON, key)))
    facts = strict_json(fetch(base + "/api/v1/engine/compatibility", MAX_JSON, key))
    require(isinstance(facts, dict) and all(facts.get(k) == manifest[k] for k in
            ("schema_version", "engine_version", "source_commit", "engine_api", "policy_write")),
            "Engine identity or compatibility changed during request")
    return manifest


def download(manifest, directory):
    # Never send the Engine key to GitHub. Paths and URLs were allowlisted.
    validate_manifest(manifest)
    trusted_directory(directory)
    for row in manifest["files"]:
        data = fetch(row["url"], row["size"])
        require(len(data) == row["size"] and hmac.compare_digest(sha(data), row["sha256"]),
                "Adapter file size or SHA-256 mismatch")
        target = directory / row["path"]
        target.parent.mkdir(mode=0o700, exist_ok=True)
        trusted_directory(target.parent)
        with target.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    return directory


def check_generation(directory, manifest):
    validate_manifest(manifest)
    for row in manifest["files"]:
        data = regular(directory / row["path"], row["size"])
        require(len(data) == row["size"] and hmac.compare_digest(sha(data), row["sha256"]),
                "Local adapter integrity mismatch")


def legacy_present(root, store, managed=False):
    candidates = (Path("/usr/local/bin/osw-adapter"), Path("/etc/opensigweave-adapter"),
                  Path("/etc/opensigweave-mailcow"), Path("/usr/local/lib/opensigweave-mailcow"),
                  Path("/usr/local/lib/opensigweave-adapter"), Path("/var/lib/opensigweave-adapter"),
                  Path("/etc/systemd/system/opensigweave-mailcow-policy.service"),
                  Path("/etc/systemd/system/opensigweave-mailcow-policy.timer"),
                  Path("/etc/systemd/system/timers.target.wants/opensigweave-mailcow-policy.timer"),
                  store / "private", store / "runtime", store / "trust")
    rspamd = root / "data/conf/rspamd"
    candidates += tuple(rspamd / ("plugins.d" if name.endswith("/opensigweave.lua") else "lua") / Path(name).name
                        for name in FILES if name.startswith("rspamd/"))
    candidates += (rspamd / "local.d/opensigweave-policy",)
    if any(os.path.lexists(path) for path in candidates):
        return True
    config = rspamd / "rspamd.conf.local"
    return os.path.lexists(config) and b"opensigweave" in (regular(config, allow_empty=True).replace(REF, b"", 1) if managed else regular(config, allow_empty=True)).lower()


def compose(root, *args):
    # No inherited COMPOSE_FILE/DOCKER_HOST may select a different deployment.
    env = {"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"}
    result = subprocess.run(["docker", "--host", "unix:///var/run/docker.sock", "compose", *args], cwd=root, env=env,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=45, check=False)
    require(result.returncode == 0, "Mailcow Docker Compose preflight failed; inspect locally")
    return result.stdout


def preflight(root):
    regular(root / "docker-compose.yml")
    regular(root / "mailcow.conf", allow_empty=True)
    trusted_directory(root / "data/conf/rspamd")
    regular(root / "data/conf/rspamd/rspamd.conf.local", allow_empty=True)
    for name in ("compose.yml", "compose.yaml", "docker-compose.yaml", "compose.override.yml",
                 "compose.override.yaml", "docker-compose.override.yml", "docker-compose.override.yaml"):
        require(not os.path.lexists(root / name), "Existing Compose override or alternate base requires migration review; untouched")
    config = strict_json(compose(root, "config", "--format", "json"))
    service = config.get("services", {}).get("rspamd-mailcow")
    require(isinstance(service, dict) and not service.get("privileged"), "Unsupported Rspamd Compose service")
    compose(root, "version", "--short")
    version = compose(root, "exec", "-T", "rspamd-mailcow", "rspamd", "--version").decode("ascii", errors="replace")
    require(re.search(r"(?m)^Rspamd daemon version [0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?\s*$", version),
            "Unable to determine installed Rspamd version")
    compose(root, "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest")


# The managed file inventory is fixed, including recovery paths. Journals never
# supply filesystem paths. Credentials are not restored from rollback generations.
REF = b'\n# BEGIN OpenSigWeave shell adapter\n.include(try=false) "/etc/osw-adapter/opensigweave.conf"\n# END OpenSigWeave shell adapter\n'
MODULE_TARGETS = {
    FILES[0]: "/etc/rspamd/plugins.d/opensigweave.lua",
    FILES[1]: "/etc/rspamd/lua/opensigweave_cid.lua",
    FILES[2]: "/etc/rspamd/lua/opensigweave_domain_policy.lua",
    FILES[3]: "/etc/rspamd/lua/opensigweave_mime.lua",
}
LIMIT_JOURNAL = 32 * 1024 * 1024
IGNORE = b"# OpenSigWeave shell adapter private data\n*\n"


def atomic(path, data, mode=0o600):
    trusted_directory(path.parent)
    if os.path.lexists(path):
        regular(path, LIMIT_JOURNAL, allow_empty=True)
    if data is None:
        path.unlink(missing_ok=True)
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".osw-write-", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                os.fchmod(stream.fileno(), mode)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_directory(path):
    if not os.path.lexists(path):
        ensure_directory(path.parent)
        path.mkdir(mode=0o700)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    trusted_directory(path)


def read_optional(path):
    return regular(path, LIMIT_JOURNAL, allow_empty=True) if os.path.lexists(path) else None


def validate_settings(value, root, engine):
    require(isinstance(value, dict) and type(value.get("schema_version")) is int and value.get("schema_version") == 1
            and value.get("adapter_type") == "mailcow_rspamd", "Unsupported administrative configuration")
    settings = value.get("settings")
    require(isinstance(settings, dict) and set(settings) == {"mailcow_root", "engine_url", "failure_policy", "policy_sync_interval_seconds"}
            and settings["mailcow_root"] == str(root) and settings["engine_url"] == engine
            and settings["failure_policy"] in ("enabled", "disabled")
            and type(settings["policy_sync_interval_seconds"]) is int
            and 30 <= settings["policy_sync_interval_seconds"] <= 3600,
            "Invalid or unsupported administrative configuration")
    require(value.get("config_revision") == sha(canonical(settings)), "Administrative configuration hash mismatch")
    return value


def validate_policy(value, *, fresh=True):
    import time
    require(isinstance(value, dict) and set(value) == {"format", "generated_at", "policy_version", "domains"}
            and value["format"] == "opensigweave-domain-policy-v2", "Unsupported domain policy")
    domains = value["domains"]
    require(type(value["generated_at"]) is int and 0 < value["generated_at"] <= time.time() + 300
            and (not fresh or time.time() - value["generated_at"] <= 300)
            and isinstance(domains, dict) and len(domains) <= 10000, "Stale or invalid domain policy")
    for domain, required in domains.items():
        require(re.fullmatch(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", domain)
                and type(required) is bool, "Invalid domain policy entry")
    require(value["policy_version"] == sha(canonical(domains)), "Domain policy hash mismatch")
    return value


def fetch_settings(root, engine, key):
    base = endpoint(engine)
    settings = validate_settings(strict_json(fetch(base + "/api/v1/engine/adapter-config", MAX_JSON, key)), root, engine)
    policy = validate_policy(strict_json(fetch(base + "/api/v1/mail/domain-policy", MAX_JSON, key)))
    return settings, policy


def ucl(settings, key):
    s = settings["settings"]
    return ("opensigweave {\n  api_url = " + json.dumps(s["engine_url"]) + ";\n  engine_api_key = " + json.dumps(key)
            + ";\n  failure_policy = " + json.dumps(s["failure_policy"]) + ";\n  domain_policy_file = \"/etc/opensigweave-policy/policy.json\";\n"
            + "  policy_sync_interval_seconds = " + str(s["policy_sync_interval_seconds"]) + ";\n}\n").encode()


class Lifecycle:
    def __init__(self, root):
        self.root = root
        self.store = root / "data/conf/osw-adapter"
        self.journal = self.store / "transaction.json"
        self.paths = {"script": root / "osw-adapter.sh", "reference": root / "data/conf/rspamd/rspamd.conf.local",
                      "override": root / "docker-compose.override.yml", "ignore": self.store / ".gitignore",
                      "credentials": self.store / "adapter.conf", "state": self.store / "state.json",
                      "policy": self.store / "policy/policy.json", "ucl": self.store / "active/opensigweave.conf"}
        for generation in ("active", "rollback"):
            for name in (*FILES, "manifest.json", "settings.json"):
                self.paths[generation + "/" + name] = self.store / generation / name

    def mode(self, name):
        if name == "script":
            return 0o700
        if name in ("reference", "override", "policy") or name.startswith("active/rspamd/"):
            return 0o644
        return 0o600

    def read(self, name):
        return read_optional(self.paths[name])

    def put(self, name, data, mode=None):
        path = self.paths[name]
        if data is not None:
            ensure_directory(path.parent)
        if path.parent.exists():
            atomic(path, data, self.mode(name) if mode is None else mode)

    def override(self):
        volumes = []
        for name, target in MODULE_TARGETS.items():
            volumes.append({"type": "bind", "source": str(self.paths["active/" + name]), "target": target,
                            "read_only": True, "bind": {"create_host_path": False}})
        volumes.append({"type": "bind", "source": str(self.paths["ucl"]), "target": "/etc/osw-adapter/opensigweave.conf",
                        "read_only": True, "bind": {"create_host_path": False}})
        # Phase 3 must establish the actual worker's restricted write ownership
        # before enabling installable manifests. No private credentials mounted.
        volumes.append({"type": "bind", "source": str(self.store / "policy"), "target": "/etc/opensigweave-policy",
                        "read_only": False, "bind": {"create_host_path": False}})
        return canonical({"services": {"rspamd-mailcow": {"volumes": volumes}}}) + b"\n"

    def reference(self, active):
        data = self.read("reference") or b""
        require(data.count(REF) == (1 if active else 0), "Changed or missing managed Rspamd reference")
        rest = data.replace(REF, b"", 1) if active else data
        require(b"opensigweave" not in rest.lower(), "Unmanaged OpenSigWeave Rspamd configuration; review required")
        return rest

    def config(self, active):
        for name in ("compose.yml", "compose.yaml", "docker-compose.yaml", "compose.override.yml",
                     "compose.override.yaml", "docker-compose.override.yaml"):
            require(not os.path.lexists(self.root / name), "Unexpected alternate Compose file; untouched")
        value = strict_json(compose(self.root, "config", "--format", "json"))
        services = value.get("services", {})
        service = services.get("rspamd-mailcow")
        require(isinstance(service, dict) and not service.get("privileged"), "Unsupported Rspamd service")
        expected = {v["target"]: v for v in strict_json(self.override())["services"]["rspamd-mailcow"]["volumes"]}
        for volume in value.get("volumes", {}).values():
            device = (volume.get("driver_opts") or {}).get("device", "")
            if isinstance(device, str) and device.startswith("/"):
                path = Path(device).resolve()
                require(not (path == self.store or path in self.store.parents or self.store in path.parents),
                        "Named volume aliases adapter storage")
        found = set()
        for service_name, spec in services.items():
            for mount in spec.get("volumes", []):
                require(isinstance(mount, dict), "Unresolved Compose mount")
                source, target = mount.get("source", ""), mount.get("target", "")
                if service_name == "rspamd-mailcow" and target in expected:
                    wanted = expected[target]
                    require(active and target not in found and mount.get("type") == "bind" and source == wanted["source"]
                            and mount.get("read_only", False) == wanted["read_only"], "Conflicting Rspamd adapter mount")
                    found.add(target)
                else:
                    require(isinstance(target, str) and target.startswith("/") and ".." not in Path(target).parts, "Invalid mount target")
                    if service_name == "rspamd-mailcow" and mount.get("type") != "bind":
                        require(not any(Path(target) in Path(item).parents or Path(item) in Path(target).parents for item in expected),
                                "Foreign non-bind mount overlaps adapter target")
                    if mount.get("type") != "bind":
                        continue
                    require(isinstance(source, str) and source.startswith("/") and ".." not in Path(source).parts, "Unresolved bind source")
                    require(isinstance(target, str) and target.startswith("/") and ".." not in Path(target).parts, "Invalid bind target")
                    source_path = Path(source).resolve()
                    require(not (source_path == self.store or source_path in self.store.parents or self.store in source_path.parents),
                            "Foreign bind exposes adapter storage")
                    if service_name == "rspamd-mailcow":
                        target_path = Path(target)
                        for item in expected:
                            item_path = Path(item)
                            if item_path in target_path.parents:
                                raise Refused("Foreign mount shadows adapter target")
                            if target_path in item_path.parents:
                                require(str(target_path).startswith("/etc/rspamd") and source_path ==
                                        self.root / "data/conf/rspamd" / target_path.relative_to("/etc/rspamd"),
                                        "Foreign parent mount overlaps adapter target")
        require(found == (set(expected) if active else set()), "Effective Compose mount inventory does not match")
        require(isinstance(value.get("name"), str) and bool(value["name"]), "Missing Compose project identity")
        return value["name"]

    def activate(self, active):
        project = self.config(active)
        compose(self.root, "run", "--rm", "--no-deps", "--entrypoint", "rspamadm", "rspamd-mailcow", "configtest")
        compose(self.root, "up", "-d", "--no-deps", "--force-recreate", "rspamd-mailcow")
        compose(self.root, "exec", "-T", "rspamd-mailcow", "rspamadm", "configtest")
        self.verify_live(project, active)

    def verify_live(self, project, active):
        ids = compose(self.root, "ps", "-q", "rspamd-mailcow").decode().split()
        require(len(ids) == 1 and re.fullmatch(r"[0-9a-f]{12,64}", ids[0]), "Unexpected Rspamd container identity")
        result = subprocess.run(["docker", "--host", "unix:///var/run/docker.sock", "inspect", ids[0]], capture_output=True, timeout=30, check=True,
                                env={"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C"})
        row = strict_json(result.stdout)[0]
        labels = row.get("Config", {}).get("Labels", {})
        require(row.get("State", {}).get("Running") is True and labels.get("com.docker.compose.project") == project
                and labels.get("com.docker.compose.service") == "rspamd-mailcow"
                and not row.get("HostConfig", {}).get("Privileged"), "Unexpected running Rspamd container")
        expected = {v["target"]: v for v in strict_json(self.override())["services"]["rspamd-mailcow"]["volumes"]}
        matches = [m for m in row.get("Mounts", []) if m.get("Destination") in expected]
        require(len(matches) == (len(expected) if active else 0) and len({m["Destination"] for m in matches}) == len(matches), "Active Rspamd adapter mount count differs")
        for mount in row.get("Mounts", []):
            if mount in matches:
                continue
            source, target = mount.get("Source", ""), mount.get("Destination", "")
            if mount.get("Type") == "bind":
                require(source.startswith("/") and target.startswith("/"), "Unresolved live bind mount")
                path = Path(source).resolve()
                require(not (path == self.store or path in self.store.parents or self.store in path.parents),
                        "Live bind exposes private adapter storage")
            target_path = Path(target)
            for item in expected:
                item_path = Path(item)
                require(item_path not in target_path.parents, "Live mount shadows adapter target")
                if target_path in item_path.parents:
                    require(mount.get("Type") == "bind" and str(target_path).startswith("/etc/rspamd") and Path(source).resolve() ==
                            self.root / "data/conf/rspamd" / target_path.relative_to("/etc/rspamd"), "Unexpected live parent mount")
        for mount in matches:
            v = expected[mount["Destination"]]
            require(mount.get("Type") == "bind" and mount.get("Source") == v["source"]
                    and mount.get("RW") == (not v["read_only"]), "Active Rspamd adapter mount differs")

    def transaction(self, changes, old_active, new_active, recreate):
        import base64
        require(not os.path.lexists(self.journal), "Interrupted transaction; recover before changes")
        ensure_directory(self.store)
        def encoded(data):
            return None if data is None else base64.b64encode(data).decode("ascii")
        rows = {}
        for name, data in changes.items():
            before = self.read(name)
            mode = stat.S_IMODE(self.paths[name].stat().st_mode) if before is not None else self.mode(name)
            if before != data or (data is not None and name != "reference" and mode != self.mode(name)):
                rows[name] = {"before": encoded(before), "after": encoded(data), "mode": mode}
        if not rows:
            return
        raw = canonical({"schema": 1, "old_active": old_active, "new_active": new_active,
                         "recreate": recreate, "rows": rows})
        require(len(raw) <= LIMIT_JOURNAL, "Transaction exceeds recovery budget")
        atomic(self.journal, raw)
        try:
            for name, row in rows.items():
                require(self.read(name) == (None if row["before"] is None else base64.b64decode(row["before"])),
                        "Managed file changed during transaction")
                self.put(name, changes[name], row["mode"] if name == "reference" else None)
            if recreate:
                self.activate(new_active)
        except BaseException:
            self.recover()
            if self.read("state") is None and self.read("ignore") is None:
                self.check_inventory()
                if not any(p.is_file() for p in self.store.rglob("*")):
                    self.remove_empty_directories()
            raise
        atomic(self.journal, None)

    def recover(self):
        import base64
        record = strict_json(regular(self.journal, LIMIT_JOURNAL, private=True))
        require(record.get("schema") == 1 and isinstance(record.get("rows"), dict)
                and all(type(record.get(key)) is bool for key in ("old_active", "new_active", "recreate")), "Invalid transaction journal")
        restored = []
        for name, row in record["rows"].items():
            require(name in self.paths, "Unknown recovery target")
            old = None if row["before"] is None else base64.b64decode(row["before"], validate=True)
            new = None if row["after"] is None else base64.b64decode(row["after"], validate=True)
            require(self.read(name) in (old, new), "External change during interrupted transaction; manual recovery required")
            require(type(row["mode"]) is int and 0 <= row["mode"] <= 0o777 and not row["mode"] & 0o022,
                    "Unsafe recovery permission")
            restored.append((name, old, row["mode"]))
        for name, old, mode in restored:
            self.put(name, old, mode)
        if record["recreate"]:
            self.activate(record["old_active"])
        atomic(self.journal, None)

    def load(self, generation):
        manifest = validate_manifest(strict_json(regular(self.paths[generation + "/manifest.json"], MAX_JSON)))
        check_generation(self.store / generation, manifest)
        settings = strict_json(regular(self.paths[generation + "/settings.json"], MAX_JSON))
        return manifest, settings

    def generation(self, name, manifest, settings, files):
        return {name + "/manifest.json": canonical(manifest), name + "/settings.json": canonical(settings),
                **{name + "/" + path: files[path] for path in FILES}}

    def files(self, name):
        return {path: regular(self.paths[name + "/" + path]) for path in FILES}

    def check_inventory(self):
        known = {p for p in self.paths.values() if self.store in p.parents}
        known_dirs = {d for p in known for d in p.parents if self.store in d.parents}
        if self.store.exists():
            for path in self.store.rglob("*"):
                if path in known:
                    regular(path, LIMIT_JOURNAL, allow_empty=True)
                else:
                    require(path in known_dirs, "Foreign file in adapter store; no deletion permitted")
                    trusted_directory(path)

    def remove_empty_directories(self):
        for path in sorted({d for p in self.paths.values() for d in p.parents if self.store in d.parents},
                           key=lambda p: len(p.parts), reverse=True):
            if path.exists():
                path.rmdir()
        self.store.rmdir()

    def state(self):
        if not os.path.lexists(self.store):
            return None
        require(self.read("ignore") == IGNORE, "Unrecognized local adapter storage; review required")
        state = strict_json(regular(self.paths["state"], MAX_JSON, private=True))
        require(state.get("schema") == 1 and type(state.get("active")) is bool, "Invalid installation state")
        return state

    def credentials(self):
        data = strict_json(regular(self.paths["credentials"], MAX_JSON, private=True))
        endpoint(data["engine_url"])
        require(re.fullmatch(r"[!-~]{32,4096}", data["key"]), "Invalid stored Engine key")
        return data

    def verify(self, state, credentials):
        manifest, settings = self.load("active")
        validate_settings(settings, self.root, credentials["engine_url"])
        require(self.read("script") == self.files("active")[SCRIPT], "Local management script integrity mismatch")
        require(regular(self.paths["ucl"], MAX_JSON, private=True) == ucl(settings, credentials["key"]), "Local Rspamd configuration integrity mismatch")
        validate_policy(strict_json(regular(self.paths["policy"], MAX_JSON)), fresh=False)
        self.reference(state["active"])
        require(self.read("override") == (self.override() if state["active"] else None), "Changed Compose override")
        self.config(state["active"])
        return manifest, settings


def parse(argv):
    parser = argparse.ArgumentParser(prog="osw-adapter.sh", description="Engine-owned Mailcow adapter administration")
    parser.add_argument("action", choices=("install", "update", "sync", "status", "verify", "rollback", "uninstall", "help"))
    parser.add_argument("--root")
    parser.add_argument("--engine-url")
    parser.add_argument("--key-stdin", action="store_true", help="Read Engine key from invoking stdin, never argv")
    parser.add_argument("--commit")
    parser.add_argument("--channel", choices=("beta", "stable"))
    parser.add_argument("--engine-version")
    parser.add_argument("--script-sha256")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args(argv)
    require(not args.all or args.action == "uninstall", "--all is only valid for uninstall")
    require(args.action == "install" or not any((args.engine_url, args.key_stdin, args.commit, args.channel,
                                                 args.engine_version, args.script_sha256)), "Bootstrap options are install-only")
    return parser, args


def main(script, argv):
    parser, args = parse(argv)
    if args.action == "help":
        parser.print_help()
        return 0
    require(os.geteuid() == 0, "Run the adapter administration as root")
    root = Path(args.root) if args.root else Path(os.path.abspath(script)).parent
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root)) and root != Path("/") and not str(root).startswith("//"), "Invalid Mailcow root")
    trusted_directory(root)
    trusted_directory(root / "data/conf")
    life = Lifecycle(root)
    with contextlib.ExitStack() as stack:
        lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, lock)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("Another adapter operation is active") from None
        if os.path.lexists(life.store):
            trusted_directory(life.store)
        require(not legacy_present(root, life.store, managed=True),
                "Legacy or mixed installation detected; retain it and review migration before removal")
        # Recovery is only available to a trusted root operator. Read-only
        # commands never recreate a service as a side effect.
        if os.path.lexists(life.journal):
            require(args.action not in ("status", "verify"), "Interrupted transaction; run rollback to recover")
            require(not legacy_present(root, life.store, managed=True), "Mixed legacy state; recovery requires review")
            life.recover()
            if life.read("state") is None and life.read("ignore") is None:
                life.check_inventory()
                require(not any(p.is_file() for p in life.store.rglob("*")), "Recovered store is not empty; review required")
                life.remove_empty_directories()
            if args.action == "rollback":
                print("Interrupted transaction recovered; SMTP unverified")
                return 0
        state = life.state()
        require(not legacy_present(root, life.store, managed=state is not None),
                "Legacy or mixed installation detected; retain it and review migration before removal")
        active = state is not None and state["active"]
        if state is not None:
            life.check_inventory()
        if state is None and args.action == "status":
            print("Not installed")
            return 0
        if state is None:
            require(args.action == "install", "No installed generation; no changes made")
            preflight(root)
            require(life.read("override") is None, "Foreign Compose override exists; untouched")
            life.verify_live(life.config(False), False)
        credentials = life.credentials() if state is not None else None
        manifest, settings = life.verify(state, credentials) if state is not None else (None, None)
        if active:
            life.verify_live(life.config(True), True)
        if args.action in ("status", "verify"):
            print(json.dumps({"installation_state": "installed" if active else "uninstalled", "integrity": "verified",
                              "source_commit": manifest["source_commit"], "content_sha256": manifest["content_sha256"],
                              "channel": manifest["channel"], "applied_config_revision": settings["config_revision"] if active else None,
                              "policy_version": strict_json(life.read("policy"))["policy_version"],
                              "smtp_verified": False}))
            return 0
        if args.action == "uninstall":
            changes = {"state": canonical({"schema": 1, "active": False}), "override": None,
                       "reference": life.reference(active) if active else life.read("reference")}
            if args.all:
                changes.update({name: None for name in life.paths if name != "reference"})
            life.transaction(changes, active, False, active)
            if args.all:
                life.remove_empty_directories()
            print("Adapter integration removed; SMTP unverified")
            return 0
        if args.action == "rollback":
            require(active, "No active installation to roll back")
            previous, prior_settings = life.load("rollback")
            validate_settings(prior_settings, root, credentials["engine_url"])
            require(previous["channel"] == manifest["channel"] and previous["engine_api"] == manifest["engine_api"]
                    and previous["policy_write"] == manifest["policy_write"], "Rollback generation is incompatible")
            changes = life.generation("rollback", manifest, settings, life.files("active"))
            prior_files = life.files("rollback")
            changes.update(life.generation("active", previous, prior_settings, prior_files))
            changes.update(script=prior_files[SCRIPT], ucl=ucl(prior_settings, credentials["key"]))
            life.transaction(changes, True, True, True)
            print("Previous generation restored; SMTP unverified")
            return 0
        if args.action == "sync":
            require(active, "Install the adapter before synchronizing")
            desired, policy = fetch_settings(root, credentials["engine_url"], credentials["key"])
            # Never fetch or change software in sync. Keep the prior software
            # rollback generation untouched, and restore config on failure.
            changed = desired != settings
            life.transaction({"active/settings.json": canonical(desired), "ucl": ucl(desired, credentials["key"]),
                              "policy": canonical(policy)}, True, True, changed)
            print("Administrative configuration and policy synchronized; SMTP unverified")
            return 0
        require(args.action in ("install", "update"), "Unsupported lifecycle action")
        if args.action == "update":
            require(active, "Install the adapter before updating")
        bootstrap = any((args.engine_url, args.key_stdin, args.commit, args.channel, args.engine_version, args.script_sha256))
        if bootstrap or credentials is None:
            require(args.action == "install" and args.engine_url and args.key_stdin and args.commit and args.channel
                    and args.engine_version and args.script_sha256, "Use the complete Engine-generated bootstrap command")
            require(HEX.fullmatch(args.script_sha256) and hmac.compare_digest(sha(regular(Path(os.path.abspath(script)))),
                    args.script_sha256), "Bootstrap script SHA-256 mismatch")
            endpoint(args.engine_url)
            with os.fdopen(3, "rb", closefd=False) as input_stream:
                require(not os.isatty(3), "Use noninteractive bootstrap credentials, not a terminal prompt")
                key = input_stream.read(4097).rstrip(b"\n")
            require(re.fullmatch(rb"[!-~]{32,4096}", key), "Invalid Engine key")
            requested = {"engine_url": args.engine_url, "key": key.decode("ascii")}
            require(credentials is None or requested == credentials, "Credential or Engine replacement requires migration review")
            credentials = requested
        engine, key = credentials["engine_url"], credentials["key"]
        target = retrieve_manifest(endpoint(engine), key)
        if bootstrap:
            require((target["source_commit"], target["channel"], target["engine_version"]) ==
                    (args.commit, args.channel, args.engine_version), "Engine target changed; regenerate bootstrap command")
            require(target["files"][-1]["sha256"] == args.script_sha256, "Bootstrap differs from Engine manifest")
        require(target["installable"], "Engine manifest is not installable; runtime integration pending")
        if manifest is not None:
            require(target["channel"] == manifest["channel"], "Release channel differs; automatic switch refused")
        desired, policy = fetch_settings(root, engine, key)
        same = manifest is not None and manifest["content_sha256"] == target["content_sha256"]
        if same:
            files = life.files("active")
            target = manifest
        else:
            with tempfile.TemporaryDirectory(prefix=".osw-stage-", dir=root) as temporary:
                directory = Path(temporary)
                download(target, directory)
                check_generation(directory, target)
                files = {path: regular(directory / path) for path in FILES}
        if state is None:
            require(life.read("script") in (None, files[SCRIPT]), "Untracked root management script; no overwrite")
        changes = life.generation("active", target, desired, files)
        if active and not same:
            changes.update(life.generation("rollback", manifest, settings, life.files("active")))
        changes.update({"ignore": IGNORE, "credentials": canonical(credentials), "state": canonical({"schema": 1, "active": True}),
                        "script": files[SCRIPT], "ucl": ucl(desired, key), "override": life.override(),
                        "reference": life.reference(active) + REF, "policy": canonical(policy)})
        life.transaction(changes, active, True, not active or not same or desired != settings)
        print("Adapter configuration applied; SMTP unverified")
        return 0

if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1], sys.argv[2:]))
    except (Refused, OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, subprocess.SubprocessError) as error:
        # Never reflect raw network bodies, environment variables or credentials.
        print("OpenSigWeave: " + (str(error) if isinstance(error, Refused) else "Operation failed; no success claimed"), file=sys.stderr)
        sys.exit(4)
PY
