"""Generate a flattened experimental image using the exact built reference.

Reconstruct the original runtime configuration. No package database deletion.
"""
import json
import subprocess
import sys
from pathlib import Path

def quote(value):
    assert "\n" not in value and "\r" not in value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'

config = json.loads(subprocess.check_output(
    ["docker", "image", "inspect", "opensigweave-runtime-reference:local"]))[0]["Config"]
assert not config.get("Volumes"), "Unexpected declared volume; audit before flattening"
assert not config.get("Healthcheck"), "Unexpected image healthcheck; audit before flattening"
lines = ["FROM opensigweave-runtime-reference:local AS pruned",
         "USER 0:0", "RUN python /app/experiments/runtime-os/minimize_runtime.py",
         "FROM scratch", "COPY --from=pruned / /"]
for item in config.get("Env") or []:
    k, v = item.split("=", 1)
    assert k.replace("_", "").isalnum()
    lines.append("ENV " + k + "=" + quote(v))
for key in ("WorkingDir", "User", "StopSignal"):
    if config.get(key):
        lines.append({"WorkingDir":"WORKDIR", "User":"USER", "StopSignal":"STOPSIGNAL"}[key] + " " + config[key])
for port in config.get("ExposedPorts") or {}:
    lines.append("EXPOSE " + port)
for key in ("Entrypoint", "Cmd"):
    if config.get(key):
        lines.append({"Entrypoint":"ENTRYPOINT", "Cmd":"CMD"}[key] + " " + json.dumps(config[key]))
assert config["User"] == "10001:10001"
Path(sys.argv[1]).write_text("\n".join(lines)+"\n")

# CLI arguments preserve literal multiline metadata without Dockerfile quoting.
args = ["docker", "build", "--file", sys.argv[1], "--tag", "opensigweave-source-test:local"]
for k, v in (config.get("Labels") or {}).items():
    args.extend(["--label", k + "=" + v])
subprocess.run(args + ["."], check=True)
actual = json.loads(subprocess.check_output(
    ["docker", "image", "inspect", "opensigweave-source-test:local"]))[0]["Config"]
assert (actual.get("Labels") or {}) == (config.get("Labels") or {}), "Image labels changed"
for key in ("User", "WorkingDir", "Cmd", "Entrypoint", "ExposedPorts"):
    assert actual.get(key) == config.get(key), f"Runtime config changed: {key}"
