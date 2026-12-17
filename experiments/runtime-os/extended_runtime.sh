#!/usr/bin/env bash
set -Eeuo pipefail
evidence="$RUNNER_TEMP/runtime-evidence"
# Previous browser step destroys its disposable database. Refuse to seed existing data.
cleanup() {
    status=$?
    trap - EXIT
    if [[ "$status" != 0 ]]; then
        docker compose ps || true
        docker compose logs --no-color --tail=150 opensigweave || true
    fi
    docker compose down --volumes || true
    exit "$status"
}
trap cleanup EXIT
export COMPOSE_PROJECT_NAME=osw-runtime-benchmark
export ENGINE_API_KEY="$(sed -n 's/^ENGINE_API_KEY=//p' .env)"
test -n "$ENGINE_API_KEY"
echo "::add-mask::$ENGINE_API_KEY"
# Add the synthetic directory ONLY to this disposable benchmark stack.
overlay="$RUNNER_TEMP/compose.runtime-benchmark.yaml"
python - "$overlay" <<'PY'
import json
import sys
from pathlib import Path
fixture = str(Path("tests/runtime_benchmark_directory.py").resolve())
Path(sys.argv[1]).write_text(json.dumps({"services":{"opensigweave":{
    "command":["python","/benchmark-directory.py"],
    "environment":{"OSW_CI_BENCHMARK_FIXTURE":"1","UVICORN_WORKERS":"1"},
    "volumes":[{"type":"bind","source":fixture,"target":"/benchmark-directory.py","read_only":True}]
}}}))
PY
chmod a+r tests/runtime_benchmark_directory.py
export COMPOSE_FILE=compose.yaml:compose.build.yaml:"$overlay"
docker compose up -d --no-build --wait --wait-timeout 180
docker compose exec -T -e BENCHMARK_DISPOSABLE_DB=1 opensigweave python scripts/seed_signature_benchmark.py --confirm-disposable --senders 64
docker compose exec -T opensigweave python - <<'PY'
import uuid
from database import SessionLocal
from models import IdentityProviderDB, IdentityCacheDB, IdPProvisioningGroupDB
with SessionLocal() as db:
    provider = db.get(IdentityProviderDB, "benchmark-oidc")
    assert provider is not None and provider.provider_type == "oidc"
    provider.provider_type = "ldap"
    db.add(IdPProvisioningGroupDB(id=uuid.uuid4().hex, provider_id=provider.id,
                                 group_value="ci-benchmark-signatures", is_enabled=True))
    for cached in db.query(IdentityCacheDB).all():
        assert cached.email.startswith("benchmark-oidc:user")
        cached.groups = ["ci-benchmark-signatures"]
    db.commit()
PY
# Negative control: sender outside the fixture's allowlist must not get a signature.
python - <<'PY'
import json, os, urllib.request
req = urllib.request.Request("http://localhost:8085/api/v1/engine/signatures/denied%40bench-static.example.test",
    headers={"X-Engine-Key":os.environ["ENGINE_API_KEY"]})
with urllib.request.urlopen(req,timeout=10) as response:
    assert json.load(response)["html"] == "", "Provisioning negative control failed"
# Positive control: immutable synthetic principal must rotate without repetition.
import re
def selected():
    req = urllib.request.Request("http://localhost:8085/api/v1/engine/signatures/user0000%40bench-rotation.example.test",
        headers={"X-Engine-Key":os.environ["ENGINE_API_KEY"]})
    with urllib.request.urlopen(req,timeout=10) as response:
        html = json.load(response)["html"]
    match = re.search(r"BENCHMARK_SIGNATURE rotation ([0-2])",html)
    assert match, "Rotation did not return a fixture signature"
    return match.group(1)
first, second = selected(), selected()
assert first != second, "Consecutive rotation repeated a signature"
PY
id="$(docker compose ps -q opensigweave)"
docker stats --no-stream --format '{{json .}}' "$id" > "$evidence/idle-stats.json"
# The default engine policy allows 1800 requests per fixed 60-second
# window. Each repetition is below that budget, including warmups, but
# two adjacent repetitions can exceed it. Keep the real middleware and
# default limits; let the first window expire outside timed measurements.
for repetition in 1 2; do
    if [[ "$repetition" == 2 ]]; then
        echo "Waiting for the previous benchmark rate-limit window to expire (61 s)"
        sleep 61
    fi
for mode in static rotation large; do
    python scripts/benchmark_engine.py --base-url http://localhost:8085 --domain "bench-$mode.example.test" --sender-count 64 --levels 1,5,10,25 --requests-per-level 100 --warmup 10 --fail-on-errors --output "$evidence/benchmark-$mode-repeat-$repetition.json" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        docker stats --no-stream --format '{{json .}}' "$id" >> "$evidence/load-stats-$mode-repeat-$repetition.jsonl"
    done
    wait "$pid"
done
done
docker compose down --volumes
# Restore the normal entrypoint for backup/recovery tests.
export COMPOSE_FILE=compose.yaml:compose.build.yaml
export COMPOSE_PROJECT_NAME=osw-runtime-recovery
docker compose up -d --no-build --wait --wait-timeout 180
bash tests/application_backup_recovery_e2e.sh
bash experiments/runtime-os/classic_backup_interop.sh
docker compose down --volumes
# New native HTTPS stack; validate TLS trust and persistence, not curl -k.
export COMPOSE_FILE=compose.yaml:compose.build.yaml:compose.native-https.yaml
export COMPOSE_PROJECT_NAME=osw-runtime-https
printf '%s\n' 'APP_WEB_MODE=native' 'APP_HTTP_PORT=8085' 'APP_HTTPS_PORT=8443' >> .env
sed -i 's/^SESSION_COOKIE_SECURE=false$/SESSION_COOKIE_SECURE=true/' .env
export APP_HTTPS_PORT=8443
docker compose up -d --no-build --wait --wait-timeout 180
docker compose exec -T opensigweave python -c 'from pathlib import Path; print(Path("/app/tls/server.crt").read_text(),end="")' > "$evidence/https-certificate.pem"
curl --fail --silent --show-error --cacert "$evidence/https-certificate.pem" --resolve signature.example.test:8443:127.0.0.1 https://signature.example.test:8443/livez > "$evidence/https-livez.txt"
curl --silent --show-error -D "$evidence/https-redirect.headers" -o /dev/null -H 'Host: signature.example.test' http://127.0.0.1:8085/login
grep -qi '^location: https://signature.example.test:8443/login' "$evidence/https-redirect.headers"
docker compose restart opensigweave
docker compose up -d --no-build --wait --wait-timeout 180
docker compose exec -T opensigweave python -c 'from pathlib import Path; print(Path("/app/tls/server.crt").read_text(),end="")' | cmp - "$evidence/https-certificate.pem"
curl --fail --silent --show-error --cacert "$evidence/https-certificate.pem" --resolve signature.example.test:8443:127.0.0.1 https://signature.example.test:8443/livez >/dev/null
