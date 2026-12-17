#!/usr/bin/env bash
set -Eeuo pipefail
evidence="$RUNNER_TEMP/runtime-evidence"
# Previous browser step destroys its disposable database. Refuse to seed existing data.
trap 'docker compose down --volumes || true' EXIT
export COMPOSE_PROJECT_NAME=osw-runtime-benchmark
export ENGINE_API_KEY="$(sed -n 's/^ENGINE_API_KEY=//p' .env)"
test -n "$ENGINE_API_KEY"
echo "::add-mask::$ENGINE_API_KEY"
docker compose up -d --no-build --wait --wait-timeout 180
docker compose exec -T -e BENCHMARK_DISPOSABLE_DB=1 opensigweave python scripts/seed_signature_benchmark.py --confirm-disposable --senders 64
id="$(docker compose ps -q opensigweave)"
docker stats --no-stream --format '{{json .}}' "$id" > "$evidence/idle-stats.json"
for mode in static rotation large; do
    python scripts/benchmark_engine.py --base-url http://localhost:8085 --domain "bench-$mode.example.test" --sender-count 64 --levels 1,5,10,25 --requests-per-level 100 --warmup 10 --fail-on-errors --output "$evidence/benchmark-$mode.json" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        docker stats --no-stream --format '{{json .}}' "$id" >> "$evidence/load-stats-$mode.jsonl"
    done
    wait "$pid"
done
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
