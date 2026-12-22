#!/usr/bin/env bash
set -Eeuo pipefail

: "${GH_TOKEN:?GH_TOKEN is required to read the private Tumbleweed mirror}"
: "${GITHUB_ACTOR:?GITHUB_ACTOR is required for registry authentication}"
: "${RUNNER_TEMP:?RUNNER_TEMP is required for ephemeral registry credentials}"

if ! command -v skopeo >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y skopeo
fi
if ! command -v cosign >/dev/null 2>&1; then
  echo "::error::Pinned cosign installer did not provide cosign"
  exit 1
fi

auth_file="$RUNNER_TEMP/osw-tumbleweed-registry-auth.json"
attestation_file="$RUNNER_TEMP/osw-tumbleweed-base-attestation.json"
trap 'rm -f -- "$auth_file" "$attestation_file"' EXIT
printf '%s' "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin >/dev/null
printf '%s' "$GH_TOKEN" | skopeo login --authfile "$auth_file" -u "$GITHUB_ACTOR" --password-stdin ghcr.io >/dev/null
export REGISTRY_AUTH_FILE="$auth_file"

python3 scripts/tumbleweed_base_mirror.py verify --lock security/tumbleweed-base-image.json
digest="$(python3 -c 'from scripts.tumbleweed_base_mirror import load_lock; print(load_lock()["current_digest"])')"
subject="ghcr.io/veiglbergtech/opensigweave-tumbleweed-base@$digest"
predicate_type="https://opensigweave.dev/attestation/tumbleweed-base/v1"
identity='https://github.com/VeiglbergTech/OpenSigWeave/.github/workflows/security.yml@refs/heads/dev'
cosign verify-attestation \
  --type "$predicate_type" \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --output json "$subject" > "$attestation_file"
python3 scripts/tumbleweed_base_mirror.py verify \
  --lock security/tumbleweed-base-image.json \
  --attestation-json "$attestation_file"
