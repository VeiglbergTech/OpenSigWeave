#!/usr/bin/env bash
# Classic archive interoperability with an independently built Debian stable age.
# No production secrets, network or old application binaries during crypto tests.
set -Eeuo pipefail
umask 077
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT
evidence="$RUNNER_TEMP/runtime-evidence"
docker pull debian:trixie-slim >/dev/null
base="$(docker image inspect debian:trixie-slim --format '{{index .RepoDigests 0}}')"
test -n "$base"
printf '%s\n' "$base" > "$evidence/legacy-age-base.txt"
printf 'FROM %s\nRUN apt-get -o Acquire::Retries=3 update && apt-get install -y --no-install-recommends age && rm -rf /var/lib/apt/lists/*\n' "$base" | docker build -f - -t osw-classic-age-reference:local "$fixture"
# Keep arguments explicit, without shell expansion inside the reference container.
ref() { local tool="$1"; shift; docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -v "$fixture:/fixture" --entrypoint "$tool" osw-classic-age-reference:local "$@"; }
ref age --version > "$evidence/legacy-age-version.txt"
ref age-keygen -o /fixture/classic.key
identity="$(grep -E '^AGE-SECRET-KEY-[A-Z0-9]+$' "$fixture/classic.key")"
[[ "$identity" =~ ^AGE-SECRET-KEY-[A-Z0-9]+$ ]]
echo "::add-mask::$identity"
recipient="$(ref age-keygen -y /fixture/classic.key)"
[[ "$recipient" =~ ^age1[0-9a-z]+$ && ! "$recipient" =~ ^age1pq1 ]]
name=opensigweave-before-update-20261217T000000Z-bbbbbbbbbbbb.age
docker compose exec -T -e BACKUP_AGE_RECIPIENT="$recipient" -e BACKUP_AGE_IDENTITY="$identity" opensigweave python -c 'from backup_engine import create_preupdate_backup; import sys; create_preupdate_backup(sys.argv[1])' "$name"
docker compose exec -T opensigweave python -c 'from pathlib import Path; import sys; sys.stdout.buffer.write((Path("/app/backups")/sys.argv[1]).read_bytes())' "$name" > "$fixture/new.age"
ref age --decrypt -i /fixture/classic.key -o /fixture/archive /fixture/new.age
ref age --encrypt -r "$recipient" -o /fixture/old.age /fixture/archive
docker compose exec -T opensigweave python -c 'import sys; from pathlib import Path; Path("/app/backups/.legacy-age-test.age").write_bytes(sys.stdin.buffer.read())' < "$fixture/old.age"
docker compose exec -T -e BACKUP_AGE_IDENTITY="$identity" opensigweave python - <<'PY'
import os
import subprocess
import tempfile
from pathlib import Path
from backup_engine import restore_application_to_new_directory
root = Path("/app/backups")
with tempfile.TemporaryDirectory(dir=root) as work:
    key = Path(work) / "key"
    key.write_text(os.environ["BACKUP_AGE_IDENTITY"] + "\n")
    key.chmod(0o600)
    target = Path(work) / "restored"
    manifest = restore_application_to_new_directory(root / ".legacy-age-test.age", key, target)
    assert manifest["metadata"]["backup_kind"] == "application"
    dump = target / "database/opensigweave.dump"
    assert dump.read_bytes().startswith(b"PGDMP")
    subprocess.run(["pg_restore","--list",str(dump)],check=True,stdout=subprocess.DEVNULL)
(root / ".legacy-age-test.age").unlink()
PY
printf '%s\n' 'Classic age interoperability and application archive verification passed' > "$evidence/legacy-age-result.txt"
