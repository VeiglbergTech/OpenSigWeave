"""CI-only synthetic directory collaborator for the signature HTTP benchmark.

This file lives under tests/ (excluded from all application images), is mounted
read-only in a dedicated disposable Compose stack, and is never the normal
entrypoint. The real provisioning guard and rendering service remain active.
"""
import os
import uuid
import re
import subprocess
import sys

assert os.environ.get("OSW_CI_BENCHMARK_FIXTURE") == "1"
assert os.environ.get("POSTGRES_DB") == "opensigweave"
assert os.environ.get("APP_ALLOWED_HOSTS") == "signature.example.test,localhost"
assert os.environ.get("UVICORN_WORKERS", "1") == "1"
assert os.getuid() == 10001
os.umask(0o077)
subprocess.run([sys.executable, "/app/scripts/startup_migration.py"], check=True)
subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True)

import main
from identity.attributes import IdentityAttributes

class SyntheticDirectory:
    async def get_attributes(self, email):
        if not re.fullmatch(r"user00(?:[0-5][0-9]|6[0-3])@bench-(?:static|rotation|large)\.example\.test", email):
            return IdentityAttributes()
        return IdentityAttributes(
            principal_id=uuid.uuid5(uuid.NAMESPACE_DNS, email).hex, first_name="Benchmark", last_name="User",
            groups=frozenset({"ci-benchmark-signatures"}),
        )

real_get = main.identity_provider_registry.get
def get(provider_id):
    return SyntheticDirectory() if provider_id == "benchmark-oidc" else real_get(provider_id)

main.identity_provider_registry.get = get
from scripts.web_runtime import main as serve
serve()
