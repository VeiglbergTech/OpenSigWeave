"""Resolve tags to the pulled digest, record upstream identities, and pin the temporary Dockerfile."""
import json
import re
import subprocess
import sys
import time
from pathlib import Path

path, out = Path(sys.argv[1]), Path(sys.argv[2])
records = []
def resolve(match):
    image = match.group(1)
    for attempt in range(5):
        result = subprocess.run(["docker", "pull", image])
        if result.returncode == 0:
            break
        if attempt == 4:
            raise RuntimeError(f"Registry pull failed after five attempts: {image}")
        time.sleep(10 * (2 ** attempt))
    data = json.loads(subprocess.check_output(["docker", "image", "inspect", image]))[0]
    digests = data.get("RepoDigests") or []
    if not digests:
        raise RuntimeError(f"No registry digest for {image}")
    repo = image.split("@")[0]
    if ":" in repo.rsplit("/", 1)[-1]:
        repo = repo.rsplit(":", 1)[0]
    # Docker may qualify Docker Hub references with docker.io/library.
    def normalized(name):
        return name.removeprefix("docker.io/").removeprefix("library/")
    digest = next((d for d in digests if normalized(d.split("@")[0]) == normalized(repo)), None)
    if not digest:
        raise RuntimeError(f"No matching digest for {image}: {digests}")
    records.append({"requested": image, "resolved": digest, "image_id": data["Id"], "created": data.get("Created")})
    (out / "base-images.json").write_text(json.dumps(records, indent=2))
    return "FROM " + (image if "@" in image else digest)
source = path.read_text()
new = re.sub(r"^FROM ([^\s]+)", resolve, source, flags=re.M)
path.write_text(new)
(out / "Dockerfile.resolved").write_text(new)
