"""Validate the public adapter trust anchor shipped in the Engine image."""
import base64
import os
from pathlib import Path
import tempfile

from scripts import adapter_package as pkg


PUBLISHER_FILE = Path(__file__).with_name("adapter_publisher.json")


def bundled_publisher() -> tuple[bytes, str]:
    """Only the public key in the reviewed Engine tree, never release assets."""
    try:
        row = pkg.decode(PUBLISHER_FILE.read_bytes())
        if set(row) != {"key_id", "public_key_pem_b64"}:
            raise ValueError
        public = base64.b64decode(row["public_key_pem_b64"], validate=True)
        with tempfile.TemporaryDirectory(prefix="osw-anchor-") as directory:
            folder = Path(directory)
            if (pkg._key_id(public, folder) != row["key_id"] or
                    pkg._openssl("pkey", "-pubin", "-in", str(folder / "publisher.pem"),
                                 "-pubout") != public):
                raise ValueError
        return public, row["key_id"]
    except FileNotFoundError:
        raise pkg.PackageError("PUBLISHER_TRUST_NOT_CONFIGURED") from None
    except (ValueError, TypeError, OSError, RecursionError):
        raise pkg.PackageError("INVALID_PUBLISHER_TRUST") from None


if __name__ == "__main__":
    if bundled_publisher()[1] != os.environ.get("OSW_ADAPTER_PUBLISHER_KEY_ID"):
        raise SystemExit("Protected signing pin differs from the Engine publisher")
