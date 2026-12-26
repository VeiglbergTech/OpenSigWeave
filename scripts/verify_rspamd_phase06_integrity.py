#!/usr/bin/env python3
"""Phase-06 synthetic MIME/CID byte-integrity verification.

All messages and attachments are deterministic, synthetic, local ephemeral
fixtures. The 1/25-MiB cases use Python's email MIME parser; 50-100 MiB
cases use bounded streaming SHA-256 and exact encoded-line verification.
This does NOT prove native Rspamd/Mailcow, live SMTP acceptance or DKIM.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "tests" / "rspamd_phase06_integrity_case.lua"
MIB = 1048576
BOUNDARY = b"--phase06"
SIGNATURE = b"OSW_PHASE06_SIGNATURE"
CID = b"osw-" + b"a" * 64 + b"@assets.opensigweave.invalid"


def scan(path: Path) -> dict:
    """Streaming integrity scan: never load whole 100-MiB mail."""
    encoded = hashlib.sha256()
    decoded = hashlib.sha256()
    encoded_bytes = 0
    decoded_bytes = 0
    original_attachment_parts = 0
    closed_parts = 0
    sign_count = 0
    cid_count = 0
    related = 0
    state = "outside"
    headers = []
    with path.open("rb", buffering=1024 * 1024) as fh:
        for line in fh:
            if len(line) > 256 * 1024:
                raise AssertionError("MIME physical line exceeds 256 KiB")
            if line == BOUNDARY + b"\r\n" or line == BOUNDARY + b"--\r\n":
                if state == "attachment":
                    original_attachment_parts += 1
                state = "headers" if line == BOUNDARY + b"\r\n" else "outside"
                if line == BOUNDARY + b"--\r\n":
                    closed_parts += 1
                headers = []
                continue
            if state == "headers":
                if line in (b"\r\n", b"\n"):
                    raw = b"".join(headers).lower()
                    state = ("attachment" if
                             b"content-type: application/octet-stream" in raw
                             and b"filename=\"payload.bin\"" in raw
                             else "other")
                else:
                    if sum(map(len, headers)) + len(line) > 65536:
                        raise AssertionError("part headers too large")
                    headers.append(line)
                continue
            if state == "attachment":
                # These exact 76-column base64 lines must survive re-encoding
                # and the outer CID wrapper UNCHANGED, including CRLF.
                if len(line) != 78 or not line.endswith(b"\r\n"):
                    raise AssertionError("encoded attachment wire framing changed")
                sample = line[:-2]
                if sample != b"QUJD" * 19:
                    raise AssertionError("encoded attachment bytes changed")
                encoded.update(line)
                encoded_bytes += len(line)
                value = base64.b64decode(sample, validate=True)
                decoded.update(value)
                decoded_bytes += len(value)
            else:
                if SIGNATURE in line:
                    sign_count += line.count(SIGNATURE)
                if line.startswith(b"Content-ID: <") and CID in line:
                    cid_count += 1
                if line.lower().startswith(b"content-type: multipart/related"):
                    related += 1
    if state == "attachment":
        raise AssertionError("attachment has no closing multipart delimiter")
    if original_attachment_parts != 1 or closed_parts != 1:
        raise AssertionError("unexpected number of attachment parts/boundaries")
    if encoded_bytes == 0 or decoded_bytes == 0:
        raise AssertionError("attachment empty")
    return {
        "encoded_sha256": encoded.hexdigest(),
        "decoded_sha256": decoded.hexdigest(),
        "encoded_bytes": encoded_bytes,
        "decoded_bytes": decoded_bytes,
        "signature_count": sign_count,
        "cid_count": cid_count,
        "related_header_count": related,
    }


def parsed_small(path: Path, *, wrapped: bool) -> None:
    from email.parser import BytesParser
    from email import policy
    with path.open("rb") as stream:
        message = BytesParser(policy=policy.default).parse(stream)
    assert not message.defects, message.defects
    assert message.get_content_type() == (
        "multipart/related" if wrapped else "multipart/mixed")
    parts = [piece for piece in message.walk() if not piece.is_multipart()]
    kinds = [piece.get_content_type() for piece in parts]
    assert kinds.count("text/plain") == 1, kinds
    assert kinds.count("text/html") == 1, kinds
    assert kinds.count("application/octet-stream") == 1, kinds
    assert kinds.count("image/png") == (1 if wrapped else 0), kinds
    attach = next(p for p in parts if p.get_content_type() == "application/octet-stream")
    assert attach.get_filename() == "payload.bin"
    assert attach.get_payload(decode=True)
    if wrapped:
        for kind in ("text/plain", "text/html"):
            piece = next(p for p in parts if p.get_content_type() == kind)
            assert SIGNATURE.decode() in piece.get_content(), kind


def child_memory_limit():
    cap = 2048 * MIB
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))


def verify_one(size_mib: int, lua: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="osw-phase06-") as dirname:
        folder = Path(dirname)
        source, result = folder / "input.eml", folder / "output.eml"
        job = subprocess.run(
            [lua, str(CASE), str(size_mib * MIB), str(source), str(result)],
            cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
            close_fds=True, timeout=240, check=False,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"},
            preexec_fn=child_memory_limit,
        )
        if job.returncode:
            # stderr comes only from the fixed synthetic fixture; truncate
            # to avoid ever promoting such output into a persistent artifact.
            raise AssertionError("Lua synthetic integrity case failed at "
                                 f"{size_mib} MiB, status {job.returncode}, "
                                 "see job's ephemeral stderr")
        if source.stat().st_size != size_mib * MIB:
            raise AssertionError("source fixture size mismatch")
        if not result.is_file() or result.stat().st_size > 120 * MIB:
            raise AssertionError("missing/oversized output")
        original = scan(source)
        transformed = scan(result)
        for key in ("encoded_sha256", "decoded_sha256",
                    "encoded_bytes", "decoded_bytes"):
            if original[key] != transformed[key]:
                raise AssertionError(f"unmodified attachment mismatch: {key}")
        assert original["signature_count"] == 0
        assert transformed["signature_count"] == 2
        assert transformed["cid_count"] == 1
        assert transformed["related_header_count"] == 1
        if size_mib <= 25:
            parsed_small(source, wrapped=False)
            parsed_small(result, wrapped=True)
        return {"size_mib": size_mib,
                "input_bytes": source.stat().st_size,
                "output_bytes": result.stat().st_size,
                "parsed_by_python_email": size_mib <= 25,
                "byte_identical_attachment": True,
                "attachment_encoded_sha256": original["encoded_sha256"],
                "attachment_decoded_sha256": original["decoded_sha256"],
                "signatures": transformed["signature_count"],
                "managed_cids": transformed["cid_count"]}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sizes-mib", default="1,25,50,75,95,100")
    p.add_argument("--lua", default="lua5.1")
    p.add_argument("--source-sha", required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    pieces = args.sizes_mib.split(",")
    if len(set(pieces)) != len(pieces) or not pieces or any(
        item not in {"1", "25", "50", "75", "95", "100"} for item in pieces
    ):
        p.error("allowed sizes: unique subset of 1,25,50,75,95,100")
    outcome = {"schema": 1, "source_sha": args.source_sha,
               "measurement_class": "synthetic_lua_eml_integrity_not_native_rspamd",
               "dkim_verified": False, "smtp_verified": False, "rows": []}
    for size in map(int, pieces):
        result = verify_one(size, args.lua)
        outcome["rows"].append(result)
        print(f"PASS: synthetic {size} MiB, MIME/CID and unchanged "
              "attachment SHA-256")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(outcome, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
