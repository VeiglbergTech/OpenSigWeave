"""Cross-validate the Rspamd nested fixture with Python's MIME parser."""
from email import policy
import hashlib
from email.parser import BytesParser
from pathlib import Path
import sys

# CI fixture evidence must not turn green when PYTHONOPTIMIZE=1 removes all
# plain "assert" checks. Fail BEFORE reading the fixture in that mode.
if not __debug__:
    raise SystemExit("Fixture validation requires Python assertions enabled")

raw = Path(sys.argv[1]).read_bytes()
message = BytesParser(policy=policy.default).parsebytes(raw)
parts = list(message.walk())
assert all(not item.defects for item in parts), [
    (item.get_content_type(), item.defects) for item in parts
]
types = [item.get_content_type() for item in parts]
assert types == [
    "multipart/mixed",
    "multipart/alternative",
    "text/plain",
    "multipart/related",
    "text/html",
    "image/png",
    "multipart/alternative",
    "text/plain",
    "text/html",
    "application/octet-stream",
    "text/calendar",
], types
assert len(message["Subject"]) > 1500, "folded long header lost"
assert message["X-Trace"] == "value"
assert parts[2].get_content().startswith("Hallo München 🌍")
assert "OSW_INSERT" in parts[2].get_content()
assert parts[4].get("Content-ID") == "<html-part>"
assert parts[4]["X-Body-Trace"] == "123"
assert "Grüße" in parts[4].get_content()
assert 'cid:logo1' in parts[4].get_content()
assert parts[5].get("Content-ID") == "<logo1>"
assert parts[5].get_payload(decode=True) == b"\x00\x01\x02\xff"
assert parts[5].get_filename() == "logo.png"
assert parts[7].get_content().index("OSW_INSERT") < parts[7].get_content().index("On Wednesday wrote:")
assert parts[8].get_content().index("OSW_INSERT") < parts[8].get_content().index("gmail_quote")
assert parts[9].get_payload(decode=True) == b"\x01\x02\x03\x04"
assert parts[9]["X-File-Trace"] == "intact"
assert parts[9].get_filename() == "document.bin"
# Preserve binary parts at the decoded-byte level. The Lua Rspamd adapter
# may pass untouched attachments as rspamd_text, not only Lua strings.
for mime_type, expected in (('image/png', b'\x00\x01\x02\xff'),
                            ('application/octet-stream', b'\x01\x02\x03\x04')):
    leaves = [p for p in parts if p.get_content_type() == mime_type]
    assert len(leaves) == 1, mime_type
    assert hashlib.sha256(leaves[0].get_payload(decode=True)).digest() == (
        hashlib.sha256(expected).digest()
    ), 'binary content changed during MIME rewrite'
all_content_ids = [p.get('Content-ID') for p in parts if p.get('Content-ID')]
assert len(all_content_ids) == len(set(all_content_ids)), (
    'duplicate Content-ID after rewrite', all_content_ids
)
assert '<logo1>' in all_content_ids

expected_ics = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\n"
    b"BEGIN:VEVENT\r\nUID:opensigweave@example.test\r\n"
    b"SUMMARY:Calendar invite\r\nEND:VEVENT\r\nEND:VCALENDAR"
)
assert parts[10].get_payload(decode=True) == expected_ics, (
    "SOGo iCalendar MIME part must stay unchanged, not be signed"
)
# Rspamd 4.2.3 legally infers text/plain for ordinary MIME leaves lacking
# Content-Type. The serializer must add explicit UTF-8/QP metadata on rewrite
# and still preserve any unrelated existing fields.
for suffix, custom_header in ((".implicit.eml", False),
                              (".implicit-headers.eml", True)):
    item = BytesParser(policy=policy.strict).parsebytes(
        Path(sys.argv[1] + suffix).read_bytes()
    )
    leaves = list(item.walk())
    assert len(leaves) == 2, [p.get_content_type() for p in leaves]
    assert leaves[1].get_content_type() == "text/plain"
    assert leaves[1].get_content_charset() == "utf-8"
    assert leaves[1].get("Content-Transfer-Encoding") == "quoted-printable"
    assert "[NEW SIGNATURE]" in leaves[1].get_content()
    assert not any(p.defects for p in leaves)
    if custom_header:
        assert leaves[1]["Content-Disposition"] == "inline"
        assert leaves[1]["X-Safe-Test"] == "kept"
    else:
        assert leaves[1]["Content-Disposition"] is None

print("Rspamd MIME matrix passed: nested siblings, inline CID, attachments, UTF-8, long headers, QP/base64 input, replies")
