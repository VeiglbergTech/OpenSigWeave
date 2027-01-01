"""Cross-adapter tests for managed CID images and unsafe MIME rejection."""
import base64
import hashlib
import unittest
from email import policy
from email.parser import BytesParser

from core.inline_mime import InlineImageError, attach_inline_images
from adapters.postfix.milter import rewrite_message
from adapters.stalwart.hook import build_stalwart_hook_response


def asset():
    data = b"\x89PNG\r\n\x1a\n" + b"sample"
    digest = hashlib.sha256(data).hexdigest()
    cid = f"osw-{digest}@assets.opensigweave.invalid"
    return {"filename": digest + ".png", "content_id": cid,
            "content_type": "image/png", "base64": base64.b64encode(data).decode()}, data


class CIDTransportTests(unittest.TestCase):
    def test_postfix_preserves_existing_attachment_and_embeds_image(self):
        item, raw = asset()
        headers = [("MIME-Version", "1.0"), ("Content-Type", 'multipart/mixed; boundary="mix"')]
        body = (b"--mix\r\nContent-Type: text/html; charset=utf-8\r\n\r\nHello\r\n"
                b"--mix\r\nContent-Type: application/octet-stream\r\n"
                b'Content-Disposition: attachment; filename="report.bin"\r\n'
                b"Content-Transfer-Encoding: base64\r\n\r\nAAECAw==\r\n--mix--\r\n")
        out = rewrite_message(headers, body, f'<p><img src="cid:{item["content_id"]}"></p>',
                              inject_on_replies=True, inline_assets=[item])
        self.assertTrue(out.changed)
        changed_headers = {h.name: h.value for h in out.header_changes if h.value is not None}
        headers = {**dict(headers), **changed_headers}
        wire = b"\r\n".join(k.encode() + b": " + v.encode() for k,v in headers.items()) + b"\r\n\r\n" + out.body
        parsed = BytesParser(policy=policy.default).parsebytes(wire)
        self.assertFalse(parsed.defects)
        self.assertEqual(parsed.get_content_type(), "multipart/related")
        img = next(p for p in parsed.walk() if p.get("Content-ID") == f'<{item["content_id"]}>')
        self.assertEqual(img.get_payload(decode=True), raw)
        self.assertEqual(img.get_content_disposition(), "inline")
        report = next(p for p in parsed.walk() if p.get_filename() == "report.bin")
        self.assertEqual(report.get_payload(decode=True), bytes(range(4)))

    def test_plain_only_never_gets_orphan_image(self):
        item, _ = asset()
        out = rewrite_message([("Content-Type", "text/plain; charset=utf-8")], b"Hello",
                              f'<img src="cid:{item["content_id"]}">',
                              inject_on_replies=True, inline_assets=[item])
        # An image-only signature has no plain-text equivalent. Nothing
        # should be inserted and no unreferenced CID MIME part is generated.
        self.assertFalse(out.changed)
        self.assertEqual(out.body, b"Hello")
        self.assertEqual(out.header_changes, ())

    def test_stalwart_keeps_existing_inline_content_ids(self):
        item, raw = asset()
        payload = {
            "context": {"stage": "data"},
            "envelope": {"from": {"address": "sender@example.org"}},
            "message": {
                "headers": [["From"," sender@example.org\r\n"],
                    ["MIME-Version"," 1.0\r\n"], ["Content-Type"," multipart/related; boundary=\"a\"\r\n"]],
                "contents": ("--a\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
                    "Existing cid:old@example.org\r\n"
                    "--a\r\nContent-Type: image/png\r\nContent-ID: <old@example.org>\r\n"
                    "Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--a--\r\n")
            }
        }
        out = build_stalwart_hook_response(payload, {
            "html": f'<img src="cid:{item["content_id"]}">',
            "inject_on_replies": True, "inline_assets": [item]})
        changes = out["modifications"]
        replacement = next(c["value"] for c in changes if c["type"] == "replaceContents")
        ct = next(c["value"] for c in changes if c["type"] == "addHeader" and c["name"] == "Content-Type")
        parsed = BytesParser(policy=policy.default).parsebytes(
            ("MIME-Version: 1.0\r\nContent-Type: " + ct + "\r\n\r\n" + replacement).encode())
        self.assertFalse(parsed.defects)
        cids = [p.get("Content-ID") for p in parsed.walk() if p.get("Content-ID")]
        self.assertIn("<old@example.org>", cids)
        self.assertEqual(len(cids), len(set(cids)))
        image = next(p for p in parsed.walk() if p.get("Content-ID") == f'<{item["content_id"]}>')
        self.assertEqual(image.get_payload(decode=True), raw)

    def test_plain_only_text_signature_does_not_create_orphan_cid(self):
        item, _ = asset()
        headers = [("Content-Type", "text/plain; charset=utf-8")]
        result = rewrite_message(
            headers, b"Hello",
            f'<p>Contact support <img src="cid:{item["content_id"]}"></p>',
            inject_on_replies=True, inline_assets=[item],
        )
        self.assertTrue(result.changed)
        parsed = BytesParser(policy=policy.default).parsebytes(
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
            + result.body
        )
        self.assertIn("Contact support", parsed.get_content())
        self.assertNotIn(b"Content-ID:", result.body)

    def test_cid_metadata_in_html_comments_or_attributes_is_not_a_displayed_image(self):
        item, _ = asset()
        cases = (
            f'<!-- <img src="cid:{item["content_id"]}"> --><p>Hello</p>',
            f'<p title="cid:{item["content_id"]}">Hello</p>',
            f'<p>cid:{item["content_id"]} is not an image</p>',
            f'<img alt="cid:{item["content_id"]}" src="https://example.test/other.png">',
        )
        for html in cases:
            with self.subTest(html=html):
                message = BytesParser(policy=policy.default).parsebytes(
                    ("Content-Type: text/html; charset=utf-8\r\n\r\n" + html).encode()
                )
                original = message.as_bytes()
                with self.assertRaisesRegex(InlineImageError, "Unreferenced managed image"):
                    attach_inline_images(message, [item])
                self.assertEqual(message.as_bytes(), original)

    def test_img_cid_casefold_and_selfclosing_are_allowed(self):
        item, raw = asset()
        original = (f'Content-Type: text/html; charset=utf-8\r\n\r\n'
                    f'<IMG SRC="CID:{item["content_id"].upper()}" />')
        message = BytesParser(policy=policy.default).parsebytes(original.encode())
        self.assertTrue(attach_inline_images(message, [item]))
        image = next(p for p in message.walk() if p.get("Content-ID") ==
                     f'<{item["content_id"]}>')
        self.assertEqual(image.get_payload(decode=True), raw)

    def test_webp_container_must_have_webp_form_type(self):
        crafted = b"RIFF" + (8).to_bytes(4, "little") + b"NOTW" + b"x" * 8
        digest = hashlib.sha256(crafted).hexdigest()
        cid = f"osw-{digest}@assets.opensigweave.invalid"
        forged = {
            "filename": digest + ".webp", "content_id": cid,
            "content_type": "image/webp", "base64": base64.b64encode(crafted).decode()
        }
        message = BytesParser(policy=policy.default).parsebytes(
            (f'Content-Type: text/html; charset=utf-8\r\n\r\n'
             f'<img src="cid:{cid}">').encode()
        )
        before = message.as_bytes()
        with self.assertRaisesRegex(InlineImageError, "integrity, media type"):
            attach_inline_images(message, [forged])
        self.assertEqual(message.as_bytes(), before)

    def test_rejects_tampering_and_collisions_before_mutation(self):
        item, data = asset()
        raw = BytesParser(policy=policy.default).parsebytes(
            (f'Content-Type: text/html\r\n\r\n<img src="cid:{item["content_id"]}">').encode())
        for tampered in (
            {**item, "base64": base64.b64encode(data + b"tamper").decode()},
            {**item, "content_type": "image/gif"},
            {**item, "base64": base64.b64encode(data * 250000).decode()},
        ):
            with self.assertRaises(InlineImageError):
                attach_inline_images(raw, [tampered])
            self.assertEqual(raw.get_content_type(), "text/html")
        with self.assertRaises(InlineImageError):
            attach_inline_images(raw, [item, item])
        self.assertEqual(raw.get_content_type(), "text/html")


if __name__ == "__main__":
    unittest.main()
