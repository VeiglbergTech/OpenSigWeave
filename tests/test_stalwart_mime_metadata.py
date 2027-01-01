"""Regression coverage for Stalwart MIME metadata and header mutations."""
import base64
import hashlib
import unittest
from email import policy
from email.parser import BytesParser

from adapters.stalwart import build_stalwart_hook_response


def rewrite(headers, contents, signature):
    payload = {
        "context": {"stage": "data"},
        "envelope": {"from": {"address": "sender@example.test"}, "to": []},
        "message": {"headers": headers, "contents": contents, "size": len(contents)},
    }
    result = build_stalwart_hook_response(payload, signature)
    assert result["action"] == "accept"
    effective = [list(header) for header in headers]
    replacement_count = 0
    for change in result.get("modifications", []):
        kind = change["type"]
        if kind == "deleteHeader":
            matching = [i for i, (name, _) in enumerate(effective)
                        if name.casefold() == change["name"].casefold()]
            # Stalwart counts occurrences from one and treats zero as one.
            occurrence = max(1, change["index"])
            if occurrence <= len(matching):
                effective.pop(matching[occurrence - 1])
        elif kind == "addHeader":
            effective.append([change["name"], " " + change["value"]])
        elif kind == "replaceContents":
            contents = change["value"]
            replacement_count += 1
        else:
            raise AssertionError(f"Unexpected modification: {kind}")
    if replacement_count != 1:
        raise AssertionError("Expected exactly one body replacement")
    raw_headers = "\r\n".join(
        name + ":" + value.rstrip("\r\n") for name, value in effective
    )
    return BytesParser(policy=policy.default).parsebytes(
        (raw_headers + "\r\n\r\n" + contents).encode("utf-8")
    )


class StalwartMimeMetadataTests(unittest.TestCase):
    def test_related_start_still_resolves_after_signature_insertion(self):
        headers = [
            ["From", " sender@example.test"],
            ["MIME-Version", " 1.0"],
            ["Content-Type",
             ' multipart/related; boundary="related"; type="text/html"; '
             'start="<root@example.test>"'],
        ]
        contents = (
            "--related\r\n"
            "Content-Type: image/png\r\n"
            "Content-ID: <existing@example.test>\r\n"
            "Content-Transfer-Encoding: base64\r\n\r\n"
            "AAEC/w==\r\n"
            "--related\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "Content-ID: <root@example.test>\r\n"
            "Content-Disposition: inline\r\n\r\n"
            '<html><body>Hello<img src="cid:existing@example.test"></body></html>\r\n'
            "--related--\r\n"
        )
        parsed = rewrite(headers, contents, {"html": "<p>Signature</p>"})
        self.assertEqual(parsed.get_param("start"), "<root@example.test>")
        image, root = list(parsed.iter_parts())
        self.assertEqual(image["Content-ID"], "<existing@example.test>")
        self.assertEqual(image.get_payload(decode=True), b"\x00\x01\x02\xff")
        self.assertEqual(root.get_all("Content-ID"), ["<root@example.test>"])
        self.assertEqual(root.get_content_disposition(), "inline")
        self.assertIs(parsed.get_body(preferencelist=("html",)), root)
        self.assertIn("Signature", root.get_content())
        self.assertIn("cid:existing@example.test", root.get_content())

    def test_top_level_content_id_moves_to_inner_part_when_cid_asset_wraps_body(self):
        data = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8"
            "/x8AAwMCAO+jR1sAAAAASUVORK5CYII="
        )
        digest = hashlib.sha256(data).hexdigest()
        cid = f"osw-{digest}@assets.opensigweave.invalid"
        headers = [
            ["From", " sender@example.test"],
            ["MIME-Version", " 1.0"],
            ["Content-Type", " text/html; charset=utf-8"],
            ["Content-ID", " <root@example.test>"],
            ["Content-Disposition", " inline"],
        ]
        signature = {
            "html": f'<p>Signature<img src="cid:{cid}"></p>',
            "inline_assets": [{
                "filename": digest + ".png",
                "content_id": cid,
                "content_type": "image/png",
                "base64": base64.b64encode(data).decode("ascii"),
            }],
        }
        parsed = rewrite(headers, "<html><body>Hello</body></html>", signature)
        self.assertEqual(parsed.get_content_type(), "multipart/related")
        self.assertIsNone(parsed["Content-ID"])
        self.assertIsNone(parsed["Content-Disposition"])
        root, image = list(parsed.iter_parts())
        self.assertEqual(root.get_all("Content-ID"), ["<root@example.test>"])
        self.assertEqual(root.get_content_disposition(), "inline")
        self.assertIn("Signature", root.get_content())
        self.assertEqual(image["Content-ID"], f"<{cid}>")
        self.assertEqual(image.get_payload(decode=True), data)

    def test_duplicate_control_headers_are_removed_on_actual_rewrite(self):
        headers = [
            ["From", " sender@example.test"],
            ["Content-Type", " text/plain; charset=utf-8"],
            ["X-OpenSigWeave-Mode", " first"],
            ["x-opensigweave-mode", " second"],
            ["X-OpenSigWeave-Mode", " third"],
            ["X-OpenSigWeave-Injected", " forged"],
            ["x-opensigweave-injected", " another"],
            ["X-OpenSigWeave-Signature", " old"],
            ["X-OpenSigWeave-Signature", " new"],
            ["X-OpenSigWeave-Signature-Code", " 1234"],
            ["X-Unrelated", " preserve"],
        ]
        parsed = rewrite(headers, "Hello", {"html": "<p>Signature</p>"})
        for name in ("X-OpenSigWeave-Mode", "X-OpenSigWeave-Signature",
                     "X-OpenSigWeave-Signature-Code"):
            self.assertIsNone(parsed[name])
        self.assertEqual(parsed.get_all("X-OpenSigWeave-Injected"), ["true"])
        self.assertEqual(parsed["X-Unrelated"], "preserve")
        self.assertIn("Signature", parsed.get_content())


if __name__ == "__main__":
    unittest.main()
