"""Sanitized reproduction of the nested 2026-12-08 SOGo MIME defect.

This fixture contains no addresses, subjects or binary attachments from the
user's actual EML. The five stray "--" lines in the observed mail are confirmed
by independent strict Python and Go MIME parsers; their upstream origin remains
unproven until an unmodified pre-signing SMTP capture is available.
"""
import hashlib
import unittest
from email import policy
from email.errors import MissingHeaderBodySeparatorDefect
from email.message import EmailMessage
from email.parser import BytesParser

from adapters.postfix_milter import rewrite_message


def _mail():
    outer = EmailMessage()
    outer["From"] = "sender@example.test"
    outer["To"] = "receiver@example.test"
    outer["Subject"] = "Fwd: nested"
    outer.make_related()
    outer.set_boundary("osw")

    mixed = EmailMessage()
    mixed.make_mixed()
    mixed.set_boundary("mix")

    alternatives = EmailMessage()
    alternatives.make_alternative()
    alternatives.set_boundary("alt")
    alternatives.add_alternative(
        "New message\r\n\r\n-------- Original-Nachricht --------\r\n"
        "Betreff: previous\r\nDatum: 2026-12-08\r\n"
        "Von: sender@example.test\r\nAn: receiver@example.test\r\n\r\n"
        "Old OpenSigWeave signature",
        subtype="plain",
    )
    alternatives.add_alternative(
        "<html><body><p>New message<br><br>"
        "-------- Original-Nachricht --------<br>"
        "Betreff: previous<br>Datum: 2026-12-08<br>"
        "Von: sender@example.test<br>An: receiver@example.test"
        "<br>Old OpenSigWeave signature</p>"
        '<img src="cid:prior1"></body></html>',
        subtype="html",
    )
    mixed.attach(alternatives)
    old_image = EmailMessage()
    image_bytes = bytes(range(256))
    old_image.set_content(image_bytes, maintype="image", subtype="png")
    old_image.add_header("Content-ID", "<prior1>")
    old_image.add_header("Content-Disposition", "inline", filename="old.png")
    mixed.attach(old_image)
    outer.attach(mixed)

    osw_image = EmailMessage()
    osw_image.set_content(b"other image data", maintype="image", subtype="webp")
    osw_image.add_header("Content-ID", "<new-osw>")
    outer.attach(osw_image)
    return outer.as_bytes(policy=policy.SMTP), image_bytes


class NestedSogoMimeSafetyTests(unittest.TestCase):
    def test_strict_parser_accepts_anonymized_nested_related_mixed_alternative(self):
        raw, original_image = _mail()
        result = BytesParser(policy=policy.strict).parsebytes(raw)
        self.assertEqual(len(list(result.walk())), 7)
        images = [p for p in result.walk() if p.get_content_type() == "image/png"]
        self.assertEqual(len(images), 1)
        self.assertEqual(images[0]["Content-ID"], "<prior1>")
        self.assertEqual(hashlib.sha256(images[0].get_payload(decode=True)).digest(),
                         hashlib.sha256(original_image).digest())

    def test_standalone_dash_before_part_headers_is_a_real_mime_defect(self):
        raw, _ = _mail()
        malformed = raw.replace(b"--mix\r\n", b"--mix\r\n--\r\n", 1)
        self.assertNotEqual(raw, malformed)
        with self.assertRaises(MissingHeaderBodySeparatorDefect):
            BytesParser(policy=policy.strict).parsebytes(malformed)
        tolerant = BytesParser(policy=policy.default).parsebytes(malformed)
        self.assertTrue(any(p.defects for p in tolerant.walk()))

    def test_lone_dash_at_each_nested_mime_level_fails_closed(self):
        """Reproduce the observed stray delimiter shape without user EML bytes."""
        raw, _ = _mail()
        head, sep, body = raw.partition(b"\r\n\r\n")
        self.assertTrue(sep)
        headers = []
        for line in head.decode("ascii").split("\r\n"):
            name, value = line.split(":", 1)
            headers.append((name, value))
        for boundary in (b"osw", b"mix", b"alt"):
            with self.subTest(boundary=boundary):
                opening = b"--" + boundary + b"\r\n"
                self.assertIn(opening, body)
                contaminated = body.replace(
                    opening, opening + b"--\r\n", 1
                )
                with self.assertRaises(MissingHeaderBodySeparatorDefect):
                    BytesParser(policy=policy.strict).parsebytes(
                        head + sep + contaminated
                    )
                result = rewrite_message(
                    headers, contaminated, "<div>NEW SIGNATURE</div>",
                    inject_on_replies=True,
                )
                self.assertFalse(result.changed)
                self.assertEqual(result.body, contaminated)
                self.assertEqual(result.header_changes, ())

    def test_postfix_skips_corrupted_input_without_partial_mutation(self):
        raw, _ = _mail()
        head, sep, body = raw.partition(b"\r\n\r\n")
        self.assertTrue(sep)
        headers = []
        for line in head.decode("ascii").split("\r\n"):
            name, value = line.split(":", 1)
            headers.append((name, value))
        malformed = body.replace(b"--mix\r\n", b"--mix\r\n--\r\n", 1)
        result = rewrite_message(headers, malformed, "<div>NEW SIGNATURE</div>",
                                 inject_on_replies=True)
        self.assertFalse(result.changed)
        self.assertEqual(result.body, malformed)
        self.assertEqual(result.header_changes, ())


if __name__ == "__main__":
    unittest.main()
