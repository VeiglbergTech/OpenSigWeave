"""Tests for conservative placement before quoted reply history."""
import unittest

from core.signature_placement import (
    find_html_quote_boundary,
    find_plain_quote_boundary,
    insert_signature,
)


class SignaturePlacementTests(unittest.TestCase):
    def test_german_outlook_headers_are_detected(self):
        body = "Antwort\n\nVon: Max\nGesendet: Montag\nAn: Ada\nBetreff: Frage\n"
        self.assertEqual(body[find_plain_quote_boundary(body):].splitlines()[0], "Von: Max")

    def test_english_reply_separator_is_detected(self):
        body = "Thanks for your message.\n\nOn Monday, Max wrote:\n> Old text"
        self.assertEqual(body[find_plain_quote_boundary(body):], "On Monday, Max wrote:\n> Old text")

    def test_plain_quoted_lines_are_detected(self):
        body = "New answer\n\n> quoted text"
        result, detected = insert_signature(body, "Signature", html=False)
        self.assertTrue(detected)
        self.assertLess(result.index("Signature"), result.index("> quoted text"))
        self.assertEqual(result, "New answer\n\nSignature\n\n> quoted text")

    def test_gmail_quote_container_is_detected(self):
        body = '<div>New answer</div><div class="gmail_quote">Old answer</div>'
        boundary = find_html_quote_boundary(body)
        self.assertTrue(body.startswith('<div class="gmail_quote"', boundary))

    def test_blockquote_is_detected_case_insensitively(self):
        body = "<div>New answer</div><BLOCKQUOTE>Old answer</BLOCKQUOTE>"
        result, detected = insert_signature(body, "<p>Signature</p>", html=True)
        self.assertTrue(detected)
        self.assertLess(result.index("Signature"), result.index("<BLOCKQUOTE>"))

    def test_html_comment_or_attribute_cannot_spoof_quoted_history(self):
        templates = (
            '<div>New content</div><!-- <blockquote>not a real quote</blockquote> -->',
            '<div title=\'<div class="gmail_quote">fake\'>New content</div>',
            '<div>New content</div><script>var x = "<blockquote>";</script>',
        )
        for body in templates:
            with self.subTest(body=body):
                self.assertIsNone(find_html_quote_boundary(body))
                rewritten, detected = insert_signature(
                    body, "<p>Signature</p>", html=True
                )
                self.assertFalse(detected)
                self.assertEqual(rewritten.count("<p>Signature</p>"), 1)

    def test_decorative_horizontal_rule_is_not_a_reply_boundary(self):
        body = '<html><body><p>First line</p><hr><p>Still newly written text</p></body></html>'
        rewritten, quoted = insert_signature(body, "<p>Signature</p>", html=True)
        self.assertFalse(quoted)
        self.assertGreater(rewritten.index("Signature"), rewritten.index("Still newly written"))
        self.assertLess(rewritten.index("Signature"), rewritten.index("</body>"))

    def test_html_wrapper_without_body_places_signature_inside_html(self):
        body = '<html><div>Composer content</div></html>'
        result, quoted = insert_signature(body, "<p>Signature</p>", html=True)
        self.assertFalse(quoted)
        self.assertLess(result.index("<p>Signature</p>"), result.index("</html>"))

    def test_still_detects_real_mixed_case_and_multiple_client_quote_containers(self):
        examples = (
            '<DIV Class="gmail_quote"><p>Old</p></DIV>',
            '<div CLASS="yahoo_quoted">Old</div>',
            '<div id="divRplyFwdMsg">From: sender</div>',
            '<blockquote type="cite">Thunderbird</blockquote>',
            '<div class="moz-cite-prefix">On Monday wrote:</div>',
            '<div class="reply-forward">Forwarded</div>',
        )
        for quote in examples:
            with self.subTest(quote=quote):
                body = "<div>New reply</div>" + quote
                rewritten, detected = insert_signature(
                    body, "<p>Signature</p>", html=True
                )
                self.assertTrue(detected)
                self.assertLess(rewritten.index("Signature"), rewritten.index(quote))

    def test_unknown_format_uses_safe_append_fallback(self):
        body = "A new message without a recognised quote"
        result, detected = insert_signature(body, "Signature", html=False)
        self.assertFalse(detected)
        self.assertEqual(result, body + "\n\nSignature")

    def test_html_fallback_keeps_signature_inside_body(self):
        body = "<html><body>New message</body></html>"
        result, detected = insert_signature(body, "<p>Signature</p>", html=True)
        self.assertFalse(detected)
        self.assertLess(result.index("Signature"), result.index("</body>"))


    def test_thunderbird_html_cite_prefix_is_detected(self):
        body = (
            "<html><body><div>Neue Antwort</div>"
            '<div class="moz-cite-prefix">Am Dienstag schrieb Max:</div>'
            '<blockquote type="cite">Alte Nachricht</blockquote>'
            "</body></html>"
        )
        result, detected = insert_signature(body, "<p>Signatur</p>", html=True)
        self.assertTrue(detected)
        self.assertLess(result.index("Signatur"), result.index('class="moz-cite-prefix"'))
        self.assertLess(result.index("Signatur"), result.index("<blockquote type=\"cite\""))

    def test_outlook_html_reply_container_is_detected(self):
        body = (
            "<html><body><div>Neue Antwort</div>"
            '<div id="divRplyFwdMsg"><b>From:</b> Max<br>Sent: Monday</div>'
            "</body></html>"
        )
        result, detected = insert_signature(body, "<p>Signatur</p>", html=True)
        self.assertTrue(detected)
        self.assertLess(result.index("Signatur"), result.index('id="divRplyFwdMsg"'))


if __name__ == "__main__":
    unittest.main()
