"""Synthetic mail-client MIME fixtures for delivery-path regressions.

These verify format invariants for Outlook, Thunderbird and SOGo-like mail.
They are NOT claims of acceptance by live clients or a real mailcow SMTP/DKIM stack.
"""
import base64
import hashlib
import unittest
from email import policy
from email.parser import BytesParser

from adapters.postfix.milter import rewrite_message
from adapters.stalwart.hook import build_stalwart_hook_response


def _fixture(client, plain_quote, html_quote):
    original_binary = bytes(range(256))
    attachment = base64.b64encode(original_binary).decode("ascii")
    plain = "New answer\r\n\r\n" + plain_quote
    html = "<html><body><p>New answer</p>" + html_quote + "</body></html>"
    body = (
        "--outer\r\n"
        'Content-Type: multipart/alternative; boundary="alternatives"\r\n\r\n'
        "--alternatives\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Transfer-Encoding: 8bit\r\n\r\n"
        + plain + "\r\n"
        "--alternatives\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Transfer-Encoding: 8bit\r\n\r\n"
        + html + "\r\n"
        "--alternatives--\r\n"
        "--outer\r\n"
        "Content-Type: application/octet-stream\r\n"
        'Content-Disposition: attachment; filename="proof.bin"\r\n'
        "Content-Transfer-Encoding: base64\r\n\r\n"
        + attachment + "\r\n"
        "--outer--\r\n"
    ).encode("utf-8")
    headers = [
        ("From", " sender@example.org"),
        ("To", " recipient@example.org"),
        ("Subject", " Re: Field report"),
        ("In-Reply-To", " <old@example.org>"),
        ("X-Mailer", f" {client}"),
        ("MIME-Version", " 1.0"),
        ("Content-Type", ' multipart/mixed; boundary="outer"'),
    ]
    return headers, body, original_binary


def _parsed(headers, body):
    head = b"\r\n".join(
        name.encode("ascii") + b":" + value.encode("utf-8")
        for name, value in headers
    )
    return BytesParser(policy=policy.default).parsebytes(
        head + b"\r\n\r\n" + body
    )


def _assert_integrity(test, parsed, original_binary, html_token):
    test.assertFalse(parsed.defects)
    attachments = [part for part in parsed.walk()
                   if part.get_filename() == "proof.bin"]
    test.assertEqual(len(attachments), 1)
    test.assertEqual(
        hashlib.sha256(attachments[0].get_payload(decode=True)).digest(),
        hashlib.sha256(original_binary).digest(),
    )
    parts = {p.get_content_type(): p.get_content()
             for p in parsed.walk() if p.get_content_type()
             in {"text/plain", "text/html"}}
    test.assertEqual(set(parts), {"text/plain", "text/html"})
    for kind, content in parts.items():
        test.assertEqual(content.count("OpenSigWeave signature"), 1, kind)
        test.assertLess(content.index("OpenSigWeave signature"),
                        content.index("Quoted history"), kind)
    test.assertIn(html_token, parts["text/html"])


class MailclientMimeRegressionTests(unittest.TestCase):
    def test_outlook_thunderbird_sogo_both_adapters_keep_original_attachments(self):
        clients = [
            ("Outlook German",
             "Von: Max\r\nGesendet: Dienstag\r\nAn: Empfaenger\r\nQuoted history",
             '<div id="divRplyFwdMsg"><b>Von:</b> Max</div><p>Quoted history</p>',
             "divRplyFwdMsg"),
            ("Thunderbird",
             "On Tuesday, Max wrote:\r\n> Quoted history",
             '<div class="moz-cite-prefix">Am Dienstag schrieb Max:</div>'
             '<blockquote type="cite">Quoted history</blockquote>',
             "moz-cite-prefix"),
            ("SOGo",
             "> Quoted history",
             '<blockquote type="cite">Quoted history</blockquote>',
             "blockquote"),
        ]
        for client, plain_quote, html_quote, html_token in clients:
            for adapter in ("postfix", "stalwart"):
                with self.subTest(client=client, adapter=adapter):
                    headers, original_body, original_binary = _fixture(
                        client, plain_quote, html_quote
                    )
                    if adapter == "postfix":
                        result = rewrite_message(
                            headers, original_body,
                            "<p>OpenSigWeave signature</p>",
                            inject_on_replies=True,
                        )
                        self.assertTrue(result.changed)
                        new_headers = list(headers)
                        for change in result.header_changes:
                            folded = change.name.casefold()
                            if change.value is None:
                                new_headers = [
                                    (name, value) for name, value in new_headers
                                    if name.casefold() != folded
                                ]
                            else:
                                new_headers.append((change.name, " " + change.value))
                        parsed = _parsed(new_headers, result.body)
                    else:
                        payload = {
                            "context": {"stage": "data"},
                            "envelope": {"from": {"address": "sender@example.org"}},
                            "message": {
                                "headers": [[n, v + "\r\n"] for n, v in headers],
                                "contents": original_body.decode("utf-8"),
                            },
                        }
                        response = build_stalwart_hook_response(
                            payload, {
                                "html": "<p>OpenSigWeave signature</p>",
                                "inject_on_replies": True,
                            },
                        )
                        modifications = response.get("modifications", [])
                        replacement = next(
                            mod["value"] for mod in modifications
                            if mod["type"] == "replaceContents"
                        )
                        updated_headers = list(headers)
                        for mod in modifications:
                            if mod["type"] == "deleteHeader":
                                updated_headers = [
                                    (name, value) for name, value in updated_headers
                                    if name.casefold() != mod["name"].casefold()
                                ]
                            elif mod["type"] == "addHeader":
                                updated_headers.append((mod["name"], " " + mod["value"]))
                        parsed = _parsed(updated_headers, replacement.encode("utf-8"))
                    _assert_integrity(
                        self, parsed, original_binary, html_token
                    )



    def test_multilingual_sogo_nested_forward_first_boundary_in_both_adapters(self):
        """Synthetic, no real-client claim: both adapters place a fresh signature
        before the FIRST forward, preserving older signatures and binary MIME."""
        headings = {
            "German": "Original-Nachricht",
            "English": "Original Message",
            "French": "Message original",
            "Italian": "Messaggio originale",
            "Spanish": "Mensaje Original",
            "Polish": "Oryginalna wiadomość",
            "Finnish": "Alkuperäinen viesti",
            "Chinese": "原始訊息",
            "Japanese": "元のメッセージ",
            "Korean": "원본 메시지",
            "Arabic": "الرسالة الاصلية",
            "Hebrew": "הודעה מקורית",
        }
        for locale, heading in headings.items():
            first = f"-------- {heading} --------"
            earlier = "-------- Original Message --------"
            plain_history = (
                f"{first}\r\nSubject: Fwd: previous\r\n"
                "Date: 2026-12-08 20:08\r\nFrom: sender@example.org\r\n"
                "To: receiver@example.org\r\n\r\nQuoted history\r\n"
                "Historical signature\r\n\r\n"
                f"{earlier}\r\nSubject: older\r\nDate: 2026-12-07\r\n"
                "From: previous@example.org\r\nTo: receiver@example.org\r\n"
                "\r\nOlder content"
            )
            html_history = (
                f"<p>{first}<br/>Subject: Fwd: previous"
                "<br/>Date: 2026-12-08 20:08<br/>From: sender@example.org"
                "<br/>To: receiver@example.org<br/><br/>Quoted history"
                f"<br/>Historical signature<br/><br/>{earlier}"
                "<br/>Subject: older<br/>Date: 2026-12-07"
                "<br/>From: previous@example.org"
                "<br/>To: receiver@example.org<br/><br/>Older content</p>"
            )
            for adapter in ("postfix", "stalwart"):
                with self.subTest(locale=locale, adapter=adapter):
                    headers, body, original_binary = _fixture(
                        "SOGo " + locale, plain_history, html_history
                    )
                    # Forward, not reply: SOGo need not set In-Reply-To.
                    headers = [
                        ("Subject", " Fwd: previous") if n == "Subject" else (n, v)
                        for n, v in headers if n != "In-Reply-To"
                    ]
                    parsed = self._rewrite_for_matrix(adapter, headers, body)
                    _assert_integrity(self, parsed, original_binary, first)
                    parts = {
                        p.get_content_type(): p.get_content()
                        for p in parsed.walk()
                        if p.get_content_type() in ("text/plain", "text/html")
                    }
                    for kind, content in parts.items():
                        self.assertLess(content.index("New answer"),
                                        content.index("OpenSigWeave signature"), kind)
                        self.assertLess(content.index("OpenSigWeave signature"),
                                        content.index(first), kind)
                        self.assertLess(content.index(first),
                                        content.index("Historical signature"), kind)
                        self.assertEqual(content.count("Historical signature"), 1, kind)
                        # English uses the same translated heading twice.
                        # Search for the SECOND occurrence, not the first one.
                        second_heading = content.find(
                            earlier, content.index(first) + len(first)
                        )
                        self.assertGreater(second_heading, content.index(first), kind)

    def test_new_mail_without_quote_has_safe_append_in_both_adapters(self):
        for adapter in ("postfix", "stalwart"):
            with self.subTest(adapter=adapter):
                headers, body, original_binary = _fixture("New mail", "", "")
                headers = [(n, v) for n, v in headers if n != "In-Reply-To"]
                parsed = self._rewrite_for_matrix(adapter, headers, body)
                self.assertFalse(any(p.defects for p in parsed.walk()))
                leaves = [
                    p for p in parsed.walk()
                    if p.get_content_type() in ("text/plain", "text/html")
                ]
                self.assertEqual(len(leaves), 2)
                for leaf in leaves:
                    content = leaf.get_content()
                    self.assertLess(content.index("New answer"),
                                    content.index("OpenSigWeave signature"))
                    self.assertEqual(content.count("OpenSigWeave signature"), 1)
                attachments = [p for p in parsed.walk() if p.get_filename() == "proof.bin"]
                self.assertEqual(len(attachments), 1)
                self.assertEqual(
                    hashlib.sha256(attachments[0].get_payload(decode=True)).digest(),
                    hashlib.sha256(original_binary).digest(),
                )

    @staticmethod
    def _rewrite_for_matrix(adapter, headers, original_body):
        """Exercise the actual Python adapter entrypoints, not placement helpers."""
        if adapter == "postfix":
            result = rewrite_message(
                headers, original_body, "<p>OpenSigWeave signature</p>",
                inject_on_replies=True,
            )
            if not result.changed:
                raise AssertionError("Postfix adapter declined safe synthetic mail")
            updated = list(headers)
            for change in result.header_changes:
                if change.value is None:
                    updated = [
                        (n, v) for n, v in updated
                        if n.casefold() != change.name.casefold()
                    ]
                else:
                    updated.append((change.name, " " + change.value))
            return _parsed(updated, result.body)
        payload = {
            "context": {"stage": "data"},
            "envelope": {"from": {"address": "sender@example.org"}},
            "message": {
                "headers": [[n, v + "\r\n"] for n, v in headers],
                "contents": original_body.decode("utf-8"),
            },
        }
        response = build_stalwart_hook_response(
            payload, {"html": "<p>OpenSigWeave signature</p>",
                      "inject_on_replies": True},
        )
        modifications = response.get("modifications", [])
        replacements = [m for m in modifications if m["type"] == "replaceContents"]
        if len(replacements) != 1:
            raise AssertionError("Stalwart adapter did not replace synthetic MIME")
        updated = list(headers)
        for mod in modifications:
            if mod["type"] == "deleteHeader":
                updated = [
                    (n, v) for n, v in updated
                    if n.casefold() != mod["name"].casefold()
                ]
            elif mod["type"] == "addHeader":
                updated.append((mod["name"], " " + mod["value"]))
        return _parsed(updated, replacements[0]["value"].encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
