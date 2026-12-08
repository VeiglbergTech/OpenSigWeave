"""Version-pinned SOGo 5.12.13 forward/reply localization regressions.

All 46 forward headings originate from the upstream 5.12.13 mail templates.
Detection itself MUST NOT contain this language dictionary. Do not copy users'
raw EML into the repository: the nested-body shape is anonymized here.
"""
import unittest
from html.parser import HTMLParser

from core.signature_placement import (
    find_html_quote_boundary, find_plain_quote_boundary, insert_signature,
)

SOGO_FORWARD_HEADINGS = {
    "Arabic": "الرسالة الاصلية",
    "Bosnian": "Originalan E-mail",
    "BrazilianPortuguese": "Original Message",
    "Bulgarian": "Original Message",
    "Catalan": "Original Message",
    "ChineseChina": "原始訊息",
    "ChineseTaiwan": "原始信件",
    "Czech": "Původní zpráva",
    "Danish": "Original Message",
    "Dutch": "Original Message",
    "English": "Original Message",
    "Finnish": "Alkuperäinen viesti",
    "French": "Message original",
    "Galician": "Mensaxe Orixinal",
    "Croatian": "Original Message",
    "German": "Original-Nachricht",
    "Hebrew": "הודעה מקורית",
    "Hungarian": "Eredeti üzenet",
    "Indonesian": "Pesan Asli",
    "Icelandic": "Upprunalegt bréf",
    "Italian": "Messaggio originale",
    "Japanese": "元のメッセージ",
    "Kazakh": "Шығыс хат",
    "Korean": "원본 메시지",
    "Latvian": "Sākotnējais ziņojums",
    "Lithuanian": "Originalus pranešimas",
    "Macedonian": "Оригинална порака",
    "Montenegrin": "Originalna poruka",
    "NorwegianBokmal": "Originalpost",
    "NorwegianNynorsk": "Originalpost",
    "Polish": "Oryginalna wiadomość",
    "Portuguese": "Mensagem Original",
    "Romanian": "Mesaj Inițial",
    "Russian": "Исходное сообщение",
    "Serbian": "Оригинална порука",
    "SerbianLatin": "Originalna poruka",
    "Slovak": "Pôvodná správa",
    "Slovenian": "Izvorno sporočilo",
    "SpanishSpain": "Mensaje Original",
    "SpanishArgentina": "Mensaje Original",
    "Swedish": "Originalmeddelande",
    "Thai": "ข้อความต้นทาง",
    "TurkishTurkey": "Orjinal İleti",
    "Ukrainian": "Початкове повідомлення",
    "Welsh": "Original Message",
    "Basque": "Original Message",
}


class ParagraphSafety(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_paragraph = 0
        self.invalid = False

    def handle_starttag(self, tag, attrs):
        if tag == "p":
            self.in_paragraph += 1
        if tag == "div" and self.in_paragraph:
            self.invalid = True

    def handle_endtag(self, tag):
        if tag == "p":
            self.in_paragraph -= 1
            if self.in_paragraph < 0:
                self.invalid = True


class SogoLocalePlacementTests(unittest.TestCase):
    def test_all_46_sogo_51213_forward_headings_plain_and_html(self):
        self.assertEqual(len(SOGO_FORWARD_HEADINGS), 46)
        for locale, title in SOGO_FORWARD_HEADINGS.items():
            with self.subTest(locale=locale):
                separator = f"--------{'  ' if locale == 'ChineseTaiwan' else ' '}{title} --------"
                header_plain = (
                    f"{separator}\nSubject: old\nDate: 2026-12-08 20:08\n"
                    "From: Sender <sender@example.test>\n"
                    "To: Recipient <recipient@example.test>\n\n"
                )
                plain = "dasfesdfersdf\n\n" + header_plain + (
                    "-------- Original Message --------\nSubject: older\n"
                    "Date: 2026-12-07 20:00\nFrom: older@example.test\n"
                    "To: receiver@example.test\n\nOld OpenSigWeave Footer"
                )
                result, quoted = insert_signature(plain, "NEW SIGNATURE", html=False)
                self.assertTrue(quoted)
                self.assertLess(result.index("dasfesdfersdf"), result.index("NEW SIGNATURE"))
                self.assertLess(result.index("NEW SIGNATURE"), result.index(separator))
                self.assertEqual(result.count("NEW SIGNATURE"), 1)
                self.assertIn("Old OpenSigWeave Footer", result)
                self.assertEqual(find_plain_quote_boundary(plain), plain.index(separator))
                html = (
                    "<html><body><p>dasfesdfersdf<br/><br/>"
                    f"{separator}<br/>Subject: old<br/>Date: 2026-12-08 20:08"
                    "<br/>From: sender@example.test<br/>To: receiver@example.test"
                    "<br/><br/>Quoted OpenSigWeave Footer</p></body></html>"
                )
                transformed, detected = insert_signature(
                    html, '<div class="sig">NEW SIGNATURE</div>', html=True
                )
                self.assertTrue(detected)
                self.assertLess(transformed.index("dasfesdfersdf"),
                                transformed.index("NEW SIGNATURE"))
                self.assertLess(transformed.index("NEW SIGNATURE"),
                                transformed.index(separator))
                self.assertEqual(transformed.count("NEW SIGNATURE"), 1)
                self.assertIn("Quoted OpenSigWeave Footer", transformed)
                self.assertEqual(transformed.count("<p>"), transformed.count("</p>"))
                validation = ParagraphSafety()
                validation.feed(transformed)
                self.assertFalse(validation.invalid, locale)

    def test_localized_plain_headers_and_html_entities(self):
        plain = (
            "前言\n\n-------- 原始訊息 --------\n"
            "主旨: hello\n日期: 2026-12-08 20:08\n"
            "寄件者: foo@example.test\n收件者: bar@example.test\n\nold"
        )
        self.assertLess(insert_signature(plain, "SIGNATURE", html=False)[0].index("SIGNATURE"),
                        plain.index("原始訊息") + len("SIGNATURE"))
        html = (
            "<html><body><p>نص جديد<br>&#160;<br>-------- الرسالة الاصلية --------"
            "<br>الموضوع: hello<br>التاريخ: 2026-12-08"
            "<br>من: sender@example.test<br>إلى: receiver@example.test"
            "<br>Old</p></body></html>"
        )
        out, detected = insert_signature(html, "<div>SIGNATURE</div>", html=True)
        self.assertTrue(detected)
        self.assertLess(out.index("SIGNATURE"), out.index("--------"))

    def test_multiple_nested_forwards_real_eml_shape_sanitized(self):
        html = (
            "<html><body><p>dasfesdfersdf<br/><br/>"
            "-------- Original-Nachricht --------<br/>Betreff: Fwd: Re: demo"
            "<br/>Datum: 2026-12-08 20:08<br/>Von: sender@example.test"
            "<br/>An: receiver@example.test<br/><br/>"
            "-------- Original-Nachricht --------<br/>Betreff: Re: demo"
            "<br/>Datum: 2026-12-08 20:07<br/>Von: sender@example.test"
            "<br/>An: receiver@example.test<br/><br/>"
            "<div>Old OpenSigWeave Footer</div>"
            "<blockquote type=\"cite\">Old answer</blockquote></p></body></html>"
        )
        out, quoted = insert_signature(html, "<div>NEW SIGNATURE</div>", html=True)
        self.assertTrue(quoted)
        self.assertLess(out.index("NEW SIGNATURE"), out.index("Original-Nachricht"))
        self.assertEqual(out.count("Original-Nachricht"), 2)
        self.assertEqual(out.count("Old OpenSigWeave Footer"), 1)

    def test_decorative_lines_comments_attributes_and_scripts_not_forwards(self):
        heading = (
            "-------- Original Message --------\nSubject: demo\n"
            "Date: 2026-12-08 20:08\nFrom: alice@example.test\n"
            "To: bob@example.test\n"
        )
        for body in (
            "Just decoration\n-------- Original Message --------\nNo headers",
            "<html><body><!-- " + heading + " --><p>New mail</p></body></html>",
            "<html><body><div title='" + heading + "'>New mail</div></body></html>",
            "<html><body><script>" + heading + "</script><p>New mail</p></body></html>",
        ):
            with self.subTest(body=body[:55]):
                if body.startswith("<html>"):
                    self.assertIsNone(find_html_quote_boundary(body))
                else:
                    self.assertIsNone(find_plain_quote_boundary(body))


    def test_non_ascii_digits_in_localized_forward_date(self):
        message = (
            "שלום\n\n-------- הודעה מקורית --------\n"
            "נושא: test\nתאריך: ٢٠٢٦-١٢-٠٨\n"
            "מאת: sender@example.test\nאל: receiver@example.test\n\nOld"
        )
        output, detected = insert_signature(message, "NEW SIGNATURE", html=False)
        self.assertTrue(detected)
        self.assertLess(output.index("NEW SIGNATURE"), output.index("--------"))

    def test_nested_inline_html_at_separator_must_fail_without_mutation(self):
        html = (
            "<html><body><p>Text<br><span>-------- Original Message --------"
            "<br>Subject: old<br>Date: 2026-12-08"
            "<br>From: sender@example.test<br>To: recipient@example.test"
            "</span></p></body></html>"
        )
        with self.assertRaises(ValueError):
            insert_signature(html, "<div>NEW SIGNATURE</div>", html=True)

    def test_any_language_standard_reply_attribution(self):
        plain = ("New reply\n\n2026-12-08, personne@example.test a écrit:\n"
                 "\n> Old content\n> Old Footer")
        html = ('<html><body><p>New reply</p><p>2026-12-08, '
                'personne@example.test a écrit:</p><blockquote type="cite">'
                'Old content</blockquote></body></html>')
        p_out, p_found = insert_signature(plain, "NEW SIGNATURE", html=False)
        h_out, h_found = insert_signature(html, "<div>NEW SIGNATURE</div>", html=True)
        self.assertTrue(p_found)
        self.assertTrue(h_found)
        self.assertLess(p_out.index("NEW SIGNATURE"), p_out.index("a écrit"))
        self.assertLess(h_out.index("NEW SIGNATURE"), h_out.index("a écrit"))


if __name__ == "__main__":
    unittest.main()
