import unittest

from jinja2 import TemplateError

from signature_renderer import (
    SignatureTemplateValidationError,
    render_signature_template,
    validate_signature_template,
)


class SignatureRendererTests(unittest.TestCase):
    def test_safe_diagnostic_kind_for_editor_feedback(self):
        cases = [
            ("<p>{{ private_attribute )) }}</p>", "placeholder"),
            ("<p>{{ private_attribute ))</p>", "placeholder"),
            ("{% if %}Example{% endif %}", "block"),
            ("{% if first_name %}{{ first_name }}", "block"),
            ("{# private_attribute", "comment"),
            ("{{ private_attribute|safe }}", "expression"),
            ("{% if title %}{{ private_attribute )) }}{% endif %}", "template"),
        ]
        for source, kind in cases:
            with self.subTest(kind=kind, source=source):
                with self.assertRaises(SignatureTemplateValidationError) as caught:
                    validate_signature_template(source)
                details = caught.exception.to_dict()
                self.assertEqual(details["kind"], kind)
                self.assertNotIn("private_attribute", str(details))
                self.assertEqual(details["line"], 1)

    def test_dynamic_html_is_escaped(self):
        rendered = render_signature_template(
            "<p>{{ title }}</p>",
            {"title": '<img src=x onerror="alert(1)">'},
        )
        self.assertEqual(
            rendered,
            "<p>&lt;img src=x onerror=&#34;alert(1)&#34;&gt;</p>",
        )

    def test_safe_filter_cannot_disable_autoescaping(self):
        with self.assertRaises(TemplateError):
            render_signature_template("{{ title|safe }}", {"title": "<script>"})

    def test_private_object_attributes_are_not_exposed(self):
        class Profile:
            def __init__(self):
                self.name = "Alice"
                self._secret = "not for templates"

        rendered = render_signature_template(
            "{{ profile.name }}|{{ profile._secret }}",
            {"profile": Profile()},
        )
        self.assertEqual(rendered, "Alice|")


if __name__ == "__main__":
    unittest.main()
