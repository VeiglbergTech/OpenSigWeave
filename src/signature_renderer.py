"""Sandboxed rendering and authoritative validation for user-managed email signature templates."""
from collections.abc import Mapping
import re
from typing import Any

from jinja2 import TemplateAssertionError, TemplateError, TemplateSyntaxError
from jinja2.sandbox import SandboxedEnvironment

_environment = SandboxedEnvironment(autoescape=True)
_environment.globals.clear()
# Signature values are text; templates must not disable automatic HTML escaping.
_environment.filters.pop("safe", None)

_GROUP_PLACEHOLDER = re.compile(r"{{\s*group:([a-z0-9-]{1,64})\s*}}")
_TAG_DELIMITERS = (("{{", "}}"), ("{%", "%}"), ("{#", "#}"))


class SignatureTemplateValidationError(TemplateError):
    """Safe, structured validation error for malformed signature templates.

    Never includes raw template contents, variable values, or secrets.
    """

    def __init__(
        self,
        *,
        field: str = "html_content",
        line: int | None = None,
        column: int | None = None,
        reason: str = "invalid template syntax",
        kind: str = "template",
        guidance: str = "Check that every placeholder starts with '{{' and ends with '}}'.",
    ) -> None:
        self.field = field
        self.line = line
        self.column = column
        self.reason = reason
        self.kind = kind
        self.guidance = guidance
        if line is not None and column is not None:
            location = f"line {line}, column {column}"
        elif line is not None:
            location = f"line {line}"
        else:
            location = "template"
        message = f"Invalid signature template ({field}, {location}): {reason}. {guidance}"
        super().__init__(message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "line": self.line,
            "column": self.column,
            "reason": self.reason,
            "kind": self.kind,
            "guidance": self.guidance,
            "message": self.message,
        }


def _find_unclosed_tag_location(
    template_html: str, error_line: int | None
) -> tuple[int | None, int | None]:
    """Locate the 1-indexed (line, column) of an unclosed or malformed Jinja tag."""
    lines = template_html.splitlines()
    if not lines:
        return error_line, None

    def _unclosed_col_in_line(text: str) -> int | None:
        best_col: int | None = None
        for opener, closer in _TAG_DELIMITERS:
            pos = 0
            while True:
                idx = text.find(opener, pos)
                if idx == -1:
                    break
                close_idx = text.find(closer, idx + len(opener))
                if close_idx == -1:
                    if best_col is None or idx + 1 > best_col:
                        best_col = idx + 1
                    break
                pos = close_idx + len(closer)
        return best_col

    if error_line is not None and 1 <= error_line <= len(lines):
        col = _unclosed_col_in_line(lines[error_line - 1])
        if col is not None:
            return error_line, col
        for lineno in range(error_line - 1, 0, -1):
            col = _unclosed_col_in_line(lines[lineno - 1])
            if col is not None:
                return lineno, col
        return error_line, None

    for lineno in range(len(lines), 0, -1):
        col = _unclosed_col_in_line(lines[lineno - 1])
        if col is not None:
            return lineno, col
    return error_line, None


def _validation_kind(
    template_html: str, line: int | None, column: int | None, parser_message: str
) -> str:
    """Classify diagnostics for display only; never return parser text or HTML."""
    if "end of comment tag" in parser_message:
        return "comment"
    if any(hint in parser_message for hint in (
        "end of statement block", "unknown tag", "innermost block", "tag name",
    )):
        return "block"
    if "end of print statement" in parser_message:
        return "placeholder"
    lines = template_html.splitlines()
    if line is None or not 1 <= line <= len(lines):
        return "template"
    source_line = lines[line - 1]
    kinds = {"{{": "placeholder", "{%": "block", "{#": "comment"}
    if column is not None:
        return kinds.get(source_line[column - 1:column + 1], "template")
    # When Jinja supplies only a line, use a specific label only if that
    # line has a single kind of opener. Mixed tags remain a generic error.
    matches = {kind for opener, kind in kinds.items() if opener in source_line}
    return next(iter(matches)) if len(matches) == 1 else "template"


def validate_signature_template(
    template_html: str, *, field: str = "html_content"
) -> None:
    """Validate signature template syntax using the authoritative Jinja2 environment and group grammar.

    Raises SignatureTemplateValidationError (a TemplateError subclass) with safe
    location and correction guidance, never exposing template contents or secrets.
    """
    if not isinstance(template_html, str):
        raise TypeError("template_html must be a string")
    prepared, _ = prepare_group_placeholders(template_html)
    try:
        _environment.from_string(prepared)
    except TemplateError as exc:
        raw_lineno = getattr(exc, "lineno", None)
        line = raw_lineno if isinstance(raw_lineno, int) and raw_lineno >= 1 else None
        raw_msg = (getattr(exc, "message", None) or str(exc) or "").lower()
        loc_line, loc_col = _find_unclosed_tag_location(template_html, line)
        if isinstance(exc, TemplateAssertionError) or "no filter named" in raw_msg or "no test named" in raw_msg:
            reason = "unsupported template filter or expression"
            guidance = (
                "Remove unsupported filters (such as '|safe') and use standard "
                "placeholder expressions like '{{ first_name }}'."
            )
            loc_line = line
            loc_col = None
        elif "end of template" in raw_msg or "unexpected end" in raw_msg:
            reason = "unclosed placeholder or template block"
            guidance = (
                "Close every placeholder with '}}' and close any template blocks "
                "('{% ... %}') or comments ('{# ... #}')."
            )
        elif (
            isinstance(exc, TemplateSyntaxError)
            and ("end of print statement" in raw_msg or loc_col is not None)
        ):
            reason = "malformed or unclosed placeholder"
            guidance = (
                "Check that every placeholder starts with '{{' and ends with '}}' "
                "(for example '{{ first_name }}' or '{{ group:slug }}')."
            )
        else:
            reason = "invalid template syntax"
            guidance = (
                "Check that placeholders use '{{ ... }}' syntax and any template "
                "blocks use '{% ... %}' syntax."
            )
        raise SignatureTemplateValidationError(
            field=field,
            line=loc_line,
            column=loc_col,
            reason=reason,
            kind=("expression" if reason == "unsupported template filter or expression"
                  else _validation_kind(template_html, loc_line, loc_col, raw_msg)),
            guidance=guidance,
        ) from exc


def render_signature_template(template_html: str, values: Mapping[str, Any]) -> str:
    """Render signature markup while escaping dynamic values and restricting Jinja access."""
    validate_signature_template(template_html)
    return _environment.from_string(template_html).render(**dict(values))


def prepare_group_placeholders(template_html: str) -> tuple[str, dict[str, str]]:
    """Replace group tags with safe Jinja identifiers and return slug-to-key mapping."""
    slots: dict[str, str] = {}

    def replace(match: re.Match[str]) -> str:
        slug = match.group(1)
        key = slots.setdefault(slug, f"group_slot_{len(slots)}")
        return "{{ " + key + " }}"

    return _GROUP_PLACEHOLDER.sub(replace, template_html), slots


def strip_group_placeholders(template_html: str) -> str:
    """Remove group tags from member templates to enforce one-level expansion."""
    return _GROUP_PLACEHOLDER.sub("", template_html)

