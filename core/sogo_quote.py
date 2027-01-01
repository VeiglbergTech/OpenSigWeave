"""Locale-neutral, conservative SOGo forward and reply boundary detection."""
from __future__ import annotations

from html import unescape
from html.parser import HTMLParser
import re

_HEADING = re.compile(r"(?m)^[ \t]*-{8}(?!-)[^\r\n]{1,160}?-{8}(?!-)[ \t]*\r?$")
_FIELD = re.compile(r"^\s*[^:\n]{1,64}:\s*\S")
_SKIP = frozenset({"script", "style", "template", "textarea"})
_VOID = frozenset({"br", "hr", "img", "meta", "link", "input", "wbr", "source", "area"})
_BREAKS = frozenset({"br", "p", "div", "blockquote", "tr", "li"})


def _has_forward_headers(tail: str) -> bool:
    """A heading alone is never sufficient; require a plausible mail header block."""
    lines = tail.replace("\r", "").split("\n")
    fields: list[str] = []
    for line in lines[:12]:
        value = line.strip(" \t\u00a0")
        if not value:
            if fields:
                break
            continue
        if len(value) > 400 or not _FIELD.match(value):
            break
        fields.append(value)
    return (len(fields) >= 4 and any("@" in field for field in fields)
            or (len(fields) >= 3 and any("@" in field for field in fields)
                and any(any(ch.isdigit() for ch in field) for field in fields)))


def plain_forward_boundary(body: str) -> int | None:
    for heading in _HEADING.finditer(body):
        if _has_forward_headers(body[heading.end():heading.end() + 2000]):
            return heading.start()
    return None


class _VisibleHTML(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=False)
        self.offsets = [0]
        self.offsets.extend(m.end() for m in re.finditer("\n", source))
        self.fragments: list[str] = []
        # visible interval -> original source offset and open element stack
        self.spans: list[tuple[int, int, int, tuple[tuple[str, str], ...]]] = []
        self.count = 0
        self.stack: list[tuple[str, str]] = []
        self.quotes: list[tuple[int, int]] = []

    def _offset(self) -> int:
        line, col = self.getpos()
        return self.offsets[line - 1] + col

    def _add(self, value: str, position: int, *, data: bool = False) -> None:
        if value:
            self.fragments.append(value)
            if data:
                self.spans.append((self.count, self.count + len(value), position, tuple(self.stack)))
            self.count += len(value)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag == "blockquote":
            self.quotes.append((self.count, self._offset()))
        if tag in _BREAKS:
            self._add("\n", self._offset())
        if tag not in _VOID:
            self.stack.append((tag, self.get_starttag_text() or f"<{tag}>"))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in _BREAKS:
            self._add("\n", self._offset())

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if self.stack and self.stack[-1][0] == tag:
            self.stack.pop()
        if tag in _BREAKS:
            self._add("\n", self._offset())

    def handle_data(self, data: str) -> None:
        if not any(tag in _SKIP for tag, _ in self.stack):
            self._add(data, self._offset(), data=True)

    def handle_entityref(self, name: str) -> None:
        if not any(tag in _SKIP for tag, _ in self.stack):
            self._add(unescape("&" + name + ";"), self._offset())

    def handle_charref(self, name: str) -> None:
        if not any(tag in _SKIP for tag, _ in self.stack):
            self._add(unescape("&#" + name + ";"), self._offset())


def _source_offset(spans, index: int) -> tuple[int, str | None] | None:
    for left, right, raw, stack in spans:
        if left <= index < right:
            position = raw + index - left
            paragraphs = [i for i, (tag, _) in enumerate(stack) if tag == "p"]
            if paragraphs:
                p_index = paragraphs[-1]
                if p_index != len(stack) - 1:
                    # An inserted block element inside nested inline tags is invalid.
                    return position, ""
                return position, stack[p_index][1]
            return position, None
    return None


def html_forward_boundary(body: str) -> tuple[int, str | None] | None:
    parser = _VisibleHTML(body)
    parser.feed(body)
    parser.close()
    visible = "".join(parser.fragments)
    for heading in _HEADING.finditer(visible):
        if _has_forward_headers(visible[heading.end():heading.end() + 2000]):
            found = _source_offset(parser.spans, heading.start())
            if found:
                return found
    return None


def plain_reply_attribution_boundary(body: str) -> int | None:
    """Any-language date/sender sentence followed by an actual quoted line."""
    lines = body.splitlines(keepends=True)
    cursor = 0
    for i, line in enumerate(lines):
        value = line.strip()
        if (value.endswith(":") and "@" in value and any(ch.isdigit() for ch in value)
                and len(value) <= 400
                and any(part.lstrip().startswith(">") for part in lines[i + 1:i + 5])):
            return cursor
        cursor += len(line)
    return None


def html_reply_attribution_boundary(body: str) -> tuple[int, str | None] | None:
    """Find SOGo standard reply intro next to a real blockquote, regardless of locale."""
    parser = _VisibleHTML(body)
    parser.feed(body)
    parser.close()
    visible = "".join(parser.fragments)
    for position, _ in parser.quotes:
        prefix = visible[:position].rstrip()
        line = prefix.rsplit("\n", 1)[-1].strip()
        if (not line.endswith(":") or "@" not in line
                or not any(ch.isdigit() for ch in line) or len(line) > 400):
            continue
        start = len(prefix) - len(prefix.rsplit("\n", 1)[-1])
        while start < position and visible[start].isspace():
            start += 1
        found = _source_offset(parser.spans, start)
        if found:
            return found
    return None
