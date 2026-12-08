"""Adapter-neutral detection of reply/quote boundaries."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from core.sogo_quote import (
    plain_forward_boundary, plain_reply_attribution_boundary,
    html_forward_boundary, html_reply_attribution_boundary,
)

_PLAIN = (
    re.compile(r"(?im)^[ \t]*[-_]{2,}\s*(?:original message|forwarded message)\s*[-_]{2,}\s*$"),
    re.compile(r"(?im)^[ \t]*On .{1,240}\bwrote:\s*$"),
    re.compile(r"(?im)^[ \t]*Am .{1,240}\bschrieb .{1,160}:\s*$"),
    re.compile(r"(?im)^[ \t]*Le .{1,240}\bécrit\s*:\s*$"),
    re.compile(r"(?im)^[ \t]*El .{1,240}\bescribió:\s*$"),
    re.compile(r"(?im)^[ \t]*(?:From|Von):\s*.+\n(?:Sent|Gesendet|Date|Datum):\s*.+\n(?:To|An):\s*.+"),
    re.compile(r"(?im)^[ \t]*_{5,}\s*\n\s*(?:From|Von):\s*.+"),
    re.compile(r"(?m)^[ \t]*>"),
)
# HTML boundaries are parsed as real elements; regex searches over raw HTML
# wrongly treat comments, attributes and decorative <hr> as quoted history.



class _QuoteParser(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=False)
        self.line_offsets = [0]
        self.line_offsets.extend(match.end() for match in re.finditer("\n", source))
        self.boundaries: list[int] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.casefold(): (value or "").casefold() for key, value in attrs}
        classes = set(values.get("class", "").split())
        if (tag.casefold() == "blockquote" or
            classes.intersection({"gmail_quote", "yahoo_quoted", "quote", "quoted",
                                  "reply-forward", "moz-cite-prefix"}) or
            values.get("id") in {"divrplyfwdmsg", "olk_src_body_section"} or
            values.get("data-marker") == "__quoted_text__"):
            line, column = self.getpos()
            if line - 1 < len(self.line_offsets):
                self.boundaries.append(self.line_offsets[line - 1] + column)


def find_plain_quote_boundary(body: str) -> int | None:
    positions = [m.start() for pattern in _PLAIN if (m := pattern.search(body))]
    for detector in (plain_forward_boundary, plain_reply_attribution_boundary):
        boundary = detector(body)
        if boundary is not None:
            positions.append(boundary)
    return min(positions) if positions else None


def find_html_quote_boundary(body: str) -> int | None:
    """Return only real known quote elements, never textual lookalikes.

    An arbitrary <hr> is normal body formatting and is not sufficient proof
    of quoted history. HTML comments and script/attribute strings also do not
    establish a quote boundary.
    """
    parser = _QuoteParser(body)
    try:
        parser.feed(body)
        parser.close()
    except (ValueError, AssertionError):
        # Use already validated parsed boundaries, if any; otherwise append
        # conservatively rather than split on a regex in unknown markup.
        pass
    positions = list(parser.boundaries)
    for detector in (html_forward_boundary, html_reply_attribution_boundary):
        match = detector(body)
        if match is not None:
            positions.append(match[0])
    return min(positions) if positions else None


def insert_signature(
    body: str, signature: str, *, html: bool, trim_whitespace: bool = True
) -> tuple[str, bool]:
    """Insert before quoted history, optionally preserving existing whitespace."""
    boundary = find_html_quote_boundary(body) if html else find_plain_quote_boundary(body)
    if boundary is None:
        if html:
            match = (re.search(r"</body\s*>", body, re.I)
                     or re.search(r"</html\s*>", body, re.I))
            fragment = "<br><br>" + signature
            if match:
                before = body[:match.start()]
                if trim_whitespace:
                    before = before.rstrip()
                return before + fragment + body[match.start():], False
            before = body.rstrip() if trim_whitespace else body
            return before + fragment, False
        before = body.rstrip() if trim_whitespace else body
        return before + "\n\n" + signature, False
    before, after = body[:boundary], body[boundary:]
    paragraph = None
    if html:
        # A verified forward separator can occur inside SOGo's <p> element.
        # Close that paragraph before a block-level signature, then reopen
        # the same paragraph for forwarded content. Never nest <div> in <p>.
        for detector in (html_forward_boundary, html_reply_attribution_boundary):
            match = detector(body)
            if match is not None and match[0] == boundary:
                paragraph = match[1]
                break
        if paragraph == "":
            raise ValueError("Unsafe nested HTML at quote insertion boundary")
    if trim_whitespace:
        before, after = before.rstrip(), after.lstrip()
    if html:
        if paragraph:
            before += "</p>"
            after = paragraph + after
        return before + "<br><br>" + signature + "<br><br>" + after, True
    return before + "\n\n" + signature + "\n\n" + after, True
