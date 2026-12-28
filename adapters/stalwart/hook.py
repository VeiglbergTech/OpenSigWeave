"""Stalwart MTA-hook adapter helpers.

The adapter only edits MIME entities that Python's standards-based email parser
can safely round-trip. Signed/encrypted messages are deliberately left untouched.
"""
from __future__ import annotations

import re
from email import policy
from email.generator import BytesGenerator
from email.parser import BytesParser
from html.parser import HTMLParser
from io import BytesIO
from typing import Any

from core.signature_placement import insert_signature
from core.inline_mime import attach_inline_images


_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_CONTROL_HEADERS = {
    "x-opensigweave-mode",
    "x-opensigweave-signature",
    "x-opensigweave-signature-code",
    "x-opensigweave-injected",
}
_SIGNED_OR_ENCRYPTED = {
    "multipart/signed",
    "multipart/encrypted",
    "application/pkcs7-mime",
    "application/x-pkcs7-mime",
    "application/pgp-encrypted",
}


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"br", "p", "div", "li", "tr"}:
            self.parts.append("\n")

    def text(self) -> str:
        return "".join(self.parts).strip()


def _plain_signature(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    return parser.text()


def _validate_headers(headers: Any) -> None:
    if not isinstance(headers, list):
        raise ValueError("Invalid Stalwart message headers")
    for item in headers:
        if (not isinstance(item, list) or len(item) != 2
                or not isinstance(item[0], str) or not isinstance(item[1], str)
                or not _HEADER_NAME.fullmatch(item[0])):
            raise ValueError("Invalid Stalwart header entry")
        value = item[1]
        value_without_terminator = value[:-2] if value.endswith("\r\n") else value
        if "\r" in value_without_terminator or "\n" in value_without_terminator:
            raise ValueError("Invalid Stalwart header value")


def _build_raw_message(headers: Any, contents: Any) -> bytes:
    if not isinstance(contents, str):
        raise ValueError("Invalid Stalwart message structure")
    _validate_headers(headers)
    lines = [
        (item[0] + ":" + (item[1][:-2] if item[1].endswith("\r\n") else item[1])).encode("utf-8")
        for item in headers
    ]
    return b"\r\n".join(lines) + b"\r\n\r\n" + contents.encode("utf-8")


def _strict_text_content(part) -> str | None:
    """Decode without Unicode replacement or malformed base64 acceptance."""
    try:
        raw = part.get_payload(decode=True)
        if not isinstance(raw, bytes) or part.defects:
            return None
        return raw.decode(part.get_content_charset() or "utf-8", errors="strict")
    except (LookupError, UnicodeError, TypeError, ValueError):
        return None


def _safe_message_parts(root):
    """Yield editable outer-message MIME parts, excluding attached messages/files."""
    if root.get_content_type().lower() == "message/rfc822":
        return
    if root.get_content_disposition() == "attachment" or root.get_filename():
        return
    yield root
    if root.is_multipart():
        for child in root.iter_parts():
            yield from _safe_message_parts(child)


def build_stalwart_hook_response(payload: dict[str, Any], signature_data: dict[str, Any]) -> dict[str, Any]:
    """Translate a rendered OpenSigWeave signature into Stalwart MTA modifications."""
    context = payload.get("context")
    envelope = payload.get("envelope")
    message = payload.get("message")
    if not isinstance(context, dict) or context.get("stage") != "data":
        raise ValueError("Stalwart adapter only accepts DATA-stage requests")
    if not isinstance(envelope, dict) or not isinstance(message, dict):
        raise ValueError("Missing Stalwart envelope or message")

    modifications: list[dict[str, Any]] = []
    headers = message.get("headers")
    _validate_headers(headers)

    # Collect OpenSigWeave control headers for removal when rewriting the body.
    seen_control_headers: dict[str, int] = {}
    control_header_deletions: list[dict[str, Any]] = []
    for header in headers:
        if (isinstance(header, list) and len(header) == 2
                and isinstance(header[0], str)
                and header[0].casefold() in _CONTROL_HEADERS):
            normalized_name = header[0].casefold()
            index = seen_control_headers.get(normalized_name, 0) + 1
            seen_control_headers[normalized_name] = index
            control_header_deletions.append({
                "type": "deleteHeader",
                "name": header[0],
                "index": index,
            })
    # Stalwart applies one-based header occurrences sequentially. Delete duplicate
    # occurrences from highest to lowest index so earlier deletions do not
    # shift the remaining target occurrences.
    control_header_deletions.sort(key=lambda item: (item["name"].casefold(), -item["index"]))
    # Defer control-header cleanup until an actual body rewrite is ready.
    # Stalwart treats any non-empty hook modification list as authoritative;
    # header-only cleanup could otherwise discard an earlier Milter body edit.

    html_signature = signature_data.get("html")
    if not isinstance(html_signature, str) or not html_signature:
        return {"action": "accept", **({"modifications": modifications} if modifications else {})}

    raw = _build_raw_message(headers, message.get("contents"))
    parsed = BytesParser(policy=policy.default).parsebytes(raw)
    safe_parts = list(_safe_message_parts(parsed))
    if any(part.defects for part in safe_parts):
        return {"action": "accept", **({"modifications": modifications} if modifications else {})}
    # Unrelated attached messages and detached signatures are opaque; they must
    # not prevent adding the signature to an editable outer message. The CID
    # attachment layer separately blocks full-MIME reserialization when such
    # protected nested structures are present.
    if any(part.get_content_type().lower() in _SIGNED_OR_ENCRYPTED for part in safe_parts):
        return {"action": "accept", **({"modifications": modifications} if modifications else {})}

    supported_transfer_encodings = {"7bit", "8bit", "binary", "quoted-printable", "base64"}
    for part in safe_parts:
        if part.is_multipart() or part.get_content_type().lower() not in {"text/plain", "text/html"}:
            continue
        transfer_encoding = part.get("Content-Transfer-Encoding", "7bit")
        if not isinstance(transfer_encoding, str) or transfer_encoding.strip().casefold() not in supported_transfer_encodings:
            # Do not mutate only one decodable branch of a multipart alternative.
            return {"action": "accept", **({"modifications": modifications} if modifications else {})}

    # Preflight every editable text representation before changing any of them.
    # A multipart/alternative must never end up with only one branch updated.
    plain = _plain_signature(html_signature)
    for part in safe_parts:
        if part.is_multipart() or part.get_content_type().lower() not in {"text/plain", "text/html"}:
            continue
        body = _strict_text_content(part)
        if body is None:
            # Leave every alternative and original MIME attachment untouched;
            # default EmailMessage.get_content() would silently replace bad
            # charset bytes with U+FFFD before serialization.
            return {"action": "accept", **({"modifications": modifications} if modifications else {})}
        content_type = part.get_content_type().lower()
        if content_type == "text/html":
            candidate, _quote_detected = insert_signature(body, html_signature, html=True)
        else:
            if not plain:
                continue
            candidate, _quote_detected = insert_signature(body, plain, html=False)
        charset = part.get_content_charset() or "utf-8"
        try:
            candidate.encode(charset)
        except (LookupError, UnicodeError, TypeError):
            return {"action": "accept", **({"modifications": modifications} if modifications else {})}

    header_names = [item[0].casefold() for item in headers]
    is_reply = any(name in {"in-reply-to", "references"} for name in header_names)
    if is_reply and not bool(signature_data.get("inject_on_replies", False)):
        return {"action": "accept", **({"modifications": modifications} if modifications else {})}

    # CID wrapping can move any Content-* metadata to the inner MIME root.
    # Mirror all such top-level deltas, not just Content-Type and encoding.
    original_mime_headers = {
        name.casefold(): [str(value) for value in parsed.get_all(name, [])]
        for name in parsed.keys()
        if name.casefold().startswith("content-") or name.casefold() == "mime-version"
    }
    changed = False
    for part in safe_parts:
        if part.is_multipart():
            continue
        content_type = part.get_content_type().lower()
        if content_type not in {"text/plain", "text/html"}:
            continue
        body = _strict_text_content(part)
        if body is None:
            # Leave every alternative and original MIME attachment untouched;
            # default EmailMessage.get_content() would silently replace bad
            # charset bytes with U+FFFD before serialization.
            return {"action": "accept", **({"modifications": modifications} if modifications else {})}
        if content_type == "text/html":
            body, _quote_detected = insert_signature(body, html_signature, html=True)
        else:
            if not plain:
                continue
            body, _quote_detected = insert_signature(body, plain, html=False)
        charset = part.get_content_charset() or "utf-8"
        transfer_encoding = part.get("Content-Transfer-Encoding", "quoted-printable")
        transfer_encoding = transfer_encoding.strip().casefold()
        cte = transfer_encoding if transfer_encoding in {"7bit", "8bit", "quoted-printable", "base64"} else "quoted-printable"
        try:
            # set_content clears Content-* headers, including the Content-ID
            # referenced by multipart/related start and existing cid: links.
            # Preserve identity and inline disposition; other metadata may
            # describe the original bytes and must not be blindly restored.
            preserved = [(name, value) for name, value in part.raw_items()
                         if name.casefold() in {"content-id", "content-disposition"}]
            part.set_content(body, subtype=content_type.split("/", 1)[1], charset=charset, cte=cte)
            for name, value in preserved:
                part[name] = value
        except (LookupError, UnicodeError, TypeError, ValueError):
            # Never serialize a partially mutated multipart/alternative.
            return {"action": "accept", **({"modifications": modifications} if modifications else {})}
        changed = True

    if not changed:
        return {"action": "accept", **({"modifications": modifications} if modifications else {})}

    if signature_data.get("inline_assets"):
        attach_inline_images(parsed, signature_data["inline_assets"])
    output = BytesIO()
    BytesGenerator(output, policy=policy.SMTP).flatten(parsed)
    serialized = output.getvalue()
    separator = b"\r\n\r\n"
    _, found, new_body = serialized.partition(separator)
    if not found:
        return {"action": "accept", **({"modifications": modifications} if modifications else {})}
    if len(new_body) > 20 * 1024 * 1024:
        raise ValueError("MIME content too large after CID embedding")
    try:
        final_contents = new_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Cannot represent MIME message as UTF-8") from exc

    modifications.extend(control_header_deletions)

    # The DATA hook receives headers separately from the body. set_content()
    # may update top-level MIME metadata, so mirror those deltas explicitly.
    final_mime_headers = {
        name.casefold(): [str(value) for value in parsed.get_all(name, [])]
        for name in parsed.keys()
        if name.casefold().startswith("content-") or name.casefold() == "mime-version"
    }
    # Header matching is case-insensitive, but retain the established wire
    # spelling for MIME headers consumed by existing integrations and tests.
    wire_names = {name.casefold(): name for name, _ in headers}
    wire_names.update({name.casefold(): name for name in parsed.keys()})
    wire_names.update({name.casefold(): name for name in (
        "Content-Type", "Content-Transfer-Encoding", "MIME-Version",
        "Content-ID", "Content-Disposition",
    )})
    for name in dict.fromkeys((*original_mime_headers, *final_mime_headers)):
        old_values = original_mime_headers.get(name, [])
        new_values = final_mime_headers.get(name, [])
        if old_values == new_values:
            continue
        wire_name = wire_names[name]
        for _ in old_values:
            modifications.append({"type": "deleteHeader", "name": wire_name, "index": 1})
        for value in new_values:
            modifications.append({"type": "addHeader", "name": wire_name, "value": value})

    modifications.extend([
        {"type": "replaceContents", "value": final_contents},
        {"type": "addHeader", "name": "X-OpenSigWeave-Injected", "value": "true"},
    ])
    return {"action": "accept", "modifications": modifications}
