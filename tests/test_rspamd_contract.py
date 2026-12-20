"""Regression guards for security-critical Rspamd adapter contracts.

These source-level checks complement Lua syntax validation. They do not replace
execution against a real Rspamd/Mailcow installation or SMTP/DKIM verification.
"""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "adapters" / "mailcow" / "rspamd" / "opensigweave.lua").read_text(encoding="utf-8")


class RspamdAdapterContractTests(unittest.TestCase):
    def test_api_requires_https_and_a_non_placeholder_engine_key(self):
        self.assertRegex(SOURCE, r'API_URL_BASE:match\("\^https://"\)')
        self.assertRegex(SOURCE, r'#ENGINE_API_KEY\s*<\s*32')
        self.assertRegex(SOURCE, r'no_ssl_verify\s*=\s*false')
        self.assertNotRegex(SOURCE, r'no_ssl_verify\s*=\s*true')

    def test_remote_request_limits_are_bounded(self):
        self.assertRegex(SOURCE, r'REQUEST_TIMEOUT\s*=\s*math\.min\(math\.max\(REQUEST_TIMEOUT,\s*0\.5\),\s*15\.0\)')
        self.assertIn('INLINE_IMAGE_MODE == "cid" and 8388608 or 1048576', SOURCE)
        self.assertIn('INLINE_IMAGE_MODE == "cid" and 6291456 or 65536', SOURCE)
        self.assertRegex(SOURCE, r'timeout\s*=\s*REQUEST_TIMEOUT')
        self.assertRegex(SOURCE, r'max_size\s*=\s*MAX_RESPONSE_SIZE')

    def test_only_authenticated_submission_with_envelope_sender_is_processed(self):
        self.assertRegex(SOURCE, r'local envfrom = task:get_from\(1\)')
        self.assertRegex(SOURCE, r'local uname = task:get_user\(\)')
        self.assertIn('type(envfrom[1].addr) ~= "string"', SOURCE)
        self.assertIn('mime_rewriter.preflight(task, SIZE_LIMITS)', SOURCE)
        self.assertIn('checked_outgoing_size(message)', SOURCE)
        self.assertIn('cid_rewriter.wrap_chunks, task, message, inline_assets, SIZE_LIMITS)', SOURCE)
        self.assertRegex(SOURCE, r'local sender_email = tostring\(envfrom\[1\]\.addr\):lower\(\)')

    def test_deprecated_mode_header_is_only_consumed(self):
        self.assertIn("task:get_header_count('X-OpenSigWeave-Mode')", SOURCE)
        self.assertIn("task:modify_header('X-OpenSigWeave-Mode', { remove = { 0 } })", SOURCE)
        self.assertNotIn("request_headers['X-OpenSigWeave-Mode']", SOURCE)
        self.assertNotIn("requested_mode", SOURCE)

    def test_splice_uses_bounded_signature_probe_and_no_unused_rawbody(self):
        # The injector itself must not convert the entire MIME payload:
        # only parsed text parts and the MIME writer may access its bytes.
        self.assertNotIn("local raw_body = raw_body_data and tostring(raw_body_data)", SOURCE)
        self.assertIn("local candidate = spliced:find(probe, 1, true)", SOURCE)
        self.assertIn("local function quote_context(payload)", SOURCE)
        self.assertIn("local best_s, paragraph, structural_forward, structural_reply =", SOURCE)

    def test_authored_html_comments_do_not_forge_idempotency(self):
        # The source-level contract asserts comment filtering occurs BEFORE
        # comparing the selected signature against authored message bytes.
        # It complements the real Lua smoke test, not a cryptographic proof
        # that a user cannot paste an entire visible signature into an email.
        splice = SOURCE.split("local function splice_body_logic(", 1)[1]
        check = splice.split("-- Insert at the LAST authored marker", 1)[0]
        self.assertIn('if is_html then', check)
        self.assertIn('authored = authored:gsub("<!%-%-[%s%S]-%-%->", "")', check)
        self.assertIn("if authored:find(probe, 1, true) then", check)
        self.assertNotIn("spliced:sub(1, authored_end - 1):find(probe", check)
        # Neither an arbitrary injected header nor a From header may act as
        # a sender authentication or already-signed proof.
        self.assertNotIn("task:get_header('X-OpenSigWeave-Injected')", SOURCE)
        self.assertIn("task:get_from(1)", SOURCE)
        self.assertIn("task:get_user()", SOURCE)

    def test_plaintext_signature_preserves_link_targets(self):
        self.assertIn("html_signature_to_plain", SOURCE)
        self.assertIn('lower_href:sub(1, 7) == "mailto:"', SOURCE)
        self.assertIn('return text .. " (" .. href .. ")"', SOURCE)

    def test_optional_domain_policy_module_does_not_break_legacy_installations(self):
        self.assertIn('if module_options.domain_policy_file ~= nil then', SOURCE)
        self.assertIn('pcall(require, "opensigweave_domain_policy")', SOURCE)
        self.assertIn('domain_policy_unavailable', SOURCE)
        guard = (ROOT / "adapters" / "mailcow" / "rspamd" / "opensigweave_guard.lua").read_text(encoding="utf-8")
        self.assertIn('if adapter_options.domain_policy_file ~= nil then', guard)
        self.assertIn('domain_policy_unavailable', guard)

    def test_mime_errors_have_bounded_stable_diagnostics(self):
        mime = (ROOT / "adapters" / "mailcow" / "rspamd" / "opensigweave_mime.lua").read_text(
            encoding="utf-8"
        )
        returned = set(re.findall(r'return nil, "([^"]+)"', mime))
        mapped = dict(re.findall(
            r'\["([^"]+)"\]\s*=\s*"(MIME_[A-Z0-9_]+)"', mime
        ))
        self.assertEqual(returned - set(mapped), set(),
                         "Every literal MIME failure requires an allowlisted code")
        self.assertEqual(len(mapped.values()), len(set(mapped.values())),
                         "Different failures must not share a diagnostic code")
        self.assertIn("MIME_REWRITE_EXCEPTION", mapped)
        self.assertIn('return DIAGNOSTIC_CODES[reason] or "MIME_REASON_UNKNOWN"', mime)
        self.assertIn("if not have_ct and not default_plain then", mime)
        self.assertIn("part:is_text()", mime)
        self.assertIn("if line == \"\" then return nil", mime)
        self.assertIn(
            'fail("MULTIPART_REWRITE_FAILED", changed_or_reason, failing_part_index, failing_part_detail)',
            SOURCE,
        )
        self.assertIn("return nil, err, index, detail", mime)
        self.assertIn("invalid_field_context(part, line, line_number, lines_total, #raw, normalized_prefix and normalized_prefix:upper(), bare_guard, raw)", mime)
        self.assertIn("SAFE_MIME_PREFIX_KINDS[mime_detail.prefix_kind]", SOURCE)
        self.assertIn("SAFE_MIME_BARE_GUARDS[mime_detail.bare_guard]", SOURCE)
        self.assertIn("mime_bare_guard=", SOURCE)
        self.assertIn("SAFE_MIME_HEADER_NAME_CLASSES[mime_detail.bare_raw_a]", SOURCE)
        self.assertIn("mime_bare_raw=%s_%s mime_bare_parsed=%s_%s mime_bare_framing=%s", SOURCE)
        self.assertIn("mime_prefix_kind=%s mime_prefix_bytes=%d mime_parent_bytes=%d mime_prior_strip=%s", SOURCE)
        self.assertIn("mime_subcode=%s mime_line=%d mime_lines=%d mime_raw_bytes=%d mime_parsed_fields=%d", SOURCE)
        self.assertIn("SAFE_MIME_FIELD_SUBCODES[mime_detail.subcode]", SOURCE)
        self.assertNotIn("rspamd_logger.errx(task, mime_detail", SOURCE)
        self.assertIn("mime_part_index == math.floor(mime_part_index)", SOURCE)
        self.assertIn("mime_part_index <= 256", SOURCE)
        self.assertIn('fail("MULTIPART_REWRITE_EXCEPTION", "MIME_REWRITE_EXCEPTION")',
                      SOURCE)
        self.assertIn('fail("MIME_PREFLIGHT_UNSAFE", reason)', SOURCE)
        self.assertNotIn("rspamd_logger.errx(task, changed_or_reason", SOURCE)

    def test_multipart_uses_rspamd_parsed_mime_tree(self):
        self.assertIn('require "opensigweave_mime"', SOURCE)
        self.assertIn('pcall(mime_rewriter.rewrite, task, function(decoded, is_html)', SOURCE)
        self.assertIn('pcall(task.set_message, task, message)', SOURCE)
        self.assertNotIn('multipart message left unchanged; safe MIME rewrite is not yet available', SOURCE)
        self.assertNotIn('local function process_mime_block(', SOURCE)

    def test_raw_marker_cleanup_cannot_touch_multipart_attachments(self):
        self.assertIn('original_ct and tostring(original_ct):lower():match("^%s*multipart/")', SOURCE)
        self.assertIn('skipping raw marker cleanup for multipart MIME', SOURCE)

    def test_mime_serializer_is_bounded_and_parser_based(self):
        mime = (ROOT / "adapters" / "mailcow" / "rspamd" / "opensigweave_mime.lua").read_text(encoding="utf-8")
        self.assertIn('task:get_parts()', mime)
        self.assertIn('part:get_boundary()', mime)
        self.assertIn('part:is_attachment()', mime)
        self.assertIn('raw_utf', mime)
        self.assertIn('signed, encrypted or embedded message', mime)
        self.assertNotIn('parse_multipart(', mime)


if __name__ == "__main__":
    unittest.main()
