-- Real adapter callback with synthetic LARGE flat text/HTML messages.
-- Not native Rspamd; no customer data, no network and no SMTP.
local mode = assert(arg[1], "signature benchmark mode required")
assert(mode == "signature_plain" or mode == "signature_html"
  or mode == "signature_reply", "invalid signature benchmark case")
local size_arg = assert(arg[2], "target exact wire size required")
local target = tonumber(size_arg)
assert(target and target == math.floor(target) and target >= 1024
  and target <= 50 * 1048576, "input exceeds current 50-MiB limit")
package.path = "adapters/mailcow/rspamd/?.lua;" .. package.path
local is_html, reply = mode ~= "signature_plain", mode == "signature_reply"
local content_type = is_html and "text/html; charset=utf-8"
  or "text/plain; charset=utf-8"
local headers = "From: bench@example.invalid\r\nTo: receiver@example.invalid\r\n"
  .. "MIME-Version: 1.0\r\nSubject: synthetic-signature-benchmark\r\n"
  .. "Content-Type: " .. content_type .. "\r\nContent-Transfer-Encoding: 7bit\r\n"
local prefix, suffix
if is_html then
  prefix = "<html><body><p>Synthetic message</p>"
  suffix = reply and '<div class="gmail_quote"><p>Old history</p></div></body></html>'
    or "</body></html>"
else
  prefix, suffix = "Synthetic message\r\n", "\r\n"
end
local filler = target - #headers - 2 - #prefix - #suffix
assert(filler > 0)
local content = prefix .. string.rep("X", filler) .. suffix
assert(#headers + 2 + #content == target)
package.preload["rspamd_logger"] = function()
  return {errx = function() end, warnx = function() end, infox = function() end}
end
package.preload["rspamd_util"] = function()
  return {
    random_hex = function() return "00112233445566778899aabb" end,
    -- ASCII synthetic body only; NOT a real quoted-printable encoder.
    encode_qp = function(value) return value end,
  }
end
local response = {
  html = "<b>OSW_SIGNATURE_BENCH</b>",
  inject_on_replies = true, trim_whitespace = true,
  strip_device_signatures = false,
}
package.preload["ucl"] = function()
  return {parser = function() return {
    parse_string = function() return true end,
    get_object = function() return response end,
  } end}
end
package.preload["rspamd_http"] = function()
  return {request = function(opts)
    assert(opts.no_ssl_verify == false and opts.max_size <= 1048576)
    opts.callback(nil, 200, "{}", {})
    return true
  end}
end
local callback
rspamd_config = {
  get_all_opt = function() return {
    api_url = "https://signature.example.invalid/api/v1/engine/signatures/",
    engine_api_key = string.rep("K", 40),
    inline_images = "external", failure_policy = "enabled",
  } end,
  register_symbol = function(_, config) callback = config.callback end,
}
dofile("adapters/mailcow/rspamd/opensigweave.lua")
assert(type(callback) == "function")
local modified, signed, soft_reject = false, false, false
local output_bytes, chunks_count = 0, 0
local part = {
  is_html = function() return is_html end,
  is_message = function() return false end,
  get_type = function() return "text", is_html and "html" or "plain" end,
  get_content = function(_, form) assert(form == "raw_utf"); return content end,
}
local task = {
  get_from = function() return {{addr = "bench@example.invalid"}} end,
  get_user = function() return "bench@example.invalid" end,
  get_size = function() return target end,
  get_parts = function() return {part} end,
  get_text_parts = function() return {part} end,
  get_raw_headers = function() return headers end,
  get_rawbody = function() error("unnecessary rawbody access") end,
  get_header_count = function() return 0 end,
  get_header_raw = function(_, name)
    name = name:lower()
    if name == "content-type" then return content_type end
    if name == "content-transfer-encoding" then return "7bit" end
    if name == "in-reply-to" and reply then return "<old@example.invalid>" end
    return nil
  end,
  get_subject = function()
    return reply and "Re: benchmark" or "New benchmark"
  end,
  set_message = function(_, chunks)
    assert(type(chunks) == "table", "native chunks expected")
    modified, chunks_count = true, #chunks
    for _, piece in ipairs(chunks) do
      assert(type(piece) == "string")
      output_bytes = output_bytes + #piece
      if piece:find("OSW_SIGNATURE_BENCH", 1, true) then signed = true end
    end
    return true
  end,
  set_milter_reply = function() return true end,
  set_pre_result = function() soft_reject = true end,
  get_newlines_type = function() return "crlf" end,
}
assert(callback(task) and modified and signed and not soft_reject)
assert(output_bytes > target and chunks_count >= 3)
io.write(string.format("status=success\ninput_bytes=%d\noutput_bytes=%d\nchanged=1\n",
  target, output_bytes))
io.write(string.format("lua_heap_kib=%.1f\n", collectgarbage("count")))
io.write("reason=none\n")
