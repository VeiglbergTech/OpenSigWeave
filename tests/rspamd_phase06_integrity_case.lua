-- Phase 06: bounded, fully MATERIALIZED synthetic MIME -> CID integrity case.
-- Produces two ephemeral EML files for Python byte and MIME validation.
-- Does NOT simulate an SMTP transaction, DKIM signing, or native Rspamd.
-- lua5.1 tests/rspamd_phase06_integrity_case.lua BYTES INPUT_PATH OUTPUT_PATH
local target = assert(tonumber(arg[1]), "input byte target required")
local input_path, output_path = assert(arg[2]), assert(arg[3])
local MIB = 1048576
assert(target == math.floor(target) and target >= MIB
  and target <= 100 * MIB, "target outside configured 1..100 MiB")
assert(input_path ~= output_path, "input and output must be distinct")
package.path = "adapters/mailcow/rspamd/?.lua;" .. package.path
package.preload["rspamd_util"] = function() return {
  random_hex = function() return "0123456789abcdef0123456789abcdef" end,
  -- All synthetic decoded text is ASCII; real Rspamd QP must be tested separately.
  encode_qp = function(value) return value end,
} end
local mime = require "opensigweave_mime"
local cid = require "opensigweave_cid"
local nl, boundary = "\r\n", "phase06"
local digest = string.rep("a", 64)
local content_id = "osw-" .. digest .. "@assets.opensigweave.invalid"
local root_headers = "From: bench@example.invalid\r\n"
  .. "To: receiver@example.invalid\r\n"
  .. "Subject: phase06 synthetic MIME integrity\r\n"
  .. "MIME-Version: 1.0\r\n"
  .. 'Content-Type: multipart/mixed; boundary="' .. boundary .. '"\r\n\r\n'
local plain_headers = "Content-Type: text/plain; charset=utf-8\r\n"
  .. "Content-Transfer-Encoding: 7bit\r\n"
local html_headers = "Content-Type: text/html; charset=utf-8\r\n"
  .. "Content-Transfer-Encoding: 7bit\r\n"
local attachment_headers = "Content-Type: application/octet-stream\r\n"
  .. 'Content-Disposition: attachment; filename="payload.bin"\r\n'
  .. "Content-Transfer-Encoding: base64\r\n"
local plain = "Hello synthetic user"
local html = '<html><body>Reply here <img src="cid:' .. content_id .. '"></body></html>'
local prefix = "--" .. boundary .. nl .. plain_headers .. nl .. plain .. nl
  .. "--" .. boundary .. nl .. html_headers .. nl .. html .. nl
  .. "--" .. boundary .. nl .. attachment_headers .. nl
local closing = "--" .. boundary .. "--" .. nl
-- 76 columns, valid base64, each line decodes into 57 bytes of ABC pattern.
local encoded_line = string.rep("QUJD", 19) .. nl
local fixed = #root_headers + #prefix + #closing
assert(target >= fixed + #encoded_line)
local repetitions = math.floor((target - fixed) / #encoded_line)
local encoded_attachment = string.rep(encoded_line, repetitions)
local epilogue = string.rep("x", target - fixed - #encoded_attachment)
local body = prefix .. encoded_attachment .. closing .. epilogue
assert(#root_headers + #body == target, "synthetic input sizing failed")

local function write_data(path, pieces)
  local f = assert(io.open(path, "wb"))
  for _, piece in ipairs(pieces) do
    assert(type(piece) == "string", "materialized integrity test requires string")
    assert(f:write(piece))
  end
  assert(f:close())
end
write_data(input_path, {root_headers, body})

local function parsed_headers(value)
  local fields = {}
  for name in value:gmatch("([%w%-]+):") do
    fields[#fields + 1] = {name = name}
  end
  return fields
end
local function part(major, minor, headers, raw_content, is_attachment)
  local obj = {}
  function obj:get_type() return major, minor end
  function obj:is_multipart() return major == "multipart" end
  function obj:is_message() return false end
  function obj:is_attachment() return is_attachment or false end
  function obj:is_text() return major == "text" end
  function obj:get_boundary() return boundary end
  function obj:get_enclosing_boundary() return boundary end
  function obj:get_raw_headers() return headers or "" end
  function obj:get_headers() return parsed_headers(headers or "") end
  function obj:get_raw_content() return raw_content or "" end
  function obj:get_text()
    return {get_content = function(_, format)
      assert(format == "raw_utf")
      return raw_content
    end}
  end
  function obj:get_header_raw() return nil end
  function obj:get_header_count() return 0 end
  return obj
end
local parts = {
  part("multipart", "mixed"),
  part("text", "plain", plain_headers, plain),
  part("text", "html", html_headers, html),
  part("application", "octet-stream", attachment_headers, encoded_attachment, true),
}
local task = {
  get_parts = function() return parts end,
  get_size = function() return target end,
  get_raw_headers = function() return root_headers end,
  get_rawbody = function() return body end,
  get_newlines_type = function() return "crlf" end,
}
local limit = {input_bytes = 100 * MIB, output_bytes = 120 * MIB}
assert(mime.preflight(task, limit), "input failed configured preflight")
local chunks, changed = mime.rewrite(task, function(value, is_html)
  if is_html then
    local replaced, count = value:gsub("</body>", "<p>OSW_PHASE06_SIGNATURE</p></body>")
    assert(count == 1, "HTML fixture must have one body element")
    return replaced
  end
  return value .. nl .. "OSW_PHASE06_SIGNATURE"
end, limit)
assert(chunks and changed == 2, changed)
local unchanged = false
for _, piece in ipairs(chunks) do
  if piece == encoded_attachment then unchanged = true end
end
assert(unchanged, "original encoded attachment was not preserved")
local asset = {filename = digest .. ".png", content_id = content_id,
  content_type = "image/png", base64 = "iVBORw0KGgp0ZXN0"}
local output, content_type = cid.wrap_chunks(task, chunks, {asset}, limit)
assert(output and content_type:find("multipart/related", 1, true), content_type)
unchanged = false
local output_bytes = 0
for _, piece in ipairs(output) do
  assert(type(piece) == "string", "materialized fixture expected only strings")
  output_bytes = output_bytes + #piece
  if piece == encoded_attachment then unchanged = true end
end
assert(unchanged and output_bytes <= limit.output_bytes)
write_data(output_path, output)
io.write(string.format("status=success\ninput_bytes=%d\noutput_bytes=%d\nchanged=2\n",
  target, output_bytes))
io.write(string.format("lua_heap_kib=%.1f\n", collectgarbage("count")))
io.write("reason=none\n")
