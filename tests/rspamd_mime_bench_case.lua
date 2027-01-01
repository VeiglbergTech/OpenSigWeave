-- Isolated benchmark of CURRENT adapter modules, not a real Rspamd/Milter benchmark.
-- Usage: lua5.1 tests/rspamd_mime_bench_case.lua MODE EXACT_INPUT_BYTES
local mode = assert(arg[1], "mode required")
local target_argument = assert(arg[2], "target bytes required")
local target = tonumber(target_argument)
assert(target and target == math.floor(target) and target >= 1024 and target <= 101 * 1048576,
  "target must be integer bytes between 1 KiB and 101 MiB")
assert(mode == "mime" or mode == "cid_string" or mode == "cid_chunks"
  or mode == "mime_cid" or mode == "mime_view" or mode == "mime_cid_view"
  or mode == "phase06_cid_chunks" or mode == "phase06_mime_view"
  or mode == "phase06_mime_cid_view", "invalid benchmark mode")
package.path = "adapters/mailcow/rspamd/?.lua;" .. package.path
package.preload["rspamd_util"] = function()
  return {
    random_hex = function() return "00112233445566778899aabbccddeeff" end,
    -- Synthetic text is ASCII; this is a fixture stub, NOT Rspamd's QP codec.
    encode_qp = function(value) return value end,
  }
end

local cid = require "opensigweave_cid"
local mime = require "opensigweave_mime"
local phase06_policy = mode:sub(1, 8) == "phase06_" and {
  input_bytes = 100 * 1048576,
  output_bytes = 120 * 1048576,
} or nil
local nl = "\r\n"
local boundary = "oswbench"
local digest = string.rep("a", 64)
local content_id = "osw-" .. digest .. "@assets.opensigweave.invalid"
local image = {
  filename = digest .. ".png",
  content_id = content_id,
  content_type = "image/png",
  base64 = "iVBORw0KGgp0ZXN0",
}

local headers = table.concat({
  "From: bench@example.invalid",
  "To: receiver@example.invalid",
  "Subject: synthetic-mime-memory-benchmark",
  "MIME-Version: 1.0",
  'Content-Type: multipart/mixed; boundary="' .. boundary .. '"',
  "",
}, nl) .. nl
local html_headers = "Content-Type: text/html; charset=utf-8" .. nl
  .. "Content-Transfer-Encoding: 7bit" .. nl
local html = '<html><body>Bench <img src="cid:' .. content_id .. '"></body></html>'
local attachment_headers = "Content-Type: application/octet-stream" .. nl
  .. "Content-Disposition: attachment; filename=\"synthetic.bin\"" .. nl
  .. "Content-Transfer-Encoding: base64" .. nl
local prefix = "--" .. boundary .. nl .. html_headers .. nl .. html .. nl
  .. "--" .. boundary .. nl .. attachment_headers .. nl
local ending = "--" .. boundary .. "--" .. nl
-- 76-column RFC 2045-shaped base64. This is *encoded* attachment data.
local line = string.rep("A", 76) .. nl
local fixed = #headers + #prefix + #ending
assert(target >= fixed + #line, "input size too small")
local repeats = math.floor((target - fixed) / #line)
local encoded_attachment = string.rep(line, repeats)
-- <=77 bytes of legal multipart epilogue makes the wire size *exact*.
local epilogue = string.rep("x", target - fixed - #encoded_attachment)
local body = prefix .. encoded_attachment .. ending .. epilogue
assert(#headers + #body == target, "synthetic input length mismatch")


-- Native rspamd_text simulator: __tostring refuses whole attachment/body
-- conversion; find() intentionally returns relative offsets as 4.2.3 does.
local function mock_rspamd_text(source, first, last)
  first, last = first or 1, last or #source
  local length = last - first + 1
  local value = newproxy(true)
  local meta = getmetatable(value)
  meta.__tostring = function()
    assert(length <= 256 * 1024, "large rspamd_text converted to Lua string")
    return source:sub(first, last)
  end
  meta.__index = {
    len = function() return length end,
    sub = function(_, start, stop)
      start = start or 1
      stop = stop or length
      if start > stop then return "" end
      assert(start > 0 and stop <= length, "invalid mock rspamd_text view")
      return mock_rspamd_text(source, first + start - 1, first + stop - 1)
    end,
    find = function(_, needle, init)
      init = init or 1
      if init > length then return nil end
      local a, b = source:find(needle, first + init - 1, true)
      if not a or b > last then return nil end
      return a - first - init + 2, b - first - init + 2
    end,
  }
  return value
end

local view_mode = mode == "mime_view" or mode == "mime_cid_view"
  or mode == "phase06_mime_view" or mode == "phase06_mime_cid_view"
local raw_body_view = view_mode and mock_rspamd_text(body) or nil
local attachment_view = view_mode and mock_rspamd_text(encoded_attachment) or nil

local function parsed_headers(raw)
  local parsed, current = {}, nil
  for line_value in (raw .. "\n"):gmatch("(.-)\n") do
    line_value = line_value:gsub("\r$", "")
    if line_value == "" then break end
    if line_value:match("^[ \t]") and current then
      current.raw = current.raw .. nl .. line_value
    else
      local name, value = line_value:match("^([^:]+):%s*(.*)$")
      assert(name, "fixture header malformed")
      current = {name = name, raw = line_value, value = value}
      parsed[#parsed + 1] = current
    end
  end
  return parsed
end

local function part(major, minor, raw_headers, raw_content, is_attachment)
  local obj = {}
  function obj:get_type() return major, minor end
  function obj:get_boundary() return boundary end
  function obj:get_enclosing_boundary() return boundary end
  function obj:get_raw_headers() return raw_headers or "" end
  function obj:get_headers() return parsed_headers(raw_headers or "") end
  function obj:get_raw_content() return raw_content or "" end
  function obj:is_multipart() return major == "multipart" end
  function obj:is_message() return major == "message" end
  function obj:is_attachment() return is_attachment or false end
  function obj:is_text() return major == "text" end
  function obj:get_text()
    return {get_content = function() return raw_content end}
  end
  function obj:get_header_raw() return nil end
  function obj:get_header_count() return 0 end
  return obj
end
local all_parts = {
  part("multipart", "mixed"),
  part("text", "html", html_headers, html),
  part("application", "octet-stream", attachment_headers, encoded_attachment, true),
}
if attachment_view then
  all_parts[3].get_raw_content = function() return attachment_view end
end
local task = {}
function task:get_parts() return all_parts end
function task:get_size() return target end
function task:get_raw_headers() return headers end
function task:get_rawbody() return raw_body_view or body end
function task:get_newlines_type() return "crlf" end

local status, reason, output_bytes, changed = "success", "none", 0, 0
local function wrap(message)
  local output, second
  if mode == "cid_string" then
    -- Keep the legacy materializing path as an in-run comparison control.
    output, second = cid.wrap(task, message, {image}, phase06_policy)
  else
    output, second = cid.wrap_chunks(task, message, {image}, phase06_policy)
  end
  if not output then status = "rejected"; reason = second; return end
  if type(output) == "table" then
    for _, piece in ipairs(output) do
      if type(piece) == "string" then
        output_bytes = output_bytes + #piece
      else
        output_bytes = output_bytes + piece:len()
      end
    end
  else
    output_bytes = #output
  end
end
if mode == "cid_chunks" or mode == "phase06_cid_chunks" then
  wrap({headers, body})
elseif mode == "cid_string" then
  wrap(headers .. body)
else
  local chunks, number_or_reason = mime.rewrite(task, function(value, is_html)
    if is_html then return value .. "<span>OSW_SIGNATURE</span>" end
    return value .. nl .. "OSW_SIGNATURE"
  end, phase06_policy)
  if not chunks then
    status, reason = "rejected", number_or_reason
  elseif mode == "mime_cid" or mode == "mime_cid_view"
      or mode == "phase06_mime_cid_view" then
    changed = number_or_reason
    wrap(chunks)
  else
    changed = number_or_reason
    for _, chunk in ipairs(chunks) do
      output_bytes = output_bytes + (type(chunk) == "string" and #chunk or chunk:len())
    end
  end
end
-- Never output synthetic message bodies or MIME headers to measurements.
local known_reasons = {
  ["outgoing message exceeds MIME limit"] = true,
  ["message exceeds MIME rewrite limit"] = true,
}
if status ~= "success" and not known_reasons[reason] then
  reason = "other_rejection"
end
io.write(string.format("status=%s\ninput_bytes=%d\noutput_bytes=%d\nchanged=%d\n",
  status, target, output_bytes, changed))
io.write(string.format("lua_heap_kib=%.1f\n", collectgarbage("count")))
io.write("reason=" .. reason:gsub(" ", "_") .. "\n")
