-- Phase 06: Virtual 50/75/95/100 MiB native-style byte-size stress.
-- Payload is NOT materialized, parsed, transferred or hashed. This is a
-- module safety/concurrency test, not a native Rspamd/Mailcow load test.
local mode = assert(arg[1], "virtual mode required")
assert(mode == "phase06_virtual_cid" or mode == "phase06_virtual_mime",
  "unknown virtual mode")
local target = assert(tonumber(arg[2]), "exact wire bytes required")
local MIB = 1048576
assert(target == math.floor(target) and target >= MIB and target <= 100 * MIB)

package.path = "adapters/mailcow/rspamd/?.lua;" .. package.path
package.preload["rspamd_util"] = function() return {
  random_hex = function() return "0123456789abcdef0123456789abcdef" end,
  encode_qp = function(value) return value end,  -- ASCII mock only
} end
local cid = require "opensigweave_cid"
local mime = require "opensigweave_mime"
local limits = {input_bytes = 100 * MIB, output_bytes = 120 * MIB}
local nl, boundary = "\r\n", "phase06"
local headers = "From: bench@example.invalid\r\nMIME-Version: 1.0\r\n"
  .. 'Content-Type: multipart/mixed; boundary="' .. boundary .. '"\r\n\r\n'
local digest = string.rep("a", 64)
local image = {filename = digest .. ".png",
  content_id = "osw-" .. digest .. "@assets.opensigweave.invalid",
  content_type = "image/png", base64 = "iVBORw0KGgp0ZXN0"}
local function virtual_data(length, tail)
  assert(length >= 0)
  tail = tail or ""
  local obj = newproxy(true)
  local mt = getmetatable(obj)
  mt.__tostring = function()
    assert(length <= 256 * 1024, "full virtual attachment was copied")
    return string.rep("Z", math.max(0, length - #tail)) .. tail
  end
  mt.__index = {
    len = function() return length end,
    sub = function(_, a, b)
      a, b = a or 1, b or length
      assert(a >= 1 and b <= length and a <= b)
      local newlen = b - a + 1
      local newtail = b == length and tail:sub(math.max(1, #tail - newlen + 1)) or ""
      return virtual_data(newlen, newtail)
    end,
  }
  return obj
end
local function virtual_rawbody(length)
  local closer = "--" .. boundary .. "--"
  local close_at = length - #closer - #nl + 1
  assert(close_at > 100)
  local obj = newproxy(true)
  local mt = getmetatable(obj)
  mt.__tostring = function() error("full virtual rawbody copied") end
  mt.__index = {
    len = function() return length end,
    find = function(_, needle, init)
      init = init or 1
      local actual
      if needle == "--" .. boundary then actual = 1
      elseif needle == closer then actual = close_at
      else error("unexpected virtual MIME search") end
      if actual < init then return nil end
      return actual - init + 1, actual + #needle - init
    end,
    sub = function(_, a, b)
      assert(a and b and a > close_at and b == length,
        "must only view bounded epilogue, not attachment")
      return virtual_data(b - a + 1, nl)
    end,
  }
  return obj
end
local changed, outsize, kept = 0, 0, false
if mode == "phase06_virtual_cid" then
  local body = virtual_data(target - #headers, nl)
  local task = {get_newlines_type = function() return "crlf" end,
    get_parts = function() return {} end}
  local chunks, ctype = cid.wrap_chunks(task, {headers, body}, {image}, limits)
  assert(chunks and ctype:find('multipart/related', 1, true), ctype)
  for _, piece in ipairs(chunks) do
    outsize = outsize + (type(piece) == "string" and #piece or piece:len())
    if piece == body then kept = true end
  end
  assert(kept, "virtual attachment not forwarded as original userdata")
  local huge = virtual_data(120 * MIB + 1, nl)
  local denied, reason = cid.wrap_chunks(task, {headers, huge}, {image}, limits)
  assert(not denied and reason == "outgoing message exceeds MIME limit",
    "oversized CID message must fail without copying bytes")
  changed = 1
else
  local body_len = target - #headers
  local mime_body = virtual_rawbody(body_len)
  local attachment_headers = "Content-Type: application/octet-stream\r\n"
    .. "Content-Disposition: attachment; filename=\"payload.bin\"\r\n"
    .. "Content-Transfer-Encoding: base64\r\n"
  local text_headers = "Content-Type: text/plain; charset=utf-8\r\n"
    .. "Content-Transfer-Encoding: 7bit\r\n"
  local attachment = virtual_data(body_len - 400, nl)
  local function part(major, minor, rawheaders, rawbody, is_attachment)
    local p = {}
    function p:get_type() return major, minor end
    function p:is_multipart() return major == "multipart" end
    function p:is_message() return false end
    function p:is_attachment() return is_attachment or false end
    function p:is_text() return major == "text" end
    function p:get_boundary() return boundary end
    function p:get_enclosing_boundary() return boundary end
    function p:get_raw_headers() return rawheaders or "" end
    function p:get_headers()
      local fields = {}
      for label in (rawheaders or ""):gmatch("([%w%-]+):") do
        fields[#fields + 1] = {name = label}
      end
      return fields
    end
    function p:get_raw_content() return rawbody or "" end
    function p:get_text()
      return {get_content = function() return rawbody end}
    end
    return p
  end
  local root = part("multipart", "mixed")
  local content = part("text", "plain", text_headers, "Hello synthetic user")
  local opaque = part("application", "octet-stream", attachment_headers, attachment, true)
  local task = {
    get_parts = function() return {root, content, opaque} end,
    get_size = function() return target end,
    get_rawbody = function() return mime_body end,
    get_raw_headers = function() return headers:sub(1, -3) end,
    get_newlines_type = function() return "crlf" end,
  }
  assert(mime.preflight(task, limits), "100-MiB virtual MIME preflight rejected")
  local chunks, count = mime.rewrite(task, function(value)
    return value .. " OSW_PHASE06"
  end, limits)
  assert(chunks and count == 1, count)
  for _, piece in ipairs(chunks) do
    outsize = outsize + (type(piece) == "string" and #piece or piece:len())
    if piece == attachment then kept = true end
  end
  assert(kept, "virtual MIME body not forwarded by identity")
  assert(outsize <= limits.output_bytes, "virtual MIME output exceeded budget")
  changed = count
end
assert(outsize > target - 1024 and outsize <= limits.output_bytes,
  "virtual output length not correctly accounted")
io.write(string.format("status=success\ninput_bytes=%d\noutput_bytes=%d\nchanged=%d\n",
  target, outsize, changed))
io.write(string.format("lua_heap_kib=%.1f\n", collectgarbage("count")))
io.write("reason=none\n")
