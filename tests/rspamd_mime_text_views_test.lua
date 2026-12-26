-- Verify Rspamd 4.2.3 text-view semantics in the multipart MIME writer.
-- In particular, find(pattern, start) uses offsets relative to start in 4.2.3.
-- The fake userdata refuses a full tostring() for large raw bodies/attachments.
package.path = "adapters/mailcow/rspamd/?.lua;" .. package.path
package.preload["rspamd_util"] = function()
  return {encode_qp = function(content) return content end}
end
local mime = require "opensigweave_mime"
local nl = "\r\n"
local boundary = "text-view-boundary"
local root_headers = "From: test@example.invalid" .. nl
  .. "MIME-Version: 1.0" .. nl
  .. 'Content-Type: multipart/mixed; boundary="' .. boundary .. '"' .. nl
local plain_headers = "Content-Type: text/plain; charset=utf-8" .. nl
  .. "Content-Transfer-Encoding: 7bit" .. nl
local attachment_headers = "Content-Type: application/octet-stream" .. nl
  .. "Content-Disposition: attachment; filename=\"test.dat\"" .. nl
  .. "Content-Transfer-Encoding: base64" .. nl

local function fake_text(source, first, last)
  first, last = first or 1, last or #source
  local size = last - first + 1
  local opaque = newproxy(true)
  local meta = getmetatable(opaque)
  meta.__tostring = function()
    assert(size <= 256 * 1024, "must not stringify entire MIME payload")
    return source:sub(first, last)
  end
  meta.__index = {
    len = function() return size end,
    sub = function(_, a, b)
      a, b = a or 1, b or size
      if a > b then return "" end
      assert(a >= 1 and b <= size)
      return fake_text(source, first + a - 1, first + b - 1)
    end,
    find = function(_, needle, init)
      init = init or 1
      if init > size then return nil end
      local a, b = source:find(needle, first + init - 1, true)
      if not a or b > last then return nil end
      return a - first - init + 2, b - first - init + 2
    end,
  }
  return opaque
end

local function part(major, minor, headers, raw_content, is_attachment)
  local obj = {}
  function obj:get_type() return major, minor end
  function obj:get_boundary() return boundary end
  function obj:get_enclosing_boundary() return nil end
  function obj:get_raw_headers() return headers or "" end
  function obj:get_headers()
    local parsed = {}
    for line in (headers or ""):gmatch("([^\r\n]+)") do
      local name = line:match("^([^:]+):")
      if name then parsed[#parsed + 1] = {name = name} end
    end
    return parsed
  end
  function obj:get_raw_content() return raw_content or "" end
  function obj:is_multipart() return major == "multipart" end
  function obj:is_message() return false end
  function obj:is_attachment() return is_attachment or false end
  function obj:is_text() return major == "text" end
  function obj:get_text() return {get_content = function() return raw_content end} end
  return obj
end
local root = part("multipart", "mixed")
local editable = part("text", "plain", plain_headers, "Hello user")
local function run(rawbody, payload)
  local attached = part("application", "octet-stream", attachment_headers, payload, true)
  local parts = {root, editable, attached}
  local task = {
    get_parts = function() return parts end,
    get_size = function() return 12 * 1024 * 1024 end,
    get_rawbody = function() return rawbody end,
    get_raw_headers = function() return root_headers end,
    get_newlines_type = function() return "crlf" end,
  }
  return mime.rewrite(task, function(text) return text .. " OSW_SIGNATURE" end)
end

local small_encoded = "AQIDBA=="
local function raw_body(encoded, epilogue)
  return "Preamble bytes\r\n"
    .. "--" .. boundary .. nl .. plain_headers .. nl .. "Hello user" .. nl
    .. "--" .. boundary .. nl .. attachment_headers .. nl .. encoded .. nl
    .. "--" .. boundary .. "--" .. nl .. (epilogue or "")
end
local original_small = raw_body(small_encoded, "Epilogue intact")
local reference, changed = run(original_small, small_encoded)
assert(reference and changed == 1)
local ref = table.concat(reference)
local view_parts, changed_view = run(fake_text(original_small), fake_text(small_encoded))
assert(view_parts and changed_view == 1)
local reconstructed = {}
for _, chunk in ipairs(view_parts) do
  reconstructed[#reconstructed + 1] = tostring(chunk)
end
assert(table.concat(reconstructed) == ref, "rspamd_text views changed exact wire bytes")

-- Closing-token scan must translate relative find offsets; otherwise the
-- last occurrence is mistaken for a position near the beginning of the body.
local original_repeated = raw_body(small_encoded, "Epilogue includes "
  .. "--" .. boundary .. "--" .. nl .. "AFTER-LAST")
local repeated_string, changed_string = run(original_repeated, small_encoded)
local repeated_view, changed_opaque = run(fake_text(original_repeated), fake_text(small_encoded))
assert(repeated_string and repeated_view and changed_string == 1 and changed_opaque == 1)
local pieces = {}
for _, chunk in ipairs(repeated_view) do pieces[#pieces + 1] = tostring(chunk) end
assert(table.concat(pieces) == table.concat(repeated_string),
  "second closing delimiter lookup lost absolute offset")
assert(table.concat(pieces):find("AFTER-LAST", 1, true))

-- A 5-MiB attachment is passed unchanged as the identical userdata object,
-- without converting its content or the complete original body into Lua.
local large_encoded = string.rep("QUJD\r\n", 1024 * 1024)
local attachment_view = fake_text(large_encoded)
local raw_large = raw_body(large_encoded, "Original epilogue\r\n")
local raw_view = fake_text(raw_large)
local large_chunks, large_changed = run(raw_view, attachment_view)
assert(large_chunks and large_changed == 1)
local found_attachment, found_preamble, found_epilogue = false, false, false
for _, chunk in ipairs(large_chunks) do
  if chunk == attachment_view then found_attachment = true end
  if type(chunk) == "userdata" and chunk:len() <= 256 * 1024 then
    local piece = tostring(chunk)
    if piece:find("Preamble bytes", 1, true) then found_preamble = true end
    if piece:find("Original epilogue", 1, true) then found_epilogue = true end
  end
end
assert(found_attachment, "unaltered attachment must be passed by identity")
assert(found_preamble and found_epilogue, "task-owned preamble and epilogue lost")
local large_len = 0
for _, chunk in ipairs(large_chunks) do
  large_len = large_len + (type(chunk) == "string" and #chunk or chunk:len())
end
assert(large_len >= #large_encoded)

-- Guard against missing/unsafe/oversized rawbody; no fallback to tostring().
local bad_task = {
  get_parts = function() return {root, editable} end,
  get_size = function() return 1 end,
  get_raw_headers = function() return root_headers end,
  get_newlines_type = function() return "crlf" end,
  get_rawbody = function() return fake_text(string.rep("Z", 50 * 1024 * 1024 + 1)) end,
}
local rejected, reason = mime.rewrite(bad_task, function(value)
  return value .. " NO_SIGN"
end)
assert(not rejected and mime.diagnostic_code(reason) == "MIME_MESSAGE_BODY_INVALID",
  "invalid large rawbody must be rejected before materializing")

io.stderr:write("Rspamd MIME native-text-view regression passed\n")
