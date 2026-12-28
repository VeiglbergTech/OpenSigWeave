-- Prompt 05: configurable input/output MIME resource limits.
-- All 99-MiB payloads below are virtual Rspamd-style userdata.
for _, name in ipairs({'rspamd_logger','rspamd_http','ucl','rspamd_util'}) do
  package.loaded[name] = nil
end
package.path = "adapters/mailcow/rspamd/?.lua;" .. package.path
package.preload["rspamd_logger"] = function()
  return {errx = function() end, infox = function() end, warnx = function() end}
end
package.preload["rspamd_util"] = function()
  return {random_hex = function() return "abcdef0123456789" end}
end
_G.requests = 0
package.preload["rspamd_http"] = function()
  return {request = function() _G.requests = _G.requests + 1; return true end}
end
package.preload["ucl"] = function() return {parser = function() return {} end} end

local mime = require "opensigweave_mime"
local cid = require "opensigweave_cid"
local MIB = 1024 * 1024
local policy = {input_bytes = 100 * MIB, output_bytes = 120 * MIB}
local task = {
  get_size = function() return 100 * MIB end,
  get_parts = function() return {} end,
  get_from = function() return {{addr = "sender@example.invalid"}} end,
  get_user = function() return "sender@example.invalid" end,
  get_header_raw = function() return nil end,
  get_header_count = function() return 0 end,
  get_raw_headers = function() return "From: sender@example.invalid\r\n" end,
  get_text_parts = function() return {} end,
  get_subject = function() return "Test" end,
  get_rawbody = function() return "" end,
  get_newlines_type = function() return "crlf" end,
  set_message = function() return true end,
  set_milter_reply = function() return true end,
  set_pre_result = function(self, action) self.result = action end,
}
assert(mime.preflight(task) == false, "legacy 50 MiB default must reject 100 MiB")
assert(mime.preflight(task, policy) == true, "explicit 100 MiB must be accepted")
task.get_size = function() return 100 * MIB + 1 end
local eligible, reason = mime.preflight(task, policy)
assert(not eligible and reason == "message exceeds MIME rewrite limit")
assert(mime.diagnostic_code(reason) == "MIME_MESSAGE_SIZE_EXCEEDED")
task.get_size = function() return 100 * MIB end
for _, bad in ipairs({
  {input_bytes = 101 * MIB, output_bytes = 120 * MIB},
  {input_bytes = 100 * MIB, output_bytes = 99 * MIB},
  {input_bytes = 100 * MIB, output_bytes = 126 * MIB},
  {input_bytes = 100 * MIB + 0.1, output_bytes = 120 * MIB},
  {input_bytes = 0, output_bytes = 120 * MIB},
}) do
  local allowed, issue = mime.preflight(task, bad)
  assert(not allowed and issue == "invalid configured MIME limits")
end

local function synthetic_text(length)
  local obj = newproxy(true)
  local meta = getmetatable(obj)
  meta.__tostring = function() error("attempted full-body tostring") end
  meta.__index = {
    len = function() return length end,
    sub = function(_, start, stop)
      local span = stop - start + 1
      assert(span >= 0 and span <= 256 * 1024, "large userdata slice")
      local value = newproxy(true)
      local vmt = getmetatable(value)
      vmt.__tostring = function() return string.rep("Z", span) end
      vmt.__index = {len = function() return span end}
      return value
    end,
  }
  return obj
end
local digest = string.rep("a", 64)
local asset = {
  filename = digest .. ".png",
  content_id = "osw-" .. digest .. "@assets.opensigweave.invalid",
  content_type = "image/png", base64 = "iVBORw0KGgp0ZXN0",
}
local cid_task = {
  get_newlines_type = function() return "crlf" end,
  get_parts = function() return {} end,
}
local headers = "From: sender@example.invalid\r\n"
  .. "MIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n"
local large_body = synthetic_text(99 * MIB)
local original = {headers, large_body}
local reject, reject_reason = cid.wrap_chunks(cid_task, original, {asset})
assert(not reject and reject_reason == "outgoing message exceeds MIME limit",
  "default CID 50-MiB limit must remain intact")
local wrapped, mime_type = cid.wrap_chunks(cid_task, original, {asset}, policy)
assert(wrapped and mime_type:find("multipart/related", 1, true),
  "configured 100/120 MiB CID must preserve virtual attachment")
local forwarded = false
for _, piece in ipairs(wrapped) do
  if piece == large_body then forwarded = true end
end
assert(forwarded, "virtual attachment must be forwarded by identity")
local total = 0
for _, piece in ipairs(wrapped) do
  total = total + (type(piece) == "string" and #piece or piece:len())
end
assert(total > 99 * MIB and total <= policy.output_bytes)
local high = synthetic_text(125 * MIB + 1)
local rejected, detail = cid.wrap_chunks(cid_task, {headers, high}, {asset}, policy)
assert(not rejected and detail == "outgoing message exceeds MIME limit",
  "CID must reject above policy before materializing huge userdata")
local invalid, invalid_reason = cid.wrap_chunks(cid_task, original, {asset},
  {input_bytes = 100 * MIB, output_bytes = 126 * MIB})
assert(not invalid and invalid_reason == "invalid configured MIME limits")

local configured = {}
rspamd_config = {
  get_all_opt = function() return configured end,
  register_symbol = function(_, data) _G.adapter_callback = data.callback end,
}
local function load(opts)
  configured = {
    api_url = "https://signature.example.invalid/api/v1/engine/signatures/",
    engine_api_key = string.rep("K", 40), failure_policy = "enabled",
    max_message_size_mib = opts.input, max_output_size_mib = opts.output,
  }
  _G.adapter_callback = nil
  dofile("adapters/mailcow/rspamd/opensigweave.lua")
  return _G.adapter_callback
end
for _, entry in ipairs({
  {input = 101, output = 120}, {input = 100, output = 126},
  {input = 100, output = 99}, {input = 0, output = 120},
  {input = -1, output = 120}, {input = 50.5, output = 120},
  {input = "1e2", output = 120}, {input = "NaN", output = 120},
}) do
  assert(not load(entry), "invalid configuration must not register injector")
end
assert(type(load({input = 100, output = 120})) == "function")
assert(_G.adapter_callback(task) == true and _G.requests == 1,
  "100-MiB authenticated mail must reach Engine after preflight")
task.get_size = function() return 100 * MIB + 1 end
assert(_G.adapter_callback(task) == false and _G.requests == 1,
  "100 MiB + 1 byte must stop before any Engine request")
assert(task.result == "soft reject", "enabled policy must fail closed")
task.get_size = function() return 100 * MIB end
assert(type(load({})) == "function", "default options must remain accepted")
assert(_G.adapter_callback(task) == false and _G.requests == 1,
  "default 50 MiB must stop 100-MiB input before HTTP")
io.stderr:write("OpenSigWeave configurable 50/100/125 MiB limit tests passed\n")
