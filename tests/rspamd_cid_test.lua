-- Verify CID images wrap an existing MIME tree without changing its leaves.
package.path = 'adapters/mailcow/rspamd/?.lua;' .. package.path
package.preload['rspamd_util'] = function()
  return {random_hex=function() return '0011223344556677' end}
end
local cid = require('opensigweave_cid')
local task = {
  get_newlines_type=function() return 'crlf' end,
  get_parts=function() return {{}, {}, {}} end,
}
local original =
  'From: alice@example.org\r\nTo: bob@example.org\r\n' ..
  'Subject: nested CID\r\nMIME-Version: 1.0\r\nX-Trace: intact\r\n' ..
  'Content-Type: multipart/alternative; boundary="alt"\r\n\r\n' ..
  '--alt\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n' ..
  '--alt\r\nContent-Type: text/html; charset=utf-8\r\n\r\n' ..
  '<p>Hello <img src="cid:osw-' .. string.rep('a',64) ..
  '@assets.opensigweave.invalid"></p>\r\n--alt--\r\n'
local asset = {
  filename=string.rep('a',64)..'.png',
  content_id='osw-'..string.rep('a',64)..'@assets.opensigweave.invalid',
  content_type='image/png',
  base64='iVBORw0KGgp0ZXN0',
}
local result, kind = cid.wrap(task,original,{asset})
assert(result, kind)
assert(kind:find('multipart/related',1,true))
assert(kind:find('type="multipart/alternative"',1,true), 'related root must name original alternative')
assert(result:find('Content-Type: multipart/related; type="multipart/alternative"',1,true))
assert(kind:find('type="multipart/alternative"',1,true), 'root media type is mandatory')
assert(result:find('X-Trace: intact',1,true))
assert(result:find('--alt--\r\n',1,true))
assert(result:find('Content-Disposition: inline',1,true))
local f=assert(io.open(assert(arg[1]),'wb'))
f:write(result)
f:close()
-- Rspamd's MIME rewrite returns a mixed array of strings and rspamd_text
-- userdata. The old table.concat(message) crashes on this input.
-- newproxy supplies genuine Lua 5.1 userdata with the same __tostring behavior.
local function fake_rspamd_text(bytes)
  local value = newproxy(true)
  getmetatable(value).__tostring = function() return bytes end
  return value
end
local split_at = assert(original:find('\r\n\r\n', 1, true))
local mixed = {
  original:sub(1, split_at - 1),
  fake_rspamd_text('\r\n\r\n'),
  fake_rspamd_text(original:sub(split_at + 4)),
}
local realistic_result, realistic_type = cid.wrap(task, mixed, {asset})
assert(realistic_result == result and realistic_type == kind,
  'CID wrapper must accept mixed string/rspamd_text MIME chunks without altering bytes')
local invalid_chunk, invalid_reason = cid.wrap(task, {original, {}}, {asset})
assert(invalid_chunk == nil and invalid_reason == 'invalid outgoing MIME chunk',
  'unknown MIME chunk types must fail safely, never stringify a table')
local invalid_boolean, invalid_boolean_reason = cid.wrap(task, {original, true}, {asset})
assert(invalid_boolean == nil and invalid_boolean_reason == 'invalid outgoing MIME chunk')
local too_large, too_large_reason = cid.wrap(task,
  {fake_rspamd_text(string.rep('x', 50 * 1024 * 1024 + 1))}, {asset})
assert(not too_large and too_large_reason == 'outgoing message exceeds MIME limit')
local duplicate, reason=cid.wrap(task,original,{asset,asset})
assert(not duplicate and reason=='duplicate content ID')
local bad = {filename='../bad',content_id=asset.content_id,content_type='image/png',base64='AAAA'}
assert(not cid.wrap(task,original,{bad}), 'unsafe file reference should not be accepted')
local wrong_cid = {
  filename=asset.filename, content_id='osw-'..string.rep('b',64)..'@assets.opensigweave.invalid',
  content_type='image/png', base64=asset.base64,
}
assert(not cid.wrap(task,original,{wrong_cid}), 'content ID must match filename digest')
local wrong_type = {
  filename=asset.filename, content_id=asset.content_id,
  content_type='image/jpeg', base64=asset.base64,
}
assert(not cid.wrap(task,original,{wrong_type}), 'media type must match file extension')
local collision_task = {
  get_newlines_type=function() return 'crlf' end,
  get_parts=function() return {{
    get_headers=function() return {{name='Content-ID',value='<'..asset.content_id..'>'}} end
  }} end,
}
-- Simulate actual Rspamd MIME parts: get_headers() yields opaque
-- rspamd_text, while get_header_raw() exposes a specific field.
local rspamd_task = {
  get_newlines_type=function() return 'crlf' end,
  get_parts=function() return {{
    get_headers=function() error('must not parse opaque Rspamd header buffer') end,
    get_header_raw=function(_, name)
      assert(name == 'Content-ID')
      return nil
    end,
    get_header_count=function(_, name)
      assert(name == 'Content-ID')
      return 0
    end,
  }} end,
}
local realistic, realistic_type = cid.wrap(rspamd_task, original, {asset})
assert(realistic and realistic_type, realistic_type)
local realistic_collision_task = {
  get_newlines_type=function() return 'crlf' end,
  get_parts=function() return {{
    get_header_raw=function() return '<'..asset.content_id..'>' end,
    get_header_count=function() return 1 end,
  }} end,
}
local collision_real, collision_real_reason = cid.wrap(realistic_collision_task, original, {asset})
assert(not collision_real and collision_real_reason == 'existing content ID collision')
local collision, collision_reason=cid.wrap(collision_task,original,{asset})
assert(not collision and collision_reason=='existing content ID collision')

local function write_fixture(path, content)
  local file=assert(io.open(path,'wb'))
  file:write(content)
  file:close()
end

-- HTML-only messages must remain readable with a CID sibling.
local html_only = table.concat({
  'From: alice@example.org',
  'To: bob@example.org',
  'Subject: html-only',
  'MIME-Version: 1.0',
  'Content-Type: text/html; charset=utf-8',
  'Content-Transfer-Encoding: 8bit',
  '',
  '<p>Hello <img src="cid:'..asset.content_id..'"></p>',
  '',
}, '\r\n')
local html_result, html_type = cid.wrap(task, html_only, {asset})
assert(html_result, html_type)
assert(html_type:find('type="text/html"',1,true), 'related root must name original HTML')
assert(html_type:find('type="text/html"',1,true), 'HTML-only root type must match')
write_fixture(arg[1]..'.html', html_result)

-- Keep pre-existing inline images and unrelated binary attachments intact,
-- even when the root is a nested multipart/mixed/related structure.
local mixed_original = table.concat({
  'From: alice@example.org',
  'To: bob@example.org',
  'Subject: mixed and related',
  'MIME-Version: 1.0',
  'Content-Type: multipart/mixed; boundary="mixed"',
  '',
  '--mixed',
  'Content-Type: multipart/related; boundary="original-related"',
  '',
  '--original-related',
  'Content-Type: text/html; charset=utf-8',
  '',
  '<p>Existing <img src="cid:brand@example.org"> new <img src="cid:'..asset.content_id..'"></p>',
  '--original-related',
  'Content-Type: image/png',
  'Content-Disposition: inline; filename="original.png"',
  'Content-ID: <brand@example.org>',
  'Content-Transfer-Encoding: base64',
  '',
  'b2xkLXBpY3R1cmU=',
  '--original-related--',
  '--mixed',
  'Content-Type: application/octet-stream',
  'Content-Disposition: attachment; filename="report.dat"',
  'Content-Transfer-Encoding: base64',
  '',
  'AAECAwQF',
  '--mixed--',
  '',
}, '\r\n')
local mixed_task = {
  get_newlines_type=function() return 'crlf' end,
  get_parts=function() return {{
    get_headers=function() return {{name='Content-ID', value='<brand@example.org>'}} end,
  }, {}, {}, {}} end,
}
-- >76 base64 characters exercise correct MIME line folding.
local long_asset = {
  filename=asset.filename, content_id=asset.content_id,
  content_type=asset.content_type,
  base64='iVBORw0KGgp0ZXN0'..string.rep('QUJD',40),
}
local mixed_result, mixed_type = cid.wrap(mixed_task, mixed_original, {long_asset})
assert(mixed_result, mixed_type)
assert(mixed_type:find('type="multipart/mixed"',1,true), 'related root must name original mixed tree')
assert(mixed_type:find('type="multipart/mixed"',1,true), 'mixed root type must match')
write_fixture(arg[1]..'.mixed', mixed_result)

-- Native Rspamd 4.2.3 task:set_message(table) accepts both strings and
-- rspamd_text. The production CID wrapper must preserve unchanged userdata,
-- never call tostring() on a multi-megabyte attachment, and support MIME
-- header terminators split across arbitrary chunk boundaries.
do
  local original_chunks, original_type = cid.wrap_chunks(task, original, {asset})
  assert(original_chunks and original_type == kind)
  assert(table.concat(original_chunks) == result,
    'new chunk writer must be wire-byte identical to the legacy writer')

  local function fake_view(source, first, last)
    first, last = first or 1, last or #source
    local value = newproxy(true)
    local mt = getmetatable(value)
    local length = last - first + 1
    mt.__len = function() return length end
    mt.__tostring = function()
      assert(length <= 256 * 1024, 'full userdata attachment materialized in Lua')
      return source:sub(first, last)
    end
    mt.__index = {
      len = function() return length end,
      sub = function(_, a, b)
        a = a or 1
        b = b or length
        assert(a >= 1 and b <= length and a <= b)
        return fake_view(source, first + a - 1, first + b - 1)
      end,
    }
    return value
  end
  local delimiter = assert(original:find('\r\n\r\n', 1, true))
  local head = original:sub(1, delimiter - 1)
  local existing_body = original:sub(delimiter + 4)
  local preserved = fake_view(existing_body)
  local inputs = {
    head:sub(1, 13), head:sub(14),
    fake_view('\r'), fake_view('\n\r'), fake_view('\n'), preserved,
  }
  local chunks, ctype = cid.wrap_chunks(task, inputs, {asset})
  assert(chunks and ctype == kind, ctype)
  local found_original = false
  local assembled = {}
  for _, piece in ipairs(chunks) do
    if piece == preserved then found_original = true end
    assembled[#assembled + 1] = tostring(piece)
  end
  assert(found_original, 'original MIME payload userdata must be forwarded by identity')
  assert(table.concat(assembled) == result,
    'fragmented header CRLFCRLF and userdata body must preserve exact MIME bytes')

  local large_body = fake_view(string.rep('Z', 5 * 1024 * 1024) .. '\r\n')
  local large_out, large_ct = cid.wrap_chunks(task,
    {head, '\r\n', '\r\n', large_body}, {asset})
  assert(large_out and large_ct == kind, large_ct)
  local retained = false
  for _, piece in ipairs(large_out) do
    if piece == large_body then retained = true end
  end
  assert(retained, '5 MiB userdata must be reused, not stringified')
  local typed_size = 0
  for _, piece in ipairs(large_out) do
    if type(piece) == 'string' then
      typed_size = typed_size + #piece
    else
      typed_size = typed_size + piece:len()
    end
  end
  assert(typed_size > 5 * 1024 * 1024)

  local invalid, bad_reason = cid.wrap_chunks(task, {head, '\r\n\r\n', newproxy(false)}, {asset})
  assert(not invalid and bad_reason == 'invalid outgoing MIME chunk',
    'opaque non-rspamd userdata must fail closed')
  local invalid_gap, gap_reason = cid.wrap_chunks(task,
    {[1]=head, [3]=existing_body}, {asset})
  assert(not invalid_gap and gap_reason == 'invalid outgoing MIME chunk',
    'sparse chunk arrays must not silently truncate')
  local oversized_header, header_reason = cid.wrap_chunks(task,
    {'X-Test: ' .. string.rep('Z', 256 * 1024) .. '\r\n\r\n' .. existing_body}, {asset})
  assert(not oversized_header and header_reason == 'outgoing MIME headers exceed limit',
    'bounded scan must reject oversize headers without converting attachments')
  local overflow, overflow_reason = cid.wrap_chunks(task,
    {head, '\r\n\r\n', fake_view(string.rep('A', 50 * 1024 * 1024 + 1))}, {asset})
  assert(not overflow and overflow_reason == 'outgoing message exceeds MIME limit',
    'oversized opaque chunks must be rejected before attempting to stringify')
end
