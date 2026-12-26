-- Exercise MIME structure against the real Python email parser in CI.
package.path = 'adapters/mailcow/rspamd/?.lua;' .. package.path
package.preload['rspamd_util'] = function()
  return {
    encode_qp=function(input)
      -- Small deterministic fixture encoder; production uses Rspamd's encoder.
      return (tostring(input):gsub('[^%w%p \r\n]', function(c)
        return string.format('=%02X', c:byte())
      end):gsub('=', '=3D'))
    end
  }
end
-- Override the fixture encoder with a standards-compliant byte encoder.
package.loaded['rspamd_util'] = {
  encode_qp=function(input)
    return (tostring(input):gsub('[^\r\n]', function(c)
      local byte = c:byte()
      if (byte >= 33 and byte <= 60) or (byte >= 62 and byte <= 126) then return c end
      return string.format('=%02X', byte)
    end))
  end
}
local mime = require('opensigweave_mime')
local function headers(raw)
  local out = {}
  local current
  for line in (raw .. '\n'):gmatch('(.-)\n') do
    line = line:gsub('\r$', '')
    if line == '' then break end
    if line:match('^[ \t]') and current then
      current.raw = current.raw .. '\r\n' .. line
    else
      local name, value = line:match('^([^:]+):%s*(.*)$')
      assert(name)
      current = {name=name, value=value, raw=line}
      out[#out+1] = current
    end
  end
  return out
end
local function part(major, minor, boundary, enclosed, raw_headers, raw, decoded, attachment)
  local o = {}
  function o:get_type() return major, minor end
  function o:get_boundary() return boundary end
  function o:get_enclosing_boundary() return enclosed end
  function o:get_raw_headers() return raw_headers or '' end
  function o:get_headers() return headers(raw_headers or '') end
  function o:get_raw_content() return raw or '' end
  function o:is_multipart() return major == 'multipart' end
  function o:is_message() return major == 'message' end
  function o:is_attachment() return attachment or false end
  function o:is_text() return major == 'text' end
  function o:get_text()
    if decoded == false then return nil end
    return {get_content=function() return decoded or raw end}
  end
  return o
end
local root = part('multipart','mixed','outer',nil)
local alternative1 = part('multipart','alternative','a1','outer','Content-Type: multipart/alternative; boundary="a1"\r\n')
local plain1 = part('text','plain','a1',nil,'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n','SGFsbG8gV2VsdCE=','Hallo München 🌍')
local related = part('multipart','related','rel','a1','Content-Type: multipart/related; boundary="rel"\r\n')
local html1 = part('text','html','rel',nil,'Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nContent-ID: <html-part>\r\nX-Body-Trace: 123\r\n','<b>bad raw</b>','<html><body>Grüße <img src="cid:logo1"></body></html>')
local inline = part('image','png','rel',nil,'Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <logo1>\r\nContent-Disposition: inline; filename="logo.png"\r\n','AAEC/w==',nil,false)
local alternative2 = part('multipart','alternative','a2','outer','Content-Type: multipart/alternative; boundary="a2"\r\n')
local plain2 = part('text','plain','a2',nil,'Content-Type: text/plain; charset=utf-8\r\n','New response\r\nOn Wednesday wrote:\r\n> Original',nil,false)
local html2 = part('text','html','a2',nil,'Content-Type: text/html; charset=utf-8\r\n','<html><body>New response<div class="gmail_quote">Original</div></body></html>',nil,false)
local attachment = part('application','octet-stream','outer',nil,'Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename="document.bin"\r\nX-File-Trace: intact\r\n','AQIDBA==',nil,true)
-- SOGo invitation fixture: iCalendar payload is not a signature text target.
local ics = 'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:opensigweave@example.test\r\nSUMMARY:Calendar invite\r\nEND:VEVENT\r\nEND:VCALENDAR'
local calendar = part('text','calendar','outer',nil,
  'Content-Type: text/calendar; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n',
  ics,nil,false)
local all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}
local h = 'From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: Long header\r\n\t' .. string.rep('X', 1500) .. '\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="outer"\r\nX-Trace: value\r\n'
local task = {}
function task:get_parts() return all end
function task:get_size() return 4096 end
function task:get_raw_headers() return h end
function task:get_rawbody() return 'This is a MIME preamble.\r\n--outer\r\nSome parts\r\n--outer--\r\nAnd an epilogue.\r\n' end
function task:get_newlines_type() return 'crlf' end
local chunks, count = mime.rewrite(task, function(s, is_html)
  if s:find('On Wednesday wrote:',1,true) then
    return s:gsub('On Wednesday wrote:', 'OSW_INSERT\r\nOn Wednesday wrote:', 1)
  elseif s:find('gmail_quote',1,true) then
    return s:gsub('<div class="gmail_quote">', '<p>OSW_INSERT</p><div class="gmail_quote">', 1)
  end
  return s .. (is_html and '<p>OSW_INSERT</p>' or '\r\nOSW_INSERT')
end)
assert(chunks, count)
assert(count == 4, 'four text alternatives must be edited')
local output = table.concat(chunks)
assert(output:find('X-Trace: value',1,true), 'top-level header lost')
assert(output:find('This is a MIME preamble.',1,true), 'MIME preamble lost')
assert(output:find('And an epilogue.',1,true), 'MIME epilogue lost')
assert(output:find('X-Body-Trace: 123',1,true), 'nested header lost')
assert(output:find('X-File-Trace: intact',1,true), 'attachment header lost')
assert(output:find('AAEC/w==\r\n--rel--',1,true), 'inline image/boundary separator broken')
assert(output:find('AQIDBA==\r\n--outer\r\n',1,true), 'attachment/calendar boundary broken')
assert(output:find(ics,1,true), 'iCalendar invitation payload must remain byte-identical')
assert(not ics:find('OSW_INSERT',1,true), 'calendar data must not receive text signature')
assert(output:find('--rel--\r\n--a1--\r\n--outer\r\n',1,true), 'nested sibling boundaries malformed')
local outpath = assert(arg[1], 'output file path required')
local f = assert(io.open(outpath, 'wb'))
f:write(output)
f:close()


-- RFC 5322 permits printable ASCII ftext beyond the former restrictive
-- field-name whitelist. Reproduce the exact previous FIELD_INVALID failure
-- on otherwise valid MIME, while preserving folded extension headers.
local ftext_headers = 'X-Trace/ID: alpha\r\nX-Trace?Valid: beta\r\n'
  .. 'X-Long-' .. string.rep('A', 84) .. ': value\r\n'
  .. 'Content-Type: text/plain; charset=utf-8\r\n'
  .. 'X-Folded: first\r\n\tsecond\r\n'
local ftext_leaf = part('text','plain','outer',nil,ftext_headers,
  'New SOGo message', 'New SOGo message')
all = {root, ftext_leaf}
local ftext_chunks, ftext_count = mime.rewrite(task, function(value)
  return value .. ' [SIGNATURE]'
end)
assert(ftext_chunks and ftext_count == 1,
  'valid RFC 5322 ftext header names must not trigger FIELD_INVALID')
local ftext_result = table.concat(ftext_chunks)
assert(ftext_result:find('X-Trace/ID: alpha',1,true), 'slash field name lost')
assert(ftext_result:find('X-Trace?Valid: beta',1,true), 'question mark field name lost')
assert(ftext_result:find('X-Folded: first\r\n\tsecond',1,true),
  'folded extension header must be byte-identical')

-- SOGo-like nested alternative/related MIME with an existing CID image and
-- three binary attachment classes. The quote insertion point is supplied
-- by the signature placement layer, and the MIME serializer must preserve
-- quoted history and all unedited parts.
local sogo_related = part('multipart','related','sogo-rel','outer',
  'Content-Type: multipart/related; boundary="sogo-rel"\r\n')
local sogo_alt = part('multipart','alternative','sogo-alt','sogo-rel',
  'Content-Type: multipart/alternative; boundary="sogo-alt"\r\n')
local quote_line = '-------- Original-Nachricht --------'
local sogo_plain = part('text','plain','sogo-alt',nil,
  'Content-Type: text/plain; charset=utf-8\r\nX-Trace/ID: A\r\n',
  'new\r\n' .. quote_line .. '\r\nold history\r\nold signature',
  'new\r\n' .. quote_line .. '\r\nold history\r\nold signature')
local sogo_html = part('text','html','sogo-alt',nil,
  'Content-Type: text/html; charset=utf-8\r\nX-Trace?Valid: yes\r\n',
  '<html><body>new<br>' .. quote_line .. '<br>old history<img src="cid:sogo-logo"></body></html>',
  '<html><body>new<br>' .. quote_line .. '<br>old history<img src="cid:sogo-logo"></body></html>')
local sogo_jpeg = part('image','jpeg','sogo-rel',nil,
  'Content-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n'
    .. 'Content-ID: <sogo-logo>\r\nContent-Disposition: inline; filename="old.jpg"\r\n',
  '/9j/4AAQSkZJRgAB/9k=',nil,false)
local sogo_pdf = part('application','pdf','outer',nil,
  'Content-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n'
    .. 'Content-Disposition: attachment;\r\n filename="report.pdf"\r\n',
  'JVBERi0xLjQKJSVFT0YK',nil,true)
local sogo_zip = part('application','zip','outer',nil,
  'Content-Type: application/zip\r\nContent-Transfer-Encoding: base64\r\n'
    .. 'Content-Disposition: attachment; filename="bundle.zip"\r\n',
  'UEsDBAAAAAAAAAAA',nil,true)
all = {root,sogo_related,sogo_alt,sogo_plain,sogo_html,sogo_jpeg,sogo_pdf,sogo_zip}
local sogo_chunks, sogo_count = mime.rewrite(task, function(value, is_html)
  local pos = assert(value:find(quote_line,1,true))
  local insertion = is_html and '<div>NEW SIGNATURE</div>' or 'NEW SIGNATURE\r\n'
  return value:sub(1,pos-1) .. insertion .. value:sub(pos)
end)
assert(sogo_chunks and sogo_count == 2, 'SOGo alternatives must both be signed')
local sogo_data = table.concat(sogo_chunks)
assert(sogo_data:find('Content-ID: <sogo-logo>',1,true), 'original CID lost')
assert(sogo_data:find('filename="report.pdf"',1,true), 'folded PDF name lost')
local sogo_file = assert(io.open(arg[1] .. '.sogo.eml','wb'))
sogo_file:write(sogo_data)
sogo_file:close()
all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}

-- Preserve existing image/attachment MIME leaves verbatim; reject raw header
-- framing defects, including the lone "--" observed in the real SOGo EML.
local tampered = part('image','png','outer',nil,
  '--\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n',
  'AAEC/w==',nil,false)
all = {root, alternative1, plain1, tampered, attachment}
local invalid_chunks, invalid_reason = mime.rewrite(task, function(s) return s .. 'UNSAFE' end)
assert(invalid_chunks == nil and invalid_reason == 'malformed MIME part header field',
  'MIME header delimiter contamination must reject entire rewrite before mutation')
all = {root, alternative1, plain1, attachment}
local original_headers = attachment:get_raw_headers()
local intact_chunks, intact_count = mime.rewrite(task, function(s) return s .. 'SIGN' end)
assert(intact_chunks and intact_count == 1, 'valid image/attachment MIME should remain editable')
local intact_message = table.concat(intact_chunks)
assert(intact_message:find(original_headers, 1, true),
  'unaltered attachment headers must be preserved verbatim')
all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}

-- Runtime-compatible MIME defaults: Rspamd 4.2.3 infers text/plain when
-- an ordinary leaf has no explicit Content-Type (RFC 2045 section 5.2).
-- These synthetic output messages are also re-parsed by Python strictly.
local function output_fixture(path, parts, expected_count)
  all = parts
  local output_chunks, output_count = mime.rewrite(task, function(value)
    return value .. ' [NEW SIGNATURE]'
  end)
  assert(output_chunks and output_count == expected_count,
    'valid implicit MIME text/plain leaf must be editable')
  local bytes = table.concat(output_chunks)
  local file = assert(io.open(path, 'wb'))
  file:write(bytes)
  file:close()
  return bytes
end
local implicit_plain = part('text','plain','outer',nil,'','Original body','Original body')
output_fixture(arg[1] .. '.implicit.eml', {root,implicit_plain}, 1)
local omitted_type_with_disposition = part('text','plain','outer',nil,
  'Content-Disposition: inline\r\nX-Safe-Test: kept\r\n',
  'Second body','Second body')
local default_message = output_fixture(arg[1] .. '.implicit-headers.eml',
  {root,omitted_type_with_disposition}, 1)
assert(default_message:find('X-Safe-Test: kept',1,true),
  'legal non-Content-Type header must survive text rewrite')

-- Production exposes get_raw_headers() as rspamd_text userdata; the same
-- conversion is exercised with a Lua 5.1 userdata __tostring metamethod.
local raw_text = newproxy(true)
getmetatable(raw_text).__tostring = function()
  return 'Content-Type: text/plain\r\n'
end
local userdata_part = part('text','plain','outer',nil,
  'Content-Type: text/plain\r\n', 'Body', 'Body')
function userdata_part:get_raw_headers() return raw_text end
all = {root, userdata_part}
local userdata_chunks, userdata_count = mime.rewrite(task, function(value)
  return value .. ' VERIFIED'
end)
assert(userdata_chunks and userdata_count == 1,
  'rspamd_text-shaped MIME raw headers must be accepted')

-- Verify rejection classes are emitted as FIXED diagnostic codes only.
local function expect_rewrite_error(leaf, code)
  all = {root, leaf}
  local chunks, reason = mime.rewrite(task, function(value) return value .. ' CHANGED' end)
  assert(chunks == nil, 'unsafe MIME leaf must be rejected')
  assert(mime.diagnostic_code(reason) == code,
    'wrong bounded diagnostic code for ' .. code .. ': '
    .. tostring(mime.diagnostic_code(reason)))
end
expect_rewrite_error(part('image','png','outer',nil,
  'Content-Disposition: inline\r\n', 'AAEC/w=='), 'MIME_PART_CONTENT_TYPE_REQUIRED')
expect_rewrite_error(part('text','plain','outer',nil,
  'Content-Disposition: inline\r\n--\r\n', 'text'),
  'MIME_PART_HEADER_FIELD_INVALID')
expect_rewrite_error(part('text','plain','outer',nil,
  ' orphan fold\r\nContent-Type: text/plain\r\n', 'text'),
  'MIME_PART_HEADER_ORPHAN_FOLD')
expect_rewrite_error(part('text','plain','outer',nil,
  'Content-Type: text/plain\r\nContent-Type: text/html\r\n', 'text'),
  'MIME_PART_CONTENT_TYPE_DUPLICATE')
expect_rewrite_error(part('text','plain','outer',nil,
  'Content-Type: text/plain\r\nX-Test: hello\r\n\r\nX-Injected: unsafe\r\n', 'text'),
  'MIME_PART_HEADER_BLANK_LINE')
expect_rewrite_error(part('text','plain','outer',nil,
  'Content-Type: text/plain\rX-Test: hello\r\n', 'text'),
  'MIME_PART_HEADER_NEWLINE_INVALID')
expect_rewrite_error(part('text','plain','outer',nil,
  'Content-Type: text/plain\r\nX-\0Test: corrupt\r\n', 'text'),
  'MIME_PART_RAW_HEADERS_INVALID')
local bad_type = part('text','plain','outer',nil,'Content-Type: text/plain\r\n', 'text')
function bad_type:get_raw_headers() return {} end
expect_rewrite_error(bad_type, 'MIME_PART_RAW_HEADERS_TYPE_INVALID')
local missing_raw = part('text','plain','outer',nil,'Content-Type: text/plain\r\n', 'text')
function missing_raw:get_raw_headers() return nil end
expect_rewrite_error(missing_raw, 'MIME_PART_RAW_HEADERS_MISSING')
local missing_accessor = part('text','plain','outer',nil,'Content-Type: text/plain\r\n', 'text')
missing_accessor.get_raw_headers = false
expect_rewrite_error(missing_accessor, 'MIME_PART_HEADER_ACCESSOR_MISSING')
expect_rewrite_error(part('text','plain','unexpected-parent',nil,
  'Content-Type: text/plain\r\n','text'),
  'MIME_BOUNDARY_TREE_INCONSISTENT')
-- Keep the multipart/alternative parent for a1: testing a missing parent
-- would exercise the boundary guard instead of the text-transform guard.
all = {root, alternative1, plain1}
local fail_transform_chunks, fail_transform_reason = mime.rewrite(task, function()
  return nil
end)
assert(fail_transform_chunks == nil and
  mime.diagnostic_code(fail_transform_reason) == 'MIME_TEXT_TRANSFORM_FAILED',
  'transform failure diagnostics mismatch: reason=' .. tostring(fail_transform_reason)
  .. ' code=' .. mime.diagnostic_code(fail_transform_reason))
local util = package.loaded['rspamd_util']
local saved_encoder = util.encode_qp
util.encode_qp = function() return nil end
local fail_qp_chunks, fail_qp_reason = mime.rewrite(task, function(value)
  return value .. ' MODIFIED'
end)
util.encode_qp = saved_encoder
assert(fail_qp_chunks == nil and
  mime.diagnostic_code(fail_qp_reason) == 'MIME_QP_ENCODING_FAILED',
  'QP failure diagnostics mismatch: reason=' .. tostring(fail_qp_reason)
  .. ' code=' .. mime.diagnostic_code(fail_qp_reason))
local unchanged_chunks, unchanged_reason = mime.rewrite(task, function(value)
  return value
end)
assert(unchanged_chunks == nil and unchanged_reason == 'no editable text was changed'
  and mime.diagnostic_code(unchanged_reason) == 'MIME_NO_EDITABLE_TEXT_CHANGED')

-- Validate every defined mapping and the unknown-error fail-safe, without
-- ever allowing user-provided raw messages or exceptions into logging.
local valid_codes = {
  {'missing MIME part raw header accessor','MIME_PART_HEADER_ACCESSOR_MISSING'},
  {'missing MIME part raw headers','MIME_PART_RAW_HEADERS_MISSING'},
  {'invalid MIME part raw header type','MIME_PART_RAW_HEADERS_TYPE_INVALID'},
  {'invalid MIME part raw header size or NUL','MIME_PART_RAW_HEADERS_INVALID'},
  {'malformed MIME part header newline','MIME_PART_HEADER_NEWLINE_INVALID'},
  {'empty line inside MIME part headers','MIME_PART_HEADER_BLANK_LINE'},
  {'orphan MIME continuation','MIME_PART_HEADER_ORPHAN_FOLD'},
  {'malformed MIME part header field','MIME_PART_HEADER_FIELD_INVALID'},
  {'duplicate MIME part Content-Type','MIME_PART_CONTENT_TYPE_DUPLICATE'},
  {'missing MIME part Content-Type','MIME_PART_CONTENT_TYPE_REQUIRED'},
  {'expected a multipart MIME root','MIME_ROOT_UNSUPPORTED'},
  {'too many MIME parts','MIME_PARTS_LIMIT_EXCEEDED'},
  {'message exceeds MIME rewrite limit','MIME_MESSAGE_SIZE_EXCEEDED'},
  {'invalid configured MIME limits','MIME_LIMIT_CONFIG_INVALID'},
  {'decoded MIME text exceeds limit','MIME_DECODED_TEXT_SIZE_EXCEEDED'},
  {'encoded MIME text exceeds limit','MIME_ENCODED_TEXT_SIZE_EXCEEDED'},
  {'rewritten MIME output exceeds limit','MIME_OUTPUT_SIZE_EXCEEDED'},
  {'signed, encrypted or embedded message','MIME_PROTECTED_MESSAGE'},
  {'multipart container without safe parsed boundary','MIME_BOUNDARY_INVALID'},
  {'missing message headers','MIME_MESSAGE_HEADERS_MISSING'},
  {'missing original multipart body','MIME_MESSAGE_BODY_MISSING'},
  {'invalid original multipart body','MIME_MESSAGE_BODY_INVALID'},
  {'top-level MIME delimiters not found','MIME_ROOT_DELIMITERS_MISSING'},
  {'inconsistent multipart parent boundary','MIME_PARENT_BOUNDARY_INCONSISTENT'},
  {'inconsistent MIME boundary tree','MIME_BOUNDARY_TREE_INCONSISTENT'},
  {'text part cannot be decoded safely','MIME_TEXT_DECODE_FAILED'},
  {'text transform failed','MIME_TEXT_TRANSFORM_FAILED'},
  {'quoted-printable encoding failed','MIME_QP_ENCODING_FAILED'},
  {'no editable text was changed','MIME_NO_EDITABLE_TEXT_CHANGED'},
  {'MIME_REWRITE_EXCEPTION','MIME_REWRITE_EXCEPTION'}
}
local seen_codes = {}
for _, entry in ipairs(valid_codes) do
  local code = mime.diagnostic_code(entry[1])
  assert(code == entry[2], 'unmapped or mismapped internal reason')
  assert(not seen_codes[code], 'diagnostic code collision')
  seen_codes[code] = true
end
assert(mime.diagnostic_code('PRIVATE-EMAIL-CONTENT\nX-Secret: token')
  == 'MIME_REASON_UNKNOWN', 'untrusted reason must be redacted')
assert(mime.diagnostic_code(nil) == 'MIME_REASON_UNKNOWN')
all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}

-- Rspamd 4.2.3 lua_task_set_message accepts both Lua strings and
-- rspamd_text userdata in a chunks table. Verify unedited binary MIME data
-- is passed through as the exact original opaque object, never decoded,
-- re-encoded or interpreted as part of the authored signature.
assert((function()
  local bytes = '\000\001\002\255'
  -- Model the real 4.2.3 rspamd_text methods used by task:set_message.
  -- A tostring-only userdata cannot emulate native MIME suffix checking.
  local function fake_rspamd_text(contents)
    local value = newproxy(true)
    local meta = getmetatable(value)
    meta.__tostring = function() return contents end
    meta.__index = {
      len = function() return #contents end,
      sub = function(_, start, finish)
        return fake_rspamd_text(contents:sub(start, finish))
      end,
    }
    return value
  end
  local raw_image = fake_rspamd_text(bytes)
  local raw_part_headers = fake_rspamd_text(
    'Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <existing-image>\r\n')
  local img = part('image','png','outer',nil,
    'Content-Type: image/png\r\n', 'ignored',nil,false)
  function img:get_raw_content() return raw_image end
  function img:get_raw_headers() return raw_part_headers end
  all = {root, img, part('text','plain','outer',nil,
    'Content-Type: text/plain; charset=utf-8\r\n', 'New message','New message')}
  local chunks, changed = mime.rewrite(task, function(value)
    return value .. ' [SIGNATURE]'
  end)
  assert(chunks and changed == 1, 'mixed MIME with rspamd_text leaf must rewrite')
  local found_image, found_headers = 0, 0
  for _, chunk in ipairs(chunks) do
    if chunk == raw_image then found_image = found_image + 1 end
    if chunk == raw_part_headers then found_headers = found_headers + 1 end
  end
  assert(found_image == 1, 'binary rspamd_text must survive byte-for-byte')
  assert(found_headers == 1, 'unchanged raw image headers must remain opaque')
  assert(tostring(raw_image) == bytes)
  return true
end)())

-- Signed, encrypted and forwarded attached messages remain protected.
-- Negative cases must fail during preflight without selecting a signature.
assert((function()
  local protected = {
    {'multipart','signed'}, {'multipart','encrypted'},
    {'application','pkcs7-mime'}, {'application','x-pkcs7-mime'},
    {'application','pgp-encrypted'}, {'application','pgp-signature'},
    {'message','rfc822'},
  }
  for _, item in ipairs(protected) do
    all = {root, part(item[1], item[2], 'outer', nil,
      'Content-Type: ' .. item[1] .. '/' .. item[2] .. '\r\n', 'protected')}
    local pass, reason = mime.preflight(task)
    assert(pass == false and reason == 'signed, encrypted or embedded message',
      'protected MIME must fail preflight: ' .. item[1] .. '/' .. item[2])
    local chunks, unsafe_reason = mime.rewrite(task, function(value)
      return value .. ' UNSAFE'
    end)
    assert(chunks == nil and mime.diagnostic_code(unsafe_reason) == 'MIME_PROTECTED_MESSAGE',
      'protected MIME must not be rewritten')
  end
  return true
end)())
all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}
-- Message must be skipped atomically for protected/malformed/oversized structures.
local before = all
all = {root, part('multipart','signed','sig','outer'), plain1}
assert(mime.rewrite(task, function(s) return s .. 'DANGER' end) == nil)
all = {root, part('message','rfc822','outer',nil,'','','',false)}
assert(mime.rewrite(task, function(s) return s .. 'DANGER' end) == nil)
all = {root, part('multipart','related','bad\r\nboundary','outer')}
assert(mime.rewrite(task, function(s) return s .. 'DANGER' end) == nil)
all = {root, part('text','plain','outer',nil,'Content-Type: text/plain\r\n','',false)}
assert(mime.rewrite(task, function(s) return s .. 'DANGER' end) == nil)
all = before
function task:get_size() return 51*1024*1024 end
assert(mime.rewrite(task, function(s) return s .. 'DANGER' end) == nil)
function task:get_size() return 4096 end
local oversized = {root}
for i=1,257 do oversized[#oversized+1] = plain2 end
all = oversized
assert(mime.rewrite(task, function(s) return s .. 'DANGER' end) == nil)
io.stderr:write('Rspamd matrix fixture generated and fail-closed guards passed\n')


-- Diagnostic for actual Rspamd 4.2.3 API shapes: get_raw_headers() returns
-- rspamd_text, get_headers() a separately parsed Lua array. Parser tolerance
-- is not proof that the original bytes are a valid header block.
local function header_failure_fixture(raw, expected_subcode, expected_line)
  local fake = part('text','plain','outer',nil,'Content-Type: text/plain\r\n','SOGo body')
  local data = newproxy(true)
  getmetatable(data).__tostring = function() return raw end
  function fake:get_raw_headers() return data end
  function fake:get_headers()
    return {{name = 'Content-Type', value = 'text/plain', raw = 'Content-Type: text/plain'}}
  end
  all = {root, fake}
  local modified = false
  local chunks, reason, index, details = mime.rewrite(task, function(value)
    modified = true
    return value .. ' NEVER SIGN AN UNSAFE PART'
  end)
  assert(not chunks and not modified and index == 2, 'reject before MIME mutation')
  assert(mime.diagnostic_code(reason) == 'MIME_PART_HEADER_FIELD_INVALID')
  assert(details and details.subcode == expected_subcode and details.line == expected_line)
  assert(details.lines >= details.line and details.raw_bytes == #raw)
  assert(details.parsed_fields == 1, 'parsed headers are context only')
  if expected_subcode == 'MIME_FIELD_BOUNDARY_LIKE' then
    assert(details.bare_guard == 'RAW_PAIR_INVALID',
      'bare separator must record why unsafe header pairing was rejected')
  end
  if expected_subcode == 'MIME_FIELD_BOUNDARY_LIKE' then
    assert(details.prefix_kind == 'BARE' and details.prefix_bytes == 2,
      'structural failure requires sanitized bounded prefix metadata')
    assert(details.parent_bytes == 5 and details.prior_strip == 'NONE')
  end
  for key, value in pairs(details) do
    assert(type(value) == 'number'
        or (key == 'subcode' and value == expected_subcode)
        or (key == 'prefix_kind' and value == (expected_subcode == 'MIME_FIELD_BOUNDARY_LIKE' and 'BARE' or 'NONE'))
        or (key == 'prior_strip' and value == 'NONE')
        or (key == 'bare_guard'
            and (value == 'RAW_PAIR_INVALID' or value == 'NONE'))
        or (key == 'bare_raw_a' and (value == 'CT' or value == 'ABSENT'))
        or (key == 'bare_raw_b' and value == 'ABSENT')
        or (key == 'bare_parsed_a' and (value == 'CT' or value == 'ABSENT'))
        or (key == 'bare_parsed_b' and value == 'ABSENT')
        or (key == 'bare_framing' and (value == 'NORMAL' or value == 'UNKNOWN')),
      'raw MIME must never enter diagnostic metadata')
  end
end
header_failure_fixture('--\r\nContent-Type: text/plain\r\n',
  'MIME_FIELD_BOUNDARY_LIKE', 1)
header_failure_fixture('Content-Type: text/plain\r\nHeader-without-colon\r\n',
  'MIME_FIELD_COLON_MISSING', 2)
header_failure_fixture('Content-Type: text/plain\r\nX Bad: value\r\n',
  'MIME_FIELD_NAME_NON_FTEXT', 2)
header_failure_fixture('Content-Type: text/plain\r\n: value\r\n',
  'MIME_FIELD_NAME_EMPTY', 2)
header_failure_fixture('Content-Type: text/plain\r\n' .. string.rep('X', 999) .. ': value\r\n',
  'MIME_FIELD_NAME_TOO_LONG', 2)
-- Restore the full matrix fixture state for future tests.
all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}

-- Real Rspamd 4.2.3 / SOGo failure signature:
-- MIME_FIELD_BOUNDARY_LIKE at header line 1, two separately parsed fields.
-- Rewriter emits the structural delimiter; never serialize a duplicate
-- delimiter as part of the header block. Rspamd-text userdata is distinct
-- from get_headers()'s parsed table.
local prefixed_good = 'Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n'
local prefixed_text = part('text','plain','outer',nil,prefixed_good,
  'U29HbyByZXBseQ==', 'SOGo reply')
local prefixed_ud = newproxy(true)
getmetatable(prefixed_ud).__tostring = function()
  return '--outer\r\n' .. prefixed_good
end
function prefixed_text:get_raw_headers() return prefixed_ud end
function prefixed_text:get_headers() return headers(prefixed_good) end
local prefixed_inline_headers = 'Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n'
local prefixed_inline = part('image','png','outer',nil,prefixed_inline_headers,
  'AAEC/w==',nil,false)
function prefixed_inline:get_raw_headers() return '--outer\r\n' .. prefixed_inline_headers end
function prefixed_inline:get_headers() return headers(prefixed_inline_headers) end
all = {root, prefixed_text, prefixed_inline}
local prefix_out, prefix_changed = mime.rewrite(task, function(value)
  return value .. ' [SIGNATURE]'
end)
assert(prefix_out and prefix_changed == 1, 'exact enclosing delimiter must normalize safely')
local prefix_eml = table.concat(prefix_out)
assert(not prefix_eml:find('--outer\r\n--outer',1,true), 'duplicate structural boundary')
assert(prefix_eml:find('--outer\r\nContent-Type: text/plain',1,true))
assert(prefix_eml:find('--outer\r\nContent-Type: image/png',1,true))
assert(prefix_eml:find('AAEC/w==',1,true), 'raw binary image payload lost')
local prefix_file = assert(io.open(arg[1] .. '.boundary-prefix.eml','wb'))
prefix_file:write(prefix_eml)
prefix_file:close()

-- Exact parent delimiter in nested container must also be normalized.
local prefixed_container = part('multipart','alternative','sogo-a','outer',
  'Content-Type: multipart/alternative; boundary="sogo-a"\r\n')
local nc_headers = prefixed_container:get_raw_headers()
function prefixed_container:get_raw_headers() return '--outer\r\n' .. nc_headers end
function prefixed_container:get_headers() return headers(nc_headers) end
local nested_plain = part('text','plain','sogo-a',nil,prefixed_good,
  'U29HbyByZXBseQ==', 'SOGo nested reply')
all = {root, prefixed_container, nested_plain}
local nested_chunks, nested_count = mime.rewrite(task, function(value)
  return value .. ' [SIGNATURE]'
end)
assert(nested_chunks and nested_count == 1, 'nested parent delimiter must normalize')
local nested_eml = table.concat(nested_chunks)
assert(not nested_eml:find('--outer\r\n--outer',1,true))
assert(nested_eml:find('--outer\r\nContent-Type: multipart/alternative',1,true))
local nested_file = assert(io.open(arg[1] .. '.nested-prefix.eml','wb'))
nested_file:write(nested_eml)
nested_file:close()

-- The exact three-line SOGo shape is allowed only on editable text leaves,
-- when both parsed fields agree. An otherwise invalid "--" cannot sanitize
-- image, attachments, unrelated/closing boundaries, or extra unsafe lines.
local bare_text = part('text','plain','outer',nil,prefixed_good,
  'U29HbyByZXBseQ==', 'SOGo standalone')
function bare_text:get_raw_headers() return '--\r\n' .. prefixed_good end
function bare_text:get_headers() return headers(prefixed_good) end
all = {root, bare_text}
local bare_chunks, bare_count = mime.rewrite(task, function(value)
  return value .. ' [SIGNATURE]'
end)
assert(bare_chunks and bare_count == 1, 'restricted SOGo bare separator must normalize')
local bare_eml = table.concat(bare_chunks)
assert(bare_eml:find('--outer\r\nContent-Type: text/plain',1,true))
assert(not bare_eml:find('--outer\r\n--\r\n',1,true))
local bare_file = assert(io.open(arg[1] .. '.bare-prefix.eml','wb'))
bare_file:write(bare_eml)
bare_file:close()

local function prefix_must_reject(raw, parsed_headers, major, minor)
  local item = part(major or 'text',minor or 'plain','outer',nil,
    prefixed_good,'U29HbyByZXBseQ==','SOGo reply')
  function item:get_raw_headers() return raw end
  function item:get_headers() return parsed_headers or headers(prefixed_good) end
  all = {root,item}
  local chunks, reason = mime.rewrite(task,function(value)
    return value .. ' UNSAFE'
  end)
  assert(not chunks, 'unverified MIME prefix must never be accepted')
  assert(mime.diagnostic_code(reason) == 'MIME_PART_HEADER_FIELD_INVALID'
    or mime.diagnostic_code(reason) == 'MIME_PART_BOUNDARY_PREFIX_UNSAFE',
    'wrong rejection for unsafe delimiter prefix')
end
prefix_must_reject('--other\r\n' .. prefixed_good)
prefix_must_reject('--outer--\r\n' .. prefixed_good)
prefix_must_reject('--outer EXTRA\r\n' .. prefixed_good)
prefix_must_reject('--outer\r\n' .. prefixed_good, {{name='Content-Type'}})
prefix_must_reject('--outer\r\n' .. prefixed_good,
  {{name='Content-Type'}, {name='X-Untrusted'}})
prefix_must_reject('--\r\n' .. prefixed_good,'',
  'image','png')
prefix_must_reject('--\r\nContent-Type: text/plain\r\n',
  {{name='Content-Type'}})
prefix_must_reject('--\r\n' .. prefixed_good .. 'X Bad: injected\r\n')
all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}


-- Leading delimiter failures must distinguish boundary shape from a field
-- without ever exposing a real boundary token in returned metadata.
local function boundary_shape_fixture(marker, expected_kind)
  local base = 'Content-Type: text/html\r\nContent-Transfer-Encoding: 7bit\r\n'
  local leaf = part('text','html','outer',nil,base,
    '<p>SOGo</p>','<p>SOGo</p>')
  function leaf:get_raw_headers() return marker .. '\r\n' .. base end
  function leaf:get_headers() return headers(base) end
  all = {root,leaf}
  local chunks, reason, index, details = mime.rewrite(task,function(value)
    return value .. ' UNSAFE'
  end)
  assert(not chunks and index == 2)
  assert(mime.diagnostic_code(reason) == 'MIME_PART_HEADER_FIELD_INVALID')
  assert(details and details.prefix_kind == expected_kind)
  assert(details.prefix_bytes == #marker and details.parent_bytes == 5)
  assert(details.prior_strip == 'NONE')
  for key, value in pairs(details) do
    assert(type(value) == 'number' or (key == 'prefix_kind'
       and value == expected_kind) or (key == 'prior_strip' and value == 'NONE')
       or (key == 'subcode' and value == 'MIME_FIELD_BOUNDARY_LIKE')
       or (key == 'bare_guard' and value == 'NONE')
       or (key == 'bare_raw_a' and value == 'ABSENT')
       or (key == 'bare_raw_b' and value == 'ABSENT')
       or (key == 'bare_parsed_a' and value == 'ABSENT')
       or (key == 'bare_parsed_b' and value == 'ABSENT')
       or (key == 'bare_framing' and value == 'UNKNOWN'))
  end
end
boundary_shape_fixture('--out', 'PARTIAL_PARENT')
boundary_shape_fixture('--other', 'OTHER_BOUNDARY')
boundary_shape_fixture('--outer--', 'CLOSING_PARENT')
boundary_shape_fixture('--outer garbage', 'PARENT_WITH_SUFFIX')

-- Two successive delimiter-like lines: the exact parent line is stripped,
-- but the second arbitrary marker remains unsafe. This is intentionally
-- diagnostic-only, not a bypass of the MIME integrity gate.
local second_marker = part('text','html','outer',nil,
  'Content-Type: text/html\r\nContent-Transfer-Encoding: 7bit\r\n',
  '<p>SOGo</p>','<p>SOGo</p>')
function second_marker:get_raw_headers()
  return '--outer\r\n--not-the-parent\r\n'
    .. 'Content-Type: text/html\r\nContent-Transfer-Encoding: 7bit\r\n'
end
function second_marker:get_headers()
  return {{name='Content-Type'}, {name='Content-Transfer-Encoding'}}
end
all = {root,second_marker}
local stripped_chunks, stripped_reason, stripped_index, stripped_details =
  mime.rewrite(task,function(value) return value .. ' NEVER SIGN' end)
assert(not stripped_chunks and stripped_index == 2
  and mime.diagnostic_code(stripped_reason) == 'MIME_PART_HEADER_FIELD_INVALID')
assert(stripped_details.prefix_kind == 'OTHER_BOUNDARY'
  and stripped_details.prior_strip == 'PARENT')
all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}


-- SOGo may emit the two valid MIME fields in either RFC-valid order; the
-- previous guard incorrectly treated CTE-before-CT as a malformed message.
-- Rspamd may also return the parsed fields in a different ordering.
local function reverse_bare_fixture(parsed_reversed)
  local base = 'Content-Transfer-Encoding: 7bit\r\nContent-Type: text/html\r\n'
  local leaf = part('text','html','outer',nil,base,
    '<p>SOGo HTML</p>','<p>SOGo HTML</p>')
  function leaf:get_raw_headers() return '--\r\n' .. base end
  function leaf:get_headers()
    return parsed_reversed and
      {{name='Content-Type',value='text/html'},
       {name='Content-Transfer-Encoding',value='7bit'}}
      or {{name='Content-Transfer-Encoding',value='7bit'},
          {name='Content-Type',value='text/html'}}
  end
  all = {root,leaf}
  local chunks, changed = mime.rewrite(task,function(value)
    return value .. ' [SIGNATURE]'
  end)
  assert(chunks and changed == 1,
    'SOGo RFC-valid reverse header order must rewrite')
  local written=table.concat(chunks)
  assert(written:find('--outer\r\nContent-Type: text/html',1,true))
  assert(not written:find('--outer\r\n--\r\n',1,true))
  local f=assert(io.open(arg[1] .. (parsed_reversed and '.bare-reversed-parsed.eml'
    or '.bare-reversed.eml'),'wb'))
  f:write(written)
  f:close()
end
reverse_bare_fixture(false)
reverse_bare_fixture(true)
-- A deceptive parsed list never overrides unknown or malformed raw fields.
local bad = part('text','plain','outer',nil,
  'X-Injection: no\r\nContent-Type: text/plain\r\n',
  'test','test')
function bad:get_raw_headers()
  return '--\r\nX-Injection: no\r\nContent-Type: text/plain\r\n'
end
function bad:get_headers()
  return {{name='Content-Type'}, {name='Content-Transfer-Encoding'}}
end
all = {root,bad}
local rejected, rejected_reason, rejected_index, detail=mime.rewrite(task,function(value)
  return value .. ' UNSAFE'
end)
assert(not rejected and rejected_index == 2
  and mime.diagnostic_code(rejected_reason) == 'MIME_PART_HEADER_FIELD_INVALID'
  and detail.bare_guard == 'RAW_PAIR_INVALID')
all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}


-- Diagnostic-only evidence for real SOGo bare markers with two valid
-- parsed headers but a raw header name pairing outside CT + CTE.
local function other_pair_diagnostic(raw_pair, expected_raw_a, expected_raw_b, framing)
  local leaf=part('text','html','outer',nil,raw_pair,
    '<p>SOGo HTML</p>','<p>SOGo HTML</p>')
  function leaf:get_raw_headers() return '--\r\n' .. raw_pair end
  function leaf:get_headers()
    return {{name='Content-Type'}, {name='Content-Transfer-Encoding'}}
  end
  all={root,leaf}
  local chunks, reason, idx, detail=mime.rewrite(task,function(v)
    return v .. ' SHOULD_NOT_SIGN'
  end)
  assert(not chunks and idx == 2)
  assert(mime.diagnostic_code(reason)=='MIME_PART_HEADER_FIELD_INVALID')
  assert(detail.bare_guard=='RAW_PAIR_INVALID')
  assert(detail.bare_raw_a==expected_raw_a and detail.bare_raw_b==expected_raw_b)
  assert(detail.bare_parsed_a=='CT' and detail.bare_parsed_b=='CTE')
  assert(detail.bare_framing==framing)
  assert(not tostring(detail):find('DO_NOT_LOG',1,true))
end
other_pair_diagnostic(
  'Content-Type: text/html\r\nContent-Disposition: inline\r\n',
  'CT','CDISP','NORMAL')
-- The Content-Length pair is accepted only with a bounded decimal value.
other_pair_diagnostic(
  'Content-Type: text/html\r\nContent-Length: not-a-number\r\n',
  'CT','CLENGTH','NORMAL')
other_pair_diagnostic(
  'Content-Type: text/html\r\nContent-Transfer-Encoding: 8bit\r\n\r\n',
  'CT','CTE','BLANK_LINE')
other_pair_diagnostic(
  'Content-Type: text/html\r\nX-Private: DO_NOT_LOG\r\n',
  'CT','OTHER','NORMAL')
all = {root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}


-- Real SOGo failure 2026-12-09: bare "--" plus Content-Type and
-- Content-Length (not CTE). MIME rewrite must drop obsolete length.
local function sogo_content_length_fixture(reverse, parsed_reverse, subtype)
  local ct='Content-Type: text/' .. (subtype or 'html') .. '; charset=UTF-8\r\n'
  local cl='Content-Length: 17\r\n'
  local fields=reverse and (cl .. ct) or (ct .. cl)
  local decoded=subtype == 'plain' and 'SOGo plain body' or '<p>SOGo HTML</p>'
  local leaf=part('text',subtype or 'html','outer',nil,fields,decoded,decoded)
  function leaf:get_raw_headers() return '--\r\n' .. fields end
  function leaf:get_headers()
    return headers(parsed_reverse and (cl .. ct) or fields)
  end
  all={root,leaf}
  local chunks, changed=mime.rewrite(task,function(v)
    return v .. ' [SIGNATURE]'
  end)
  assert(chunks and changed == 1, 'CT+Content-Length SOGo text must sign')
  local written=table.concat(chunks)
  assert(not written:find('Content-Length:',1,true),
    'stale Content-Length must be removed after text rewrite')
  assert(written:find('Content-Transfer-Encoding: quoted-printable',1,true))
  assert(written:find('[SIGNATURE]',1,true))
  assert(not written:find('--outer\r\n--\r\n',1,true))
  local path=arg[1] .. '.sogo-ct-length-'
    .. (reverse and 'reverse' or 'normal')
    .. (parsed_reverse and '-parsed' or '')
    .. (subtype and '-plain' or '') .. '.eml'
  local f=assert(io.open(path,'wb'))
  f:write(written)
  f:close()
end
sogo_content_length_fixture(false,false)
sogo_content_length_fixture(true,false)
sogo_content_length_fixture(false,true)
sogo_content_length_fixture(false,false,'plain')

local function reject_length_case(raw, parsed, expected)
  local leaf=part('text','html','outer',nil,raw,
    '<p>SOGo</p>','<p>SOGo</p>')
  function leaf:get_raw_headers() return '--\r\n' .. raw end
  function leaf:get_headers() return parsed end
  all={root,leaf}
  local chunks, reason, idx, detail=mime.rewrite(task,function(v)
    return v .. ' SHOULD_NOT_BE_SIGNED'
  end)
  assert(not chunks and idx == 2 and
    mime.diagnostic_code(reason)=='MIME_PART_HEADER_FIELD_INVALID')
  assert(detail.bare_guard==expected)
end
reject_length_case(
  'Content-Type: text/html\r\nContent-Length: nan\r\n',
  headers('Content-Type: text/html\r\nContent-Length: nan\r\n'),
  'RAW_PAIR_INVALID')
reject_length_case(
  'Content-Type: text/html\r\nContent-Length: 999999999\r\n',
  headers('Content-Type: text/html\r\nContent-Length: 999999999\r\n'),
  'RAW_PAIR_INVALID')
reject_length_case(
  'Content-Type: text/html\r\nContent-Length: 17\r\n',
  headers('Content-Type: text/html\r\nContent-Transfer-Encoding: 8bit\r\n'),
  'RAW_PAIR_INVALID')
reject_length_case(
  'Content-Type: text/html\r\nContent-Length: 17\r\nX-Untrusted: no\r\n',
  headers('Content-Type: text/html\r\nContent-Length: 17\r\n'),
  'RAW_PAIR_INVALID')
all={root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}


-- Actual SOGo variants: nested multipart with one Content-Type and a
-- three-field HTML part. Both have a bare "--" in Rspamd raw_headers.
local nested_part=part('multipart','alternative','inner','outer',
  'Content-Type: multipart/alternative; boundary="inner"\r\n')
local raw_nested=nested_part:get_raw_headers()
function nested_part:get_raw_headers() return '--\r\n' .. raw_nested end
function nested_part:get_headers() return headers(raw_nested) end
local html3='Content-Type: text/html\r\nContent-Transfer-Encoding: 7bit\r\nX-Safe-Test: kept\r\n'
local leaf3=part('text','html','inner',nil,html3,'<p>SOGo</p>','<p>SOGo</p>')
function leaf3:get_raw_headers() return '--\r\n' .. html3 end
function leaf3:get_headers() return headers(html3) end
all={root,nested_part,leaf3}
local v1,n1=mime.rewrite(task,function(v) return v .. ' [SIGNATURE]' end)
assert(v1 and n1==1,'one-header multipart plus three-header text failed')
local em1=table.concat(v1)
assert(em1:find('X-Safe-Test: kept',1,true))
assert(not em1:find('--inner\r\n--\r\n',1,true))
local file1=assert(io.open(arg[1] .. '.sogo-bare-container-three.eml','wb'))
file1:write(em1)
file1:close()

-- Non-text MIME siblings must retain the original encoded payload.
local image_h='Content-Type: image/png\r\n'
local img=part('image','png','outer',nil,image_h,'AAEC/w==',nil,false)
function img:get_raw_headers() return '--\r\n' .. image_h end
function img:get_headers() return headers(image_h) end
local outer_html=part('text','html','outer',nil,
  'Content-Type: text/html\r\n', '<p>SOGo HTML</p>','<p>SOGo HTML</p>')
all={root,outer_html,img}
local v2,n2=mime.rewrite(task,function(v) return v .. ' [SIGNATURE]' end)
assert(v2 and n2==1,'one-header opaque image should not block signed HTML')
local em2=table.concat(v2)
assert(em2:find('AAEC/w==',1,true))
local file2=assert(io.open(arg[1] .. '.sogo-bare-image.eml','wb'))
file2:write(em2)
file2:close()
all={root,alternative1,plain1,related,html1,inline,alternative2,plain2,html2,attachment,calendar}


-- A lone '--' in a text part with only Content-Type must not be trusted
-- solely because Rspamd parsed the same single header. Allow normalization
-- only when the original wire body uniquely corroborates the exact MIME part.
local one_header = 'Content-Type: text/html\r\n'
local one_payload = '<p>SOGo HTML</p>'
local one_leaf = part('text','html','outer',nil,one_header,
  one_payload,one_payload)
function one_leaf:get_raw_headers() return '--\r\n' .. one_header end
function one_leaf:get_headers() return headers(one_header) end
local previous_rawbody = task.get_rawbody
all = {root,one_leaf}
function task:get_rawbody()
  return '--outer\r\n' .. one_header .. '\r\n' .. one_payload
    .. '\r\n--outer--\r\n'
end
local good_one, changed_one = mime.rewrite(task,function(v)
  return v .. ' [SIGNATURE]'
end)
assert(good_one and changed_one == 1,
  'source-verified single-header SOGo text must sign')
local one_output=table.concat(good_one)
assert(not one_output:find('--outer\r\n--\r\n',1,true),
  'verified single-header source must have no stray boundary marker')
local one_file=assert(io.open(arg[1] .. '.sogo-bare-single-verified.eml','wb'))
one_file:write(one_output)
one_file:close()

-- Actual malformed on-wire delimiter: NEVER repair or sign it.
function task:get_rawbody()
  return '--outer\r\n--\r\n' .. one_header .. '\r\n' .. one_payload
    .. '\r\n--outer--\r\n'
end
local bad_one, bad_reason, bad_index, bad_detail=mime.rewrite(task,function(v)
  return v .. ' [SIGNATURE]'
end)
assert(not bad_one and bad_index == 2
  and mime.diagnostic_code(bad_reason) == 'MIME_PART_HEADER_FIELD_INVALID'
  and bad_detail and bad_detail.bare_guard == 'RAW_PAIR_INVALID',
  'true on-wire bare marker must remain fail-closed')

-- A clean source fragment must not conceal a second, malformed sibling.
-- Proving the single part is insufficient if that same parent also contains
-- an actual delimiter followed by a lone "--".
function task:get_rawbody()
  return '--outer\r\n' .. one_header .. '\r\n' .. one_payload
    .. '\r\n--outer\r\n--\r\nContent-Type: text/html\r\n\r\n'
    .. 'not-a-safe-second-part\r\n--outer--\r\n'
end
local spoof = mime.rewrite(task,function(v) return v .. ' UNSAFE' end)
assert(spoof == nil,
  'a source with a real second bare marker must remain fail-closed')

-- Reused matching source patterns are ambiguous and cannot authorize repair.
function task:get_rawbody()
  local candidate='--outer\r\n' .. one_header .. '\r\n' .. one_payload
    .. '\r\n--outer\r\n'
  return candidate .. candidate .. '--outer--\r\n'
end
local ambiguous = mime.rewrite(task,function(v) return v .. ' UNSAFE' end)
assert(ambiguous == nil, 'ambiguous source/header mapping must fail closed')

-- A disagreement with Rspamd's parsed list cannot be bypassed by source proof.
function one_leaf:get_headers()
  return {{name='Content-Type'}, {name='Content-Transfer-Encoding'}}
end
function task:get_rawbody()
  return '--outer\r\n' .. one_header .. '\r\n' .. one_payload
    .. '\r\n--outer--\r\n'
end
local mismatch = mime.rewrite(task,function(v) return v .. ' UNSAFE' end)
assert(mismatch == nil, 'raw/parsed header disagreement must fail closed')
task.get_rawbody=previous_rawbody
all = {root,alternative1,plain1,related,html1,inline,alternative2,
  plain2,html2,attachment,calendar}
