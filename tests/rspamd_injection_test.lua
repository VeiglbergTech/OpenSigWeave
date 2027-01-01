-- Execute the Rspamd plugin with mocked network/parser but genuine body logic.
package.path = 'adapters/mailcow/rspamd/?.lua;' .. package.path
local callback, status = nil, 200
local failure_policy = 'fail_open'
local inline_images_mode = 'external'
local policy_file = nil
local runtime_sync_interval = nil
local offline_policy_fixture = nil
local request_error, request_scheduled = nil, true
local request_calls = 0
local managed_image_mode = false
local last_request_headers = nil
local system_sender_allowlist = nil
-- `rspamadm lua` preloads native Rspamd modules; this fixture deliberately
-- replaces those APIs with deterministic local mocks, just like plain Lua.
for _, name in ipairs({'rspamd_logger','rspamd_http','rspamd_cryptobox_hash','ucl','rspamd_util'}) do
  package.loaded[name] = nil
end
local response = {
  html = '<b>OpenSigWeave Footer</b> <a href="https://example.test/contact">Contact</a>',
  inject_on_replies = true,
  trim_whitespace = true,
  strip_device_signatures = false,
}
local diagnostic_logs = {}
diagnostic_logs.mime = {}
local signature_success_events = 0
package.preload['rspamd_logger'] = function()
  return {errx=function(_, fmt, ...)
    if type(fmt) == 'string' and fmt:find('engine HTTP failure', 1, true) then
      diagnostic_logs[#diagnostic_logs + 1] = string.format(fmt, ...)
    elseif type(fmt) == 'string' and fmt:find('OpenSigWeave failure_id=', 1, true) then
      diagnostic_logs.mime[#diagnostic_logs.mime + 1] = string.format(fmt, ...)
    end
  end, warnx=function() end, infox=function(_, fmt)
    if type(fmt) == 'string' and fmt:find('processing_success', 1, true) then
      signature_success_events = signature_success_events + 1
    end
  end}
end
package.preload['rspamd_http'] = function()
  return { request=function(opts)
    if not request_scheduled then return false end
    request_calls = request_calls + 1
    last_request_headers = opts.headers
    opts.callback(request_error, status, '{}', {})
    return true
  end }
end
package.preload['rspamd_cryptobox_hash'] = function() return {
  create_specific=function(kind)
    assert(kind == 'sha256')
    local payload
    return {
      update=function(_, data) payload = data end,
      hex=function()
        if payload == '{"example.test":false,"required.test":true}' then return 'a6d05536fe3c9096fe2f3bd552ceed4f53aca57e3e1666d67b6e4b551f4ac544' end
        return string.rep('0',64)
      end,
    }
  end,
} end
package.preload['ucl'] = function()
  return { parser=function()
    local current_raw = nil
    return {
      parse_string=function(_, raw) current_raw = raw; return true end,
      get_object=function()
        if current_raw == 'OSW_OFFLINE_POLICY' then return offline_policy_fixture end
        return response
      end,
    }
  end}
end
local function qp(s)
  local output, col = {}, 0
  for i=1,#s do
    local ch, byte = s:sub(i,i), s:byte(i)
    if ch == '\r' then
      output[#output+1] = ch
    elseif ch == '\n' then
      output[#output+1] = ch
      col = 0
    else
      local token
      if (byte >= 33 and byte <= 60) or (byte >= 62 and byte <= 126) then
        token = ch
      else
        token = string.format('=%02X', byte)
      end
      if col + #token > 70 then
        output[#output+1] = '=\r\n'
        col = 0
      end
      output[#output+1] = token
      col = col + #token
    end
  end
  return table.concat(output)
end
package.preload['rspamd_util'] = function()
  return {encode_qp=qp, random_hex=function() return 'fedcba987654' end}
end
rspamd_config = {
  get_all_opt=function() return {
    api_url='https://signature.example.test/api/v1/engine/signatures/',
    engine_api_key=string.rep('x',40),
    failure_policy=failure_policy,
    inline_images=inline_images_mode,
    runtime_installation_id=managed_image_mode and string.rep('a',32) or nil,
    domain_policy_file=policy_file,
    policy_sync_interval_seconds=runtime_sync_interval,
    system_mail_senders=system_sender_allowlist,
  } end,
  register_symbol=function(_,sym) callback=sym.callback end,
}
dofile('adapters/mailcow/rspamd/opensigweave.lua')
assert(type(callback)=='function')

local function task_case(ct, cte, body, decoded, is_html, other_headers, reply)
  local top_headers = 'From: sender@example.test\r\nTo: receiver@example.test\r\nMIME-Version: 1.0\r\n'
    .. 'Subject: Grüße und Prüfung\r\n' .. (other_headers or '')
    .. 'Content-Type: ' .. ct .. '\r\nContent-Transfer-Encoding: ' .. cte .. '\r\n'
  local result = {modified=nil, mime_actions=nil, pre_result=nil}
  local textpart = {is_html=function() return is_html end, get_content=function(_, form)
    assert(form=='raw_utf')
    return decoded
  end}
  local part = {
    get_type=function() return 'text',is_html and 'html' or 'plain' end,
    is_message=function() return false end,
  }
  local task = {
    get_from=function() return {{addr='sender@example.test'}} end,
    get_user=function() return 'sender@example.test' end,
    get_queue_id=function() return 'ABCDEF1234' end,
    get_size=function() return 1000 end,
    get_parts=function() return {part} end,
    get_text_parts=function() return {textpart} end,
    get_header_count=function() return 0 end,
    get_header_raw=function(_,name)
      if name:lower()=='content-type' then return ct end
      if name:lower()=='content-transfer-encoding' then return cte end
      if name:lower()=='in-reply-to' and reply == true then return '<previous@example.test>' end
      if name:lower()=='subject' and reply == 'forward' then return 'Fwd: Some earlier message' end
      return nil
    end,
    get_raw_headers=function() return top_headers end,
    get_rawbody=function() return body end,
    get_newlines_type=function() return 'crlf' end,
    set_message=function(_, data)
      result.message_is_chunks = type(data) == 'table'
      result.modified=type(data)=='table' and table.concat(data) or data
      return true
    end,
    set_milter_reply=function(_, val) result.mime_actions=val end,
    set_pre_result=function(_,action,message,module) result.pre_result={action=action,message=message,module=module} end,
  }
  return task,result
end

local function run_and_save(path, ...)
  local t, r = task_case(...)
  status=200
  assert(callback(t))
  assert(r.modified, 'expected rewritten MIME')
  local f=assert(io.open(path,'wb'));f:write(r.modified);f:close()
  return r
end
local dir=assert(arg[1], 'fixture directory required')
local plain=run_and_save(dir..'/flat_plain.eml',
  'text/plain; charset=iso-8859-1', 'base64', 'R3LDvMOfZQ==', 'Grüße und Link', false)
assert(plain.message_is_chunks, 'flat plaintext must use native chunk assembly')
-- Quoted-printable encodes the whitespace before the link as =20.
-- Validate the readable text after MIME decoding in the Python parser test.
assert(plain.modified:find('https://example.test/contact', 1, true),
  'plain signature must retain the link target')
assert(plain.modified:find('multipart/alternative',1,true), 'text/plain conversion changed unexpectedly')

local html=run_and_save(dir..'/flat_html.eml',
  'text/html; charset=iso-8859-1', 'base64\r\n\t', '<encoded HTML>',
  '<html><body>Grüße und Test</body></html>', true, 'X-Custom: folded\r\n\tand intact\r\n')
assert(html.message_is_chunks, 'flat HTML must use native chunk assembly')
assert(html.modified:find('X-Custom: folded\r\n\tand intact',1,true),'folded unrelated header lost')
assert(not html.modified:find('base64',1,true),'folded old CTE not removed')

-- Large flat HTML: no extra rawbody conversion; comment-contained copies
-- of the selected signature cannot forge idempotency. The real encoded output
-- still contains one newly inserted visible signature outside the comment.
do
  local large_html = '<html><body>' .. string.rep('A', 1024 * 1024)
    .. '<!--' .. response.html .. '--></body></html>'
  local large_task, large_result = task_case(
    'text/html; charset=utf-8', '7bit', large_html, large_html, true)
  large_task.get_size = function() return #large_html end
  large_task.get_rawbody = function()
    error('flat text/html must use decoded Rspamd text, not rawbody')
  end
  assert(callback(large_task) and large_result.modified
    and not large_result.pre_result and large_result.message_is_chunks,
    'large HTML must be signed as native chunks without reading rawbody')
  -- Large quoted-printable bodies may fold the signature's text across
  -- RFC 2045 soft line breaks; compare the unfolded wire representation.
  local unfolded = large_result.modified:gsub('=\r\n', '')
  local _, copies = unfolded:gsub('OpenSigWeave=20Footer', '')
  assert(copies == 2, 'HTML comment signature is invisible and must not suppress a new signature')
end

-- Multiple markers: only the bottom one is replaced; all previous ones
-- stay visible even when they name a different signature.
local top_tag = '<---[Sales]--[a1b2]--->'
local bottom_tag = '<---[Support]--[c3d4]--->'
local marker_case = '<html><body>Hello<br>' .. top_tag .. '<br>' .. bottom_tag .. '</body></html>'
local marker_result = run_and_save(dir..'/flat_last_marker.eml',
  'text/html; charset=utf-8', '7bit', marker_case, marker_case, true)
assert(marker_result.modified:find(top_tag, 1, true),
  'earlier marker must remain unchanged in HTML')
assert(not marker_result.modified:find(bottom_tag, 1, true),
  'last marker must be replaced in HTML')
assert(marker_result.modified:find('OpenSigWeave', 1, true),
  'signature missing at last marker position')

local same_case = '<html><body>' .. top_tag .. '<br>' .. top_tag .. '</body></html>'
local same_result = run_and_save(dir..'/flat_repeated_marker.eml',
  'text/html; charset=utf-8', '7bit', same_case, same_case, true)
local _, top_count = same_result.modified:gsub(top_tag, '')
assert(top_count == 1, 'only the final repeated marker may be replaced')

local plain_case = 'Hello\r\n' .. top_tag .. '\r\n' .. bottom_tag
local plain_marker = run_and_save(dir..'/flat_plain_last_marker.eml',
  'text/plain; charset=utf-8', '7bit', plain_case, plain_case, false)
assert(plain_marker.modified:find(top_tag, 1, true),
  'earlier marker must remain in plain text')
assert(not plain_marker.modified:find(bottom_tag, 1, true),
  'final marker must be replaced in both converted alternatives')


-- Synthetic client-shaped HTML samples, not captures or native-client certification.
do
  local clients = {
    {'apple_mail', '<blockquote type="cite">', '</blockquote>'},
    {'gmail', '<div class="gmail_quote">', '</div>'},
    {'outlook', '<div id="divRplyFwdMsg">', '</div>'},
  }
  for _, client in ipairs(clients) do
    for _, kind in ipairs({'new', 'reply', 'forward'}) do
      local history = kind ~= 'new' and
        (client[2] .. 'Historical message ' .. response.html .. client[3]) or ''
      local body = '<html><body><p>Current authored message</p>' .. history .. '</body></html>'
      local mode = kind == 'reply' and true or (kind == 'forward' and 'forward' or false)
      local result = run_and_save(dir..'/client_'..client[1]..'_'..kind..'.eml',
        'text/html; charset=utf-8', '7bit', body, body, true, '', mode)
      assert(not result.pre_result, client[1]..' '..kind..': unexpected rejection')
    end
  end
end

local already_signed = '<html><body>Hi <b>OpenSigWeave Footer</b> '
  .. '<a href="https://example.test/contact">Contact</a></body></html>'
local already=run_and_save(dir..'/flat_already_signed.eml',
  'text/html; charset=utf-8', '7bit', already_signed, already_signed, true)
-- The Lua mock QP encoder emits =20 for spaces; Python validates decoded content.
local _, count = already.modified:gsub('OpenSigWeave=20Footer','')
assert(count == 1, 'selected signature must not be inserted twice')

local quoted = '<html><body>New reply<div class="gmail_quote">Old '
  .. response.html .. '</div></body></html>'
local reply=run_and_save(dir..'/flat_reply.eml',
  'text/html; charset=utf-8','7bit', quoted, quoted, true, '', true)
local _, occurrences = reply.modified:gsub('OpenSigWeave=20Footer','')
assert(occurrences == 2, 'quoted previous signature must not suppress new signature')
assert(reply.modified:find('OpenSigWeave=20Footer') < reply.modified:find('gmail_quote'),
  'signature must precede quoted history')

-- SOGo HTML replies place the German attribution inside a div/p *before*
-- the actual quoted block. Inserting directly before blockquote is too late.
-- The quote contains an earlier signature to exercise repeated replies.
local sogo_nested_content = '<html><body><div>test 4</div>'
  .. '<div class="reply-attribution">Am Samstag, November 21, 2026 16:20 CET, schrieb '
  .. '<a href="mailto:admin@example.com">admin@example.com</a>:</div>'
  .. '<blockquote type="cite"><p>hi user</p><p>test</p>'
  .. '<div>Am Samstag, November 21, 2026 16:20 CET, schrieb Example User:</div>'
  .. '<blockquote type="cite"><p>test</p><div>' .. response.html
  .. '</div></blockquote></blockquote></body></html>'
local sogo=run_and_save(dir..'/flat_sogo_nested_reply.eml',
  'text/html; charset=utf-8', '7bit', sogo_nested_content, sogo_nested_content, true, '', true)
local sogo_new_signature = sogo.modified:find('OpenSigWeave=20Footer', 1, true)
local sogo_attribution = sogo.modified:find('Am=20Samstag', 1, true)
assert(sogo_new_signature and sogo_attribution and sogo_new_signature < sogo_attribution,
  'SOGo signature must precede the first German attribution, not just blockquote')
local _, sogo_count = sogo.modified:gsub('OpenSigWeave=20Footer', '')
assert(sogo_count == 2, 'nested quote must retain its original signature exactly once')

local sogo_paragraph_content = '<html><body><p>New response</p>'
  .. '<p>Am Samstag, November 21, 2026 16:20 CET, schrieb admin@example.com:</p>'
  .. '<blockquote type="cite"><p>Original response</p></blockquote></body></html>'
local sogo_paragraph=run_and_save(dir..'/flat_sogo_paragraph_reply.eml',
  'text/html; charset=utf-8', '7bit', sogo_paragraph_content, sogo_paragraph_content, true, '', true)
assert(sogo_paragraph.modified:find('OpenSigWeave=20Footer', 1, true)
  < sogo_paragraph.modified:find('Am=20Samstag', 1, true),
  'paragraph-wrapped SOGo quote introduction is quoted history too')

-- Exercise the actual multipart/alternative callback path used by SOGo in
-- Mailcow, not just the flat HTML path. Both alternatives must place the
-- newly selected signature before the first German quoted attribution.
local multipart_plain = 'test 4\r\n\r\n'
  .. 'Am Samstag, November 21, 2026 16:20 CET, schrieb admin@example.com:\r\n'
  .. '\r\n> hi user\r\n> test\r\n> Am Samstag, November 21, 2026 16:20 CET, schrieb Example User:\r\n'
  .. '> > test\r\n> > OpenSigWeave Footer Contact (https://example.test/contact)'
local multipart_html = sogo_nested_content
local boundary = 'sogo-alt'
local multipart_task, multipart_result = task_case(
  'multipart/alternative; boundary="' .. boundary .. '"', '7bit', '', '', false, '', true)

local function mock_mime_part(major, minor, part_headers, content)
  local p = {}
  function p:get_type() return major, minor end
  function p:is_multipart() return major == 'multipart' end
  function p:is_message() return false end
  function p:is_attachment() return false end
  function p:is_text() return major == 'text' end
  function p:get_boundary() return boundary end
  function p:get_enclosing_boundary() return boundary end
  function p:get_raw_headers() return part_headers or '' end
  function p:get_raw_content() return content or '' end
  function p:get_headers()
    if major ~= 'text' then return {} end
    local typ = 'text/' .. minor .. '; charset=utf-8'
    return {
      {name='Content-Type', value=typ, raw='Content-Type: ' .. typ},
      {name='Content-Transfer-Encoding', value='7bit', raw='Content-Transfer-Encoding: 7bit'},
    }
  end
  function p:get_text()
    return {
      is_html=function() return minor == 'html' end,
      get_content=function(_, format)
        assert(format == 'raw_utf')
        return content
      end,
    }
  end
  return p
end

local plain_headers = 'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n'
local html_headers = 'Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n'
local root_part = mock_mime_part('multipart', 'alternative')
local plain_part = mock_mime_part('text', 'plain', plain_headers, multipart_plain)
local html_part = mock_mime_part('text', 'html', html_headers, multipart_html)
multipart_task.get_parts=function() return {root_part, plain_part, html_part} end
multipart_task.get_text_parts=function() return {plain_part:get_text(), html_part:get_text()} end
multipart_task.get_rawbody=function()
  return '--' .. boundary .. '\r\n' .. plain_headers .. '\r\n' .. multipart_plain
    .. '\r\n--' .. boundary .. '\r\n' .. html_headers .. '\r\n' .. multipart_html
    .. '\r\n--' .. boundary .. '--\r\n'
end
status=200
assert(callback(multipart_task))
assert(multipart_result.modified, 'multipart SOGo reply was not rewritten')
local multipart_fixture=assert(io.open(dir..'/multipart_sogo_nested_reply.eml','wb'))
multipart_fixture:write(multipart_result.modified)
multipart_fixture:close()


-- Reject malformed real-world multipart framing with a bounded diagnostic,
-- tied to the same failure_id shown in SMTP, without leaking any raw header.
assert((function()
  local bad_task, bad_result = task_case(
    'multipart/alternative; boundary="' .. boundary .. '"', '7bit',
    '', '', false, '', true)
  local invalid_part = mock_mime_part('text','html',
    '--\r\nX-Private: DO_NOT_LOG_THIS_HEADER\r\nContent-Type: text/html\r\n',
    '<html><body>Untrusted message</body></html>')
  bad_task.get_parts = function() return {root_part, plain_part, invalid_part} end
  bad_task.get_text_parts = function()
    return {plain_part:get_text(), invalid_part:get_text()}
  end
  bad_task.get_rawbody = multipart_task.get_rawbody
  status = 200
  assert(callback(bad_task) and not bad_result.modified
    and bad_result.pre_result and bad_result.pre_result.action == 'soft reject',
    'unsafe MIME rewrite must reject atomically when Off is unverified')
  local log = assert(diagnostic_logs.mime[#diagnostic_logs.mime])
  assert(log:find('reason=MULTIPART_REWRITE_FAILED policy=disabled mime_code=MIME_PART_HEADER_FIELD_INVALID',1,true),
    'real adapter must log bounded MIME code with existing policy')
  assert(log:find('failure_id=fedcba987654',1,true),
    'safe MIME diagnostic must correlate to SMTP error id')
  assert(log:find('mime_part=3',1,true),
    'unsafe MIME leaf must be identified by bounded traversal index')
  assert(not log:find('DO_NOT_LOG_THIS_HEADER',1,true),
    'untrusted MIME headers must never be logged')

  local crash_task, crash_result = task_case(
    'multipart/alternative; boundary="' .. boundary .. '"', '7bit',
    '', '', false, '', true)
  crash_task.get_parts = function() return {root_part, plain_part, html_part} end
  crash_task.get_text_parts = function()
    return {plain_part:get_text(), html_part:get_text()}
  end
  -- The MIME rewriter, not the injector, is the ONLY reader of the
  -- original multipart raw body. Fail that single read to exercise the
  -- INNER rewrite pcall, not the outer ENGINE_CALLBACK_EXCEPTION guard.
  local raw_reads = 0
  crash_task.get_rawbody = function()
    raw_reads = raw_reads + 1
    error('DO_NOT_LOG_THIS_EXCEPTION')
  end
  assert(callback(crash_task) and not crash_result.modified
    and crash_result.pre_result and crash_result.pre_result.action == 'soft reject',
    'MIME callback exceptions must be handled without body mutation')
  assert(raw_reads == 1, 'the injector must not read multipart rawbody redundantly')
  local exception_log = assert(diagnostic_logs.mime[#diagnostic_logs.mime])
  assert(exception_log:find('mime_code=MIME_REWRITE_EXCEPTION',1,true),
    'exceptions must have a stable public diagnostic code: ' .. tostring(exception_log))
  assert(not exception_log:find('DO_NOT_LOG_THIS_EXCEPTION',1,true),
    'raw Lua exception must not leak into logs')
return true
end)())

-- Two tags in both multipart alternatives: preserve the upper tag and
-- replace only the last one with the selected signature in each representation.
local markers_plain = 'Body\r\n' .. top_tag .. '\r\n' .. bottom_tag
local markers_html = '<html><body>Body<br>' .. top_tag .. '<br>' .. bottom_tag .. '</body></html>'
local markers_task, markers_result = task_case(
  'multipart/alternative; boundary="' .. boundary .. '"', '7bit', '', '', false)
local markers_plain_part = mock_mime_part('text', 'plain', plain_headers, markers_plain)
local markers_html_part = mock_mime_part('text', 'html', html_headers, markers_html)
markers_task.get_parts=function() return {root_part, markers_plain_part, markers_html_part} end
markers_task.get_text_parts=function()
  return {markers_plain_part:get_text(), markers_html_part:get_text()}
end
markers_task.get_rawbody=function()
  return '--' .. boundary .. '\r\n' .. plain_headers .. '\r\n' .. markers_plain
    .. '\r\n--' .. boundary .. '\r\n' .. html_headers .. '\r\n' .. markers_html
    .. '\r\n--' .. boundary .. '--\r\n'
end
assert(callback(markers_task))
assert(markers_result.modified, 'multipart message with repeated markers must be rewritten')
assert(markers_result.modified:find(top_tag, 1, true),
  'upper tag must remain in multipart output')
assert(not markers_result.modified:find(bottom_tag, 1, true),
  'last marker must be replaced in both multipart alternatives')
local _, injected_count = markers_result.modified:gsub('OpenSigWeave', '')
assert(injected_count == 2, 'plain and HTML alternatives must each receive a signature')

-- Regression: the real SOGo 5.12.x plain reply is converted to two MIME
-- alternatives. Its current signature must precede the 19:46 attribution in
-- *both* alternatives, even when earlier signatures remain in quote history.
local sogo_real_plain = 'und noch ein test\r\n\r\n'
  .. 'Am Dienstag, November 24, 2026 19:46 CET, schrieb "Example User" <user@example.com>:\r\n'
  .. '\r\n> and test 56\r\n> Am Dienstag, November 24, 2026 19:45 CET, schrieb "Example User":\r\n'
  .. '> Frohe Weihnachten\r\n> OpenSigWeave Footer'
local converted_sogo = run_and_save(dir..'/flat_plain_sogo_reply.eml',
  'text/plain; charset=utf-8', 'quoted-printable',
  sogo_real_plain, sogo_real_plain, false, '', true)
assert(converted_sogo.modified:find('multipart/alternative', 1, true))

-- Also cover SOGo HTML with attribution following <br> rather than a div/p.
local sogo_br_html = '<html><body><div>und noch ein test</div><br><br>'
  .. 'Am Dienstag, November 24, 2026 19:46 CET, schrieb "Example User" &lt;user@example.com&gt;:'
  .. '<br><blockquote><p>and test 56</p><p>' .. response.html .. '</p></blockquote></body></html>'
local br_task, br_result = task_case(
  'multipart/alternative; boundary="' .. boundary .. '"', '7bit', '', '', false, '', true)
local br_plain_part = mock_mime_part('text', 'plain', plain_headers, sogo_real_plain)
local br_html_part = mock_mime_part('text', 'html', html_headers, sogo_br_html)
br_task.get_parts=function() return {root_part, br_plain_part, br_html_part} end
br_task.get_text_parts=function() return {br_plain_part:get_text(), br_html_part:get_text()} end
br_task.get_rawbody=function()
  return '--' .. boundary .. '\r\n' .. plain_headers .. '\r\n' .. sogo_real_plain
    .. '\r\n--' .. boundary .. '\r\n' .. html_headers .. '\r\n' .. sogo_br_html
    .. '\r\n--' .. boundary .. '--\r\n'
end
status=200
assert(callback(br_task))
assert(br_result.modified, 'multipart SOGo br reply was not signed')
local br_fixture=assert(io.open(dir..'/multipart_sogo_br_reply.eml', 'wb'))
br_fixture:write(br_result.modified)
br_fixture:close()

-- Full CID adapter callback, not just a direct test of the MIME wrapper:
-- assert both the related MIME envelope and its outgoing Milter Content-Type.
local prior_signature_html = response.html
local digest = '7428e98493880d020400580e2ce7e49cb21b3c55d4dd09d6c401c54e1d7d0817'
local cid_id = 'osw-' .. digest .. '@assets.opensigweave.invalid'
response.html = '<b>OpenSigWeave Footer</b><img src="cid:' .. cid_id .. '">'
response.inline_assets = {{
  filename=digest..'.png', content_id=cid_id,
  content_type='image/png', base64='iVBORw0KGgp0ZXN0',
}}
inline_images_mode = 'cid'
dofile('adapters/mailcow/rspamd/opensigweave.lua')
local cid_task, cid_result = task_case(
  'multipart/alternative; boundary="' .. boundary .. '"', '7bit', '', '', false, '', true)
cid_task.get_parts=br_task.get_parts
cid_task.get_text_parts=br_task.get_text_parts
cid_task.get_rawbody=br_task.get_rawbody
status=200
assert(callback(cid_task))
assert(cid_result.modified and cid_result.modified:find('multipart/related', 1, true),
  'CID mode must wrap SOGo multipart response in related MIME')
assert(cid_result.mime_actions
    and cid_result.mime_actions.add_headers['Content-Type'].value:find('multipart/related', 1, true),
  'Milter must advertise multipart/related instead of stale multipart/alternative')
local cid_fixture=assert(io.open(dir..'/multipart_sogo_cid_reply.eml', 'wb'))
cid_fixture:write(cid_result.modified)
cid_fixture:close()
assert(last_request_headers['X-OpenSigWeave-Inline-Images'] == 'cid')
assert(last_request_headers['X-OpenSigWeave-Domain-Images'] == nil, 'old/manual adapter mode unchanged')
do
  managed_image_mode = true
  dofile('adapters/mailcow/rspamd/opensigweave.lua')
  local managed_task, managed_result = task_case(
    'multipart/alternative; boundary="' .. boundary .. '"', '7bit', '', '', false, '', true)
  managed_task.get_parts=br_task.get_parts
  managed_task.get_text_parts=br_task.get_text_parts
  managed_task.get_rawbody=br_task.get_rawbody
  assert(callback(managed_task))
  assert(last_request_headers['X-OpenSigWeave-Inline-Images'] == 'cid')
  assert(last_request_headers['X-OpenSigWeave-Domain-Images'] == '1')
  assert(managed_result.modified and managed_result.modified:find('multipart/related',1,true))
  response.inline_assets = nil
  response.html = '<b>OpenSigWeave Footer</b><img src="https://example.test/logo.png">'
  local linked_task, linked_result = task_case(
    'multipart/alternative; boundary="' .. boundary .. '"', '7bit', '', '', false, '', true)
  linked_task.get_parts=br_task.get_parts
  linked_task.get_text_parts=br_task.get_text_parts
  linked_task.get_rawbody=br_task.get_rawbody
  assert(callback(linked_task))
  assert(linked_result.modified and not linked_result.modified:find('multipart/related',1,true),
    'managed external-domain response must not add a CID attachment')
end
managed_image_mode = false
response.html = prior_signature_html
response.inline_assets = nil
inline_images_mode = 'external'
dofile('adapters/mailcow/rspamd/opensigweave.lua')

local forward_content = '<html><body>Here is the requested message'
  .. '<div class="gmail_quote">----- Original Message -----</div></body></html>'
response.inject_on_replies = false
local forwarded=run_and_save(dir..'/flat_forward.eml',
  'text/html; charset=utf-8','7bit', forward_content, forward_content, true, '', 'forward')
assert(forwarded.modified:find('OpenSigWeave=20Footer') < forwarded.modified:find('gmail_quote'),
  'signature must precede forwarded history')
-- Regression based on Thunderbird's real forward MIME: authored text is
-- inside moz-forward-container and BEFORE the forwarded-message separator.
local tb_forward_html = '<html><body><div class="moz-forward-container">New note<br><br>'
  .. '-------- Forwarded Message --------'
  .. '<table class="moz-email-headers-table"><tr><td>Subject: earlier</td></tr>'
  .. '<tr><td>From: sender</td></tr></table><p>Old text</p>'
  .. '<p>' .. response.html .. '</p></div></body></html>'
local tb_html = run_and_save(dir..'/flat_thunderbird_forward.html.eml',
  'text/html; charset=utf-8','7bit', tb_forward_html, tb_forward_html, true, '', 'forward')
local tb_html_new = assert(tb_html.modified:find('OpenSigWeave=20Footer', 1, true))
local tb_html_boundary = assert(tb_html.modified:find('Forwarded=20Message', 1, true))
assert(assert(tb_html.modified:find('New=20note', 1, true)) < tb_html_new
  and tb_html_new < tb_html_boundary,
  'Thunderbird HTML forward signature must follow authored text and precede forwarded history')
local _, tb_html_count = tb_html.modified:gsub('OpenSigWeave=20Footer', '')
assert(tb_html_count == 2, 'forward must keep historical signature and inject just once')

local tb_forward_plain = 'New note\r\n\r\n-------- Forwarded Message --------\r\n'
  .. 'Subject: earlier\r\nDate: Monday\r\nFrom: sender\r\nTo: reader\r\n'
  .. '\r\nOld text\r\nOpenSigWeave Footer'
local tb_plain = run_and_save(dir..'/flat_thunderbird_forward.plain.eml',
  'text/plain; charset=utf-8','7bit', tb_forward_plain, tb_forward_plain, false, '', 'forward')
local tb_plain_new = assert(tb_plain.modified:find('OpenSigWeave=20Footer', 1, true))
local tb_plain_boundary = assert(tb_plain.modified:find('Forwarded=20Message', 1, true))
assert(assert(tb_plain.modified:find('New=20note', 1, true)) < tb_plain_new
  and tb_plain_new < tb_plain_boundary,
  'Thunderbird plain forward signature must precede all forwarded headers')
local _, tb_plain_count = tb_plain.modified:gsub('OpenSigWeave=20Footer', '')
-- Plain-text input is converted to multipart/alternative: one old and one
-- new signature in EACH MIME alternative, so four occurrences total.
assert(tb_plain_count == 4, 'plain forward must preserve one old and one new signature per MIME alternative')

-- Match both MIME alternatives of a real Thunderbird forward.
local tb_task, tb_result = task_case(
  'multipart/alternative; boundary="' .. boundary .. '"', '7bit', '', '', false, '', 'forward')
local tb_plain_part = mock_mime_part('text', 'plain', plain_headers, tb_forward_plain)
local tb_html_part = mock_mime_part('text', 'html', html_headers, tb_forward_html)
tb_task.get_parts=function() return {root_part, tb_plain_part, tb_html_part} end
tb_task.get_text_parts=function() return {tb_plain_part:get_text(), tb_html_part:get_text()} end
tb_task.get_rawbody=function()
  return '--' .. boundary .. '\r\n' .. plain_headers .. '\r\n' .. tb_forward_plain
    .. '\r\n--' .. boundary .. '\r\n' .. html_headers .. '\r\n' .. tb_forward_html
    .. '\r\n--' .. boundary .. '--\r\n'
end
assert(callback(tb_task))
assert(tb_result.modified, 'Thunderbird multipart forward not rewritten')
local tb_multipart_file=assert(io.open(dir..'/multipart_thunderbird_forward.eml','wb'))
tb_multipart_file:write(tb_result.modified)
tb_multipart_file:close()

response.inject_on_replies = true


-- Locale-neutral structural SOGo forward regression matrix. These 46
-- headings are fixture evidence only: production detection has no dictionary.
assert((function()
local sogo_localized_headings = {
  "الرسالة الاصلية",
  "Originalan E-mail",
  "Original Message",
  "Original Message",
  "Original Message",
  "原始訊息",
  "原始信件",
  "Původní zpráva",
  "Original Message",
  "Original Message",
  "Original Message",
  "Alkuperäinen viesti",
  "Message original",
  "Mensaxe Orixinal",
  "Original Message",
  "Original-Nachricht",
  "հաղորդ מקורית",
  "Eredeti üzenet",
  "Pesan Asli",
  "Upprunalegt bréf",
  "Messaggio originale",
  "元のメッセージ",
  "Шығыс хат",
  "원본 메시지",
  "Sākotnējais ziņojums",
  "Originalus pranešimas",
  "Оригинална порака",
  "Originalna poruka",
  "Originalpost",
  "Originalpost",
  "Oryginalna wiadomość",
  "Mensagem Original",
  "Mesaj Inițial",
  "Исходное сообщение",
  "Оригинална порука",
  "Originalna poruka",
  "Pôvodná správa",
  "Izvorno sporočilo",
  "Mensaje Original",
  "Mensaje Original",
  "Originalmeddelande",
  "ข้อความต้นทาง",
  "Orjinal İleti",
  "Початкове повідомлення",
  "Original Message",
  "Original Message"
}
local function decode_fixture_qp(data)
  return data:gsub('=\r?\n', ''):gsub('=([A-Fa-f0-9][A-Fa-f0-9])',
    function(hex) return string.char(tonumber(hex, 16)) end)
end
for i, title in ipairs(sogo_localized_headings) do
  local sep = '-------- ' .. title .. ' --------'
  local forward_html = '<html><body><p>New authored text<br/><br/>' .. sep
    .. '<br/>Subject: test<br/>Date: 2026-12-08 20:08'
    .. '<br/>From: sender@example.test<br/>To: receiver@example.test'
    .. '<br/><br/>Old OpenSigWeave Footer</p></body></html>'
  local html_case = run_and_save(dir..'/flat_sogo_locale_html_'..i..'.eml',
    'text/html; charset=utf-8', '7bit', forward_html, forward_html, true, '', 'forward')
  local decoded_html = decode_fixture_qp(html_case.modified)
  local sig = assert(decoded_html:find('OpenSigWeave Footer', 1, true))
  local forward_at = assert(decoded_html:find(sep, 1, true))
  assert(decoded_html:find('New authored text', 1, true) < sig and sig < forward_at,
    'SOGo HTML forward placed signature after history, locale ' .. i)
  local _, copies = decoded_html:gsub('OpenSigWeave Footer', '')
  assert(copies == 2, 'SOGo historical HTML signature was lost or duplicated')
  assert(decoded_html:sub(1, sig):find('</p>', 1, true),
    'SOGo HTML forward must close open paragraph before injected div')

  local forward_plain = 'New authored text\r\n\r\n' .. sep .. '\r\n'
    .. 'Subject: test\r\nDate: 2026-12-08 20:08\r\n'
    .. 'From: sender@example.test\r\nTo: receiver@example.test\r\n\r\n'
    .. 'Old OpenSigWeave Footer'
  local plain_case = run_and_save(dir..'/flat_sogo_locale_plain_'..i..'.eml',
    'text/plain; charset=utf-8', '7bit', forward_plain, forward_plain, false, '', 'forward')
  local decoded_plain = decode_fixture_qp(plain_case.modified)
  local plain_sig = assert(decoded_plain:find('OpenSigWeave Footer', 1, true))
  local plain_forward_at = assert(decoded_plain:find(sep, 1, true))
  assert(decoded_plain:find('New authored text', 1, true) < plain_sig
     and plain_sig < plain_forward_at,
    'SOGo plain forward placed signature after history, locale ' .. i)
end


-- Date rendering can use Arabic-Indic numerals; SOGo's four forwarded
-- header fields, not ASCII digits, establish the locale-neutral envelope.
local rtl_date = '<html><body><p>New text<br/><br/>'
  .. '-------- الرسالة الاصلية --------<br/>الموضوع: test'
  .. '<br/>التاريخ: ٢٠٢٦-١٢-٠٨<br/>من: sender@example.test'
  .. '<br/>إلى: receiver@example.test<br/>Old content</p></body></html>'
local rtl_result = run_and_save(dir..'/flat_sogo_arabic_digits.eml',
  'text/html; charset=utf-8', '7bit', rtl_date, rtl_date, true)
local rtl_decoded = decode_fixture_qp(rtl_result.modified)
assert(assert(rtl_decoded:find('OpenSigWeave Footer', 1, true))
    < assert(rtl_decoded:find('-------- الرسالة الاصلية --------', 1, true)),
    'localized non-ASCII date numerals must preserve first forward boundary')

-- Valid-looking header text in HTML comments, attributes and script must not
-- become a forward boundary; only the visible authored text gets the signature.
-- Localized forwards must work even when the subject has NO known
-- Fwd:/FW:/WG: prefix and there are no reply headers.
local no_prefix_content = '<html><body><p>New text<br/><br/>'
  .. '-------- 元のメッセージ --------<br/>Subject: test'
  .. '<br/>Date: 2026-12-08 20:08<br/>From: sender@example.test'
  .. '<br/>To: receiver@example.test<br/>Old OpenSigWeave Footer</p></body></html>'
local no_prefix_result = run_and_save(dir..'/flat_sogo_no_prefix.eml',
  'text/html; charset=utf-8', '7bit', no_prefix_content,
  no_prefix_content, true)
local no_prefix_decoded = decode_fixture_qp(no_prefix_result.modified)
assert(assert(no_prefix_decoded:find('OpenSigWeave Footer',1,true))
    < assert(no_prefix_decoded:find('-------- 元のメッセージ --------',1,true)),
    'SOGo local-language forward must be positioned without Subject prefix')

local spoof = '<html><body><!-- -------- Original Message --------'
  .. '<br>Subject: fake<br>Date: 2026-12-08'
  .. '<br>From: fake@example.test<br>To: victim@example.test -->'
  .. '<p>Authored text</p></body></html>'
local spoof_result = run_and_save(dir..'/flat_sogo_comment_spoof.eml',
  'text/html; charset=utf-8','7bit',spoof,spoof,true,'','forward')
-- A Thunderbird-style forwarded marker inside an HTML comment must not
-- be accepted as quoted history. Only DOM-visible content counts.
local hidden_tb = '<html><body><!-- -------- Forwarded Message -------- -->'
  .. '<p>Authored text</p></body></html>'
local hidden_res = run_and_save(dir..'/flat_sogo_hidden_tb.eml',
  'text/html; charset=utf-8', '7bit', hidden_tb, hidden_tb, true, '', 'forward')
local hidden_decoded = decode_fixture_qp(hidden_res.modified)
assert(assert(hidden_decoded:find('OpenSigWeave Footer',1,true))
    > assert(hidden_decoded:find('Authored text',1,true)),
    'HTML comment must not establish a Thunderbird forward quote boundary')

local decoded_spoof = decode_fixture_qp(spoof_result.modified)
assert(decoded_spoof:find('OpenSigWeave Footer', 1, true)
  > decoded_spoof:find('Authored text', 1, true),
  'SOGo comment spoof must not shift insertion into quoted history')

return true
end)())

local errtask, err = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
status=503
assert(callback(errtask))
assert(err.modified==nil, 'API error must not trigger body rewrite')
assert(diagnostic_logs[#diagnostic_logs]:find('status=503 transport_error=false',1,true),
  'HTTP response failures must log the safe HTTP status')
request_error = 'sensitive error details must never be logged'
local network_probe, network_probe_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
status=0
assert(callback(network_probe))
assert(not network_probe_result.modified)
assert(diagnostic_logs[#diagnostic_logs]:find('status=unknown transport_error=true',1,true),
  'transport failures must be distinguishable without logging raw exceptions')
assert(not diagnostic_logs[#diagnostic_logs]:find('sensitive',1,true),
  'transport error details must not leak')
request_error = nil

local signed, signed_res = task_case('multipart/signed; boundary="sig"','7bit','','',true)
signed.get_parts=function() return {{
  get_type=function() return 'multipart','signed' end,
  is_message=function() return false end,
}} end
status=200
assert(callback(signed)==false, 'signed MIME must be skipped before HTTP')
assert(signed_res.modified==nil)
io.stderr:write('Flat encoding, signature idempotency, reply/forward placement and fail-open checks passed\n')

-- Enabled must never cause a permanent rejection on a technical failure.
failure_policy = 'tempfail'
dofile('adapters/mailcow/rspamd/opensigweave.lua')
for _, http_status in ipairs({401, 403, 422, 500, 503}) do
  status = http_status
  local t, r = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  assert(callback(t))
  assert(r.modified == nil, 'engine failure should not mutate mail')
  assert(r.pre_result and r.pre_result.action == 'soft reject', 'enabled mode must defer')
  assert(r.pre_result.message:find('Error ID:', 1, true))
end
status = 200
response.html = 123
local invalid, invalid_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
assert(callback(invalid))
assert(invalid_result.pre_result and invalid_result.pre_result.action == 'soft reject',
  'malformed API payload must defer')
response.html = '<b>OpenSigWeave Footer</b>'
local mut, mut_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
mut.set_message = function() return false end
assert(callback(mut))
assert(mut_result.pre_result and mut_result.pre_result.action == 'soft reject',
  'failed MIME mutation must defer')
-- Network/TLS errors and failed scheduling must not silently accept unsigned mail.
request_error = 'TLS handshake or connection timeout'
local network, network_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
assert(callback(network))
assert(network_result.pre_result and network_result.pre_result.action == 'soft reject',
  'network/TLS error must defer')
request_error = nil
request_scheduled = false
local scheduler, scheduler_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
assert(callback(scheduler))
assert(scheduler_result.pre_result and scheduler_result.pre_result.action == 'soft reject',
  'failed asynchronous scheduling must defer')
request_scheduled = true

-- DNS resolution failures, TLS handshake failures and timeouts all take the
-- same bounded, non-secret technical failure path.
for _, transport in ipairs({
  'DNS lookup failed; PRIVATE-TOKEN',
  'TLS certificate rejected; PRIVATE-TOKEN',
  'Connection timed out; PRIVATE-TOKEN'
}) do
  request_error, status = transport, 0
  local t, r = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  local before = signature_success_events
  assert(callback(t) and r.pre_result and r.pre_result.action == 'soft reject'
    and not r.modified and before == signature_success_events,
    'transport failures must be 4xx without mutation or positive evidence')
  assert(diagnostic_logs[#diagnostic_logs]:find('status=unknown transport_error=true',1,true)
    and not diagnostic_logs[#diagnostic_logs]:find('PRIVATE-TOKEN',1,true),
    'transport exceptions must not leak private details')
end
request_error, status = nil, 200
-- Non-object/invalid UCL responses must be treated as malformed Engine data.
local valid_response = response
response = false
local bad_json, bad_json_r = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
assert(callback(bad_json) and bad_json_r.pre_result
  and bad_json_r.pre_result.action == 'soft reject' and not bad_json_r.modified,
  'non-object Engine payload must be a technical failure')
response = valid_response

do
-- Exactly 50 MiB is allowed by the current preflight size guard. This
-- mock exercises the boundary without allocating a large real message.
local size_at_limit, size_at_limit_result = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
size_at_limit.get_size = function() return 50 * 1024 * 1024 end
local calls_before_limit = request_calls
assert(callback(size_at_limit) == true and request_calls == calls_before_limit + 1
  and size_at_limit_result.modified and not size_at_limit_result.pre_result,
  'exactly 50 MiB must reach the Engine and be signed')
end

-- Prompt 09: a processing-limit violation is a technical failure, not the
-- intentional policy skip used for cryptographically protected messages.
local function assert_preflight_failure(label, mutate_task)
  local t, r = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  mutate_task(t)
  local calls_before = request_calls
  local signed_before = signature_success_events
  assert(callback(t) == false, label .. ': preflight should stop before HTTP')
  assert(request_calls == calls_before, label .. ': Engine must not be queried')
  assert(not r.modified, label .. ': untrusted MIME must remain untouched')
  assert(r.pre_result and r.pre_result.action == 'soft reject',
    label .. ': Enabled must request a temporary failure')
  assert(signature_success_events == signed_before, label .. ': no success log')
end
-- At 50 MiB + 1 byte the input must fail before any Engine request.
assert_preflight_failure('oversized MIME', function(t)
  t.get_size = function() return 50 * 1024 * 1024 + 1 end
end)
assert_preflight_failure('too many MIME parts', function(t)
  local single = t:get_parts()[1]
  t.get_parts = function()
    local parts = {}
    for i=1,257 do parts[i] = single end
    return parts
  end
end)
assert_preflight_failure('oversized message headers', function(t)
  t.get_raw_headers = function() return string.rep('X', 256 * 1024 + 1) end
end)

local protected, protected_result = task_case(
  'multipart/signed; boundary="protected"','7bit','','',true)
protected.get_parts = function() return {{
  get_type=function() return 'multipart','signed' end,
  is_message=function() return false end,
}} end
local protected_before = request_calls
assert(callback(protected) == false and not protected_result.pre_result
  and request_calls == protected_before, 'S/MIME policy skip must not tempfail')

local exception_task, exception_result = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
exception_task.set_message = function() error('mock set_message failure with secret') end
local signed_before_exception = signature_success_events
assert(callback(exception_task) and exception_result.pre_result
  and exception_result.pre_result.action == 'soft reject'
  and signature_success_events == signed_before_exception,
  'set_message exception must tempfail without positive logging')

local bad_milter, bad_milter_result = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
bad_milter.set_milter_reply = function() return false end
local signed_before_milter = signature_success_events
assert(callback(bad_milter) and bad_milter_result.pre_result
  and bad_milter_result.pre_result.action == 'soft reject'
  and signature_success_events == signed_before_milter,
  'failed Milter header update must not emit signing success')

local bad_header, bad_header_result = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
bad_header.get_header_count = function(_, name)
  return name:lower() == 'x-opensigweave-mode' and 1 or 0
end
bad_header.modify_header = function() return false end
local signed_before_header = signature_success_events
assert(callback(bad_header) and bad_header_result.pre_result
  and bad_header_result.pre_result.action == 'soft reject'
  and signature_success_events == signed_before_header,
  'failed control-header removal must tempfail even after body mutation')

io.stderr:write('Prompt 09: MIME limits, protected policy, mutations and Milter failure matrix passed\n')

-- Do not create 4xx responses for unauthenticated inbound mail.
local incoming, incoming_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
incoming.get_user = function() return nil end
incoming.get_from = function() error('must not inspect inbound sender') end
assert(callback(incoming) == false)
assert(not incoming_result.pre_result, 'unauthenticated mail must remain unchanged')
local missing_auth, missing_auth_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
missing_auth.get_user = nil
assert(callback(missing_auth) == false and missing_auth_result.pre_result
  and missing_auth_result.pre_result.action == 'soft reject',
  'missing Rspamd authentication API must request SMTP 4xx')
local throwing_auth, throwing_auth_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
throwing_auth.get_user = function() error('synthetic auth API failure') end
assert(callback(throwing_auth) == false and throwing_auth_result.pre_result
  and throwing_auth_result.pre_result.action == 'soft reject',
  'throwing Rspamd authentication API must request SMTP 4xx')
for _, failure in ipairs({'missing', 'throwing'}) do
  local rejection_task = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  if failure == 'missing' then rejection_task.set_pre_result = nil
  else rejection_task.set_pre_result = function() error('synthetic rejection API failure') end end
  rejection_task.set_message = function() return false end
  local invoked, invoke_result = pcall(callback, rejection_task)
  assert(not invoked, failure .. ' Rspamd SMTP rejection API must be surfaced as a runtime failure: '
    .. tostring(invoke_result))
end


do
  -- System-mail classifier uses SMTP AUTH/envelope, never untrusted From headers.
  -- These are synthetic Rspamd tasks; they are NOT a live Mailcow SMTP test.
  local function mail_case(auto, sender, auth, mime, extra_header)
    local t, r = task_case(mime or 'text/html; charset=utf-8',
        '7bit', 'Calendar or notification', 'Calendar or notification', true)
    t.get_from = function() return {{addr=sender or 'service@example.test'}} end
    t.get_user = function() return auth or 'service@example.test' end
    local original = t.get_header_raw
    t.get_header_raw = function(self, name)
      local field = name:lower()
      if field == 'auto-submitted' then return auto end
      if field == 'content-type' and mime then return mime end
      return original(self, name)
    end
    if extra_header then
      t.get_header_count = function(_, name)
        return name:lower() == extra_header:lower() and 1 or 0
      end
    end
    return t, r
  end
  local function assert_untouched(label, t, r)
    local before = request_calls
    assert(callback(t) == false, label .. ' should be an intentional skip')
    assert(request_calls == before, label .. ' must not reach Engine API')
    assert(not r.modified and not r.pre_result, label .. ' must remain unchanged, not tempfail')
  end
  local dsn, dsn_r = mail_case(nil, 'mailer-daemon@example.test',
    'mailer-daemon@example.test', 'multipart/report; report-type=delivery-status; boundary="dsn"')
  assert_untouched('DSN even with SMTP AUTH', dsn, dsn_r)
  local mdn, mdn_r = mail_case(nil, nil, nil, 'message/disposition-notification')
  assert_untouched('MDN', mdn, mdn_r)
  local auto_reply, auto_reply_r = mail_case('auto-replied')
  assert_untouched('automatic reply', auto_reply, auto_reply_r)
  local auto_unknown, auto_unknown_r = mail_case('custom-generated')
  assert_untouched('unrecognized automatic origin', auto_unknown, auto_unknown_r)
  local automatic, automatic_r = mail_case('auto-generated')
  assert_untouched('auto-generated without allowlist', automatic, automatic_r)
  local pre_signed, pre_signed_r = mail_case(nil,nil,nil,nil,'DKIM-Signature')
  assert_untouched('already DKIM-signed', pre_signed, pre_signed_r)
  local arc_signed, arc_signed_r = mail_case(nil,nil,nil,nil,'ARC-Seal')
  assert_untouched('existing ARC chain', arc_signed, arc_signed_r)
  local empty_sender, empty_sender_r = mail_case(nil,'')
  empty_sender.get_from = function() return {{addr=''}} end
  assert_untouched('null envelope sender', empty_sender, empty_sender_r)
  -- Exact dedicated service identity only, explicitly opted in by root.
  system_sender_allowlist = {'service@example.test'}
  dofile('adapters/mailcow/rspamd/opensigweave.lua')
  status = 200
  local trusted_auto, trusted_auto_r = mail_case('auto-generated')
  assert(callback(trusted_auto) and trusted_auto_r.modified and not trusted_auto_r.pre_result,
    'allowlisted authenticated service sender must sign')
  local spoofed_auto, spoofed_auto_r = mail_case('auto-generated','service@example.test','other@example.test')
  assert_untouched('different authenticated principal', spoofed_auto, spoofed_auto_r)
  local foreign_auto, foreign_auto_r = mail_case('auto-generated','external@example.test','external@example.test')
  assert_untouched('unallowlisted automated sender', foreign_auto, foreign_auto_r)
  local user_calendar, user_calendar_r = mail_case(nil,'sender@example.test','sender@example.test')
  assert(callback(user_calendar) and user_calendar_r.modified,
    'normal authenticated SOGo user calendar submission remains eligible')
  system_sender_allowlist = nil
  dofile('adapters/mailcow/rspamd/opensigweave.lua')
  io.stderr:write('Synthetic system-mail classification fixtures passed\n')
end

do
  -- A Lua exception before HTTP and another inside the asynchronous callback must
  -- both be classified as technical failures of authenticated submission.
  local sync_crash, sync_crash_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  sync_crash.get_from = function() error('mock prefilter fault') end
  assert(callback(sync_crash) == false)
  assert(sync_crash_result.pre_result and sync_crash_result.pre_result.action == 'soft reject',
    'unexpected prefilter error must defer')
  local previous_response = response
  response = setmetatable({}, {__index=function() error('mock async callback fault') end})
  local async_crash, async_crash_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  assert(callback(async_crash))
  assert(async_crash_result.pre_result and async_crash_result.pre_result.action == 'soft reject',
    'unexpected callback error must defer')
  response = previous_response

  -- NONE and reply-disabled are intentional policy skips, not technical failures.
  response.html = ''
  local none, none_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  assert(callback(none) and not none_result.pre_result and not none_result.modified,
    'NONE policy must not tempfail')

  -- Signature-free Engine decisions are intentional, but a failed *cleanup*
  -- of a selector is a real mutation failure and must never be treated as signed.
  local marker_cleanup_t, marker_cleanup_r = task_case(
    'text/html; charset=utf-8','7bit',
    '<---[Sales]--[a1b2]--->', '<---[Sales]--[a1b2]--->', true)
  marker_cleanup_t.set_message = function() return false end
  local before_skip_success = signature_success_events
  assert(callback(marker_cleanup_t) and marker_cleanup_r.pre_result
    and marker_cleanup_r.pre_result.action == 'soft reject'
    and signature_success_events == before_skip_success,
    'failed marker removal on NONE must tempfail rather than issue a success receipt')

  response.html = '<b>OpenSigWeave Footer</b>'
  response.inject_on_replies = false
  local reply_skip, reply_skip_result = task_case('text/html; charset=utf-8','7bit','reply','reply',true,nil,true)
  assert(callback(reply_skip) and not reply_skip_result.pre_result and not reply_skip_result.modified,
    'explicit reply exclusion must not tempfail')
  response.inject_on_replies = true

  local valid, valid_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  assert(callback(valid))
  assert(valid_result.modified and not valid_result.pre_result, 'healthy submission must pass')
end

-- Public modes: disabled and enabled. Keep legacy aliases.
failure_policy = 'disabled'
dofile('adapters/mailcow/rspamd/opensigweave.lua')
status = 503
local disabled_task, disabled_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
assert(callback(disabled_task) and disabled_result.pre_result
  and disabled_result.pre_result.action == 'soft reject',
  'without a verified Off snapshot global Disabled cannot prove effective Disabled')
status = 200
local disabled_bad_mutation, disabled_bad_mutation_r = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
disabled_bad_mutation.set_message = function() return false end
assert(callback(disabled_bad_mutation) and disabled_bad_mutation_r.pre_result
  and disabled_bad_mutation_r.pre_result.action == 'soft reject',
  'Disabled must not accept possibly partially mutated mail')
status = 503
for _, mode in ipairs({'enabled','standard','tempfail'}) do
  failure_policy = mode
  dofile('adapters/mailcow/rspamd/opensigweave.lua')
  local t, r = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  assert(callback(t) and r.pre_result and r.pre_result.action == 'soft reject',
    mode .. ' must temporarily reject an engine failure')
end
failure_policy = 'enabled'
status = 200
dofile('adapters/mailcow/rspamd/opensigweave.lua')
local api_incompatible, api_incompatible_result = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
api_incompatible.get_text_parts = nil
assert(callback(api_incompatible) == false and api_incompatible_result.pre_result
  and api_incompatible_result.pre_result.action == 'soft reject'
  and not api_incompatible_result.modified,
  'missing Rspamd task APIs must reject authenticated signature processing before mutation')
local recovered, result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
assert(callback(recovered) and result.modified and not result.pre_result, 'enabled must pass a healthy message')
-- Managed installations must not continue with a missing controller runtime.
policy_file = '/etc/opensigweave-policy/policy.json'
runtime_sync_interval = 30
local old_runtime_preload = package.preload.opensigweave_runtime
local old_runtime_loaded = package.loaded.opensigweave_runtime
for _, runtime in ipairs({
  function() error('synthetic missing runtime module') end,
  function() return {} end,
}) do
  package.loaded.opensigweave_runtime = nil
  package.preload.opensigweave_runtime = runtime
  assert(not pcall(dofile, 'adapters/mailcow/rspamd/opensigweave.lua'),
    'managed controller runtime load or register failure must block module qualification')
end
package.preload.opensigweave_runtime = old_runtime_preload
package.loaded.opensigweave_runtime = old_runtime_loaded
runtime_sync_interval = nil
policy_file = nil
dofile('adapters/mailcow/rspamd/opensigweave.lua')
-- Exercise real adapter HTTP callback failure path with locally verified
-- domain-specific exemptions. It must not depend on OpenSigWeave availability.
local original_open = io.open
policy_file = '/etc/rspamd/local.d/opensigweave-domain-policy.json'
offline_policy_fixture = {
  format='opensigweave-domain-policy-v2',
  generated_at=os.time() - 3 * 86400,
  policy_version='a6d05536fe3c9096fe2f3bd552ceed4f53aca57e3e1666d67b6e4b551f4ac544',
  domains={ ['example.test']=false, ['required.test']=true },
}
io.open = function(path, mode)
  if path == policy_file then
    return {read=function() return 'OSW_OFFLINE_POLICY' end, close=function() end}
  end
  return original_open(path,mode)
end
failure_policy = 'enabled'
status = 503
dofile('adapters/mailcow/rspamd/opensigweave.lua')
-- Keep this local fixture scoped: Lua 5.1 limits simultaneously active
-- locals in the surrounding large integration-test chunk.
do
  local global_on, global_on_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  assert(callback(global_on) and global_on_result.pre_result
    and global_on_result.pre_result.action == 'soft reject',
    'global Enabled must reject even when sender domain is verified Off')
end
failure_policy = 'disabled'
dofile('adapters/mailcow/rspamd/opensigweave.lua')
local exempt, exempt_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
assert(callback(exempt) and not exempt_result.pre_result and not exempt_result.modified,
  'verified Off plus global Disabled must pass unchanged on HTTP failure')
local required, required_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
required.get_from = function() return {{addr='someone@REQUIRED.test'}} end
assert(callback(required) and required_result.pre_result
  and required_result.pre_result.action == 'soft reject',
  'domain On must reject engine failure despite global Disabled')
local unknown, unknown_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
unknown.get_from = function() return {{addr='other@unknown.test'}} end
assert(callback(unknown) and unknown_result.pre_result
  and unknown_result.pre_result.action == 'soft reject',
  'unknown domain must never silently become exempt')
status = 200
response.html = '<b>OpenSigWeave Footer</b>'
local healthy_exempt, healthy_exempt_result = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
assert(callback(healthy_exempt) and healthy_exempt_result.modified
  and not healthy_exempt_result.pre_result,
  'Off domain must still receive its normal signature while engine is healthy')
status = 503
-- Verify a 3-day outage does not expire a local v2 exemption.
local persisted, persisted_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
assert(callback(persisted) and not persisted_result.pre_result and not persisted_result.modified,
  'trusted Off with global Disabled must survive prolonged outage')

-- Domain-aware errors must treat malformed MIME as failures for On/unknown,
-- but verified Off permits an entirely unchanged technical-failure message.
local optional_large, optional_large_r = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
optional_large.get_size = function() return 50 * 1024 * 1024 + 1 end
assert(callback(optional_large) == false and not optional_large_r.pre_result
  and not optional_large_r.modified,
  'verified Off with global Disabled must pass oversized unmodified mail')
local required_large, required_large_r = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
required_large.get_from = function() return {{addr='someone@required.test'}} end
required_large.get_size = function() return 50 * 1024 * 1024 + 1 end
assert(callback(required_large) == false and required_large_r.pre_result
  and required_large_r.pre_result.action == 'soft reject',
  'required domain must reject unsafe MIME before Engine call')
local unknown_large, unknown_large_r = task_case(
  'text/html; charset=utf-8','7bit','hello','hello',true)
unknown_large.get_from = function() return {{addr='x@unknown.test'}} end
unknown_large.get_size = function() return 50 * 1024 * 1024 + 1 end
assert(callback(unknown_large) == false and unknown_large_r.pre_result
  and unknown_large_r.pre_result.action == 'soft reject',
  'unknown domain must never inherit an Off exception')

do
  -- An API failure must never rewrite even a plain message containing a selector.
  local tagged = '<---[Sales]--[a1b2]--->'
  local marked, marked_result = task_case('text/html; charset=utf-8','7bit', tagged, tagged, true)
  marked.get_header_count = function(_, field)
    return field:lower() == 'x-opensigweave-mode' and 1 or 0
  end
  marked.modify_header = function() marked_result.header_mutated = true end
  assert(callback(marked) and not marked_result.pre_result and not marked_result.modified
    and not marked_result.header_mutated,
    'verified-Off outage must retain original header, selector and body')
  offline_policy_fixture.domains['required.test']=false
  local tampered, tampered_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  tampered.get_from = function() return {{addr='someone@required.test'}} end
  assert(callback(tampered) and tampered_result.pre_result
    and tampered_result.pre_result.action == 'soft reject',
    'forged Off exemption for required domain fails digest verification')
  offline_policy_fixture.domains['required.test']=true
  offline_policy_fixture.policy_version='corrupt'
  local corrupted, corrupted_result = task_case('text/html; charset=utf-8','7bit','hello','hello',true)
  assert(callback(corrupted) and corrupted_result.pre_result
    and corrupted_result.pre_result.action == 'soft reject',
    'invalid local policy must never be treated as an exemption')
end
io.open = original_open
io.stderr:write('OpenSigWeave disabled/enabled/domain-specific fixtures passed\n')
