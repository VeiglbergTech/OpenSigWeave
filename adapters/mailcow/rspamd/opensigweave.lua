local rspamd_logger = require "rspamd_logger"
local rspamd_http = require "rspamd_http"
local ucl = require "ucl"
local rspamd_util = require "rspamd_util"
-- Resolve OpenSigWeave sibling modules from a dedicated root-owned read-only
-- directory mount. Keep the prior runtime path for rollback generations and
-- /etc/rspamd/lua as a fallback for existing Mailcow installations.
package.path = "/etc/osw-adapter/lua/?.lua;/etc/opensigweave-runtime/?.lua;" .. package.path .. ";/etc/rspamd/lua/?.lua"
local mime_rewriter = require "opensigweave_mime"
local sogo_quote = (function()
-- Locale-neutral recognition of SOGo forwarded headers and standard reply attribution.
-- Refuse decorative headings, HTML comments/attributes and uncertain nested markup.
local M = {}

local function valid_headers(tail, html)
    tail = tail:sub(1, 2000)
    if html then
        tail = tail:gsub('<[bB][rR][^>]*>', '\n')
            :gsub('</[pP][^>]*>', '\n'):gsub('</[dD][iI][vV][^>]*>', '\n')
            :gsub('<[^>]*>', '')
            :gsub('&nbsp;', ' '):gsub('&#160;', ' ')
    end
    local count, has_address, has_date = 0, false, false
    for line in (tail .. '\n'):gmatch('([^\n]*)\n') do
        line = line:gsub('^%s+', ''):gsub('%s+$', '')
        if line == '' then
            if count > 0 then break end
        else
            if #line > 400 then break end
            local label, value = line:match('^([^:]+):%s*(%S.*)$')
            if not label or #label > 64 then break end
            count = count + 1
            if value:find('@', 1, true) then has_address = true end
            if value:find('%d') then has_date = true end
        end
        if count >= 12 then break end
    end
    return has_address and (count >= 4 or (count >= 3 and has_date))
end

local void = {br=true, hr=true, img=true, meta=true, input=true, link=true,
              area=true, source=true, wbr=true}

-- Context scan keeps source offsets intact. HTML comments and quoted tag
-- attributes cannot establish a text boundary.
local function html_context(source, position)
    local stack, cursor = {}, 1
    while cursor < position do
        local left = source:find('<', cursor, true)
        if not left or left >= position then break end
        local last
        if source:sub(left, left + 3) == '<!--' then
            local close = source:find('-->', left + 4, true)
            if not close then return false end
            last = close + 2
        else
            local quote = nil
            for i = left + 1, math.min(#source, left + 4096) do
                local ch = source:sub(i, i)
                if quote then
                    if ch == quote then quote = nil end
                elseif ch == '"' or ch == "'" then
                    quote = ch
                elseif ch == '>' then
                    last = i
                    break
                end
            end
            if not last then return false end
            local raw = source:sub(left, last)
            local closing, name = raw:match('^<(/?)%s*([%a][%w%-]*)')
            if name then
                name = name:lower()
                if closing == '/' then
                    if #stack > 0 and stack[#stack].name == name then
                        table.remove(stack)
                    end
                elseif not void[name] and not raw:match('/%s*>$') then
                    stack[#stack + 1] = {name=name, opening=raw}
                end
            end
        end
        if last >= position then return false end
        cursor = last + 1
    end
    for _, node in ipairs(stack) do
        if node.name == 'script' or node.name == 'style'
            or node.name == 'textarea' or node.name == 'template' then return false end
    end
    for i = #stack, 1, -1 do
        if stack[i].name == 'p' then
            if i ~= #stack then return false end
            return stack[i].opening
        end
    end
    return nil
end

local function valid_heading(s, pos, html)
    if s:sub(pos, pos + 7) ~= '--------' or s:sub(pos + 8, pos + 8) == '-' then
        return nil
    end
    local end_start = s:find('--------', pos + 8, true)
    if not end_start or end_start > pos + 175 then return nil end
    local title = s:sub(pos + 8, end_start - 1)
    if not title:match('%S') or title:find('[\r\n<>]') then return nil end
    if title:find('^%s*%-') then return nil end
    local rest = s:sub(end_start + 8, end_start + 40)
    if html then
        if not rest:match('^%s*<[bB][rR][^>]*>') and not rest:match('^%s*</[pP]>')
            and not rest:match('^[\r\n]') then return nil end
    elseif not rest:match('[\r\n]') then
        return nil
    end
    if not valid_headers(s:sub(end_start + 8, end_start + 2200), html) then
        return nil
    end
    return true
end

function M.find(source, html)
    local start = 1
    while start <= #source do
        local pos = source:find('--------', start, true)
        if not pos then break end
        start = pos + 8
        local before = source:sub(math.max(1, pos - 80), pos - 1)
        local line_start
        if html then
            line_start = before:match('<[bB][rR][^>]*>%s*$') ~= nil
                or before:match('>%s*$') ~= nil
                or before:match('[\r\n]%s*$') ~= nil
        else
            line_start = pos == 1 or before:match('[\r\n][ \t]*$') ~= nil
        end
        if line_start and valid_heading(source, pos, html) then
            if html then
                local paragraph = html_context(source, pos)
                if paragraph ~= false then return pos, paragraph end
                return pos, false -- valid boundary, but unsafe to split HTML
            end
            return pos, nil
        end
    end
    return nil
end

-- SOGo standard replies localize every word of the introductory sentence.
-- Date + sender address + adjacent actual quote remain structurally verifiable.
function M.find_reply(source, html)
    if not html then
        local cursor = 1
        while cursor <= #source do
            local nl = source:find('\n', cursor, true)
            local line = source:sub(cursor, nl and (nl - 1) or #source)
            if #line <= 400 and line:match(':%s*$') and line:find('@', 1, true)
                and line:find('%d') then
                local following = source:sub((nl or #source) + 1, (nl or #source) + 800)
                if following:match('^[\r\n%s]*>') then return cursor end
            end
            if not nl then break end
            cursor = nl + 1
        end
        return nil
    end
    local cursor = 1
    while cursor <= #source do
        local block = source:find('<[bB][lL][oO][cC][kK][qQ][uU][oO][tT][eE][%s>]', cursor)
        if not block then break end
        cursor = block + 11
        local before = source:sub(math.max(1, block - 1000), block - 1)
        local decoded = before:gsub('<[bB][rR][^>]*>', '\n')
            :gsub('</[pP][^>]*>', '\n'):gsub('</[dD][iI][vV][^>]*>', '\n')
            :gsub('<[^>]*>', '')
        local last_line = decoded:gsub('%s+$', ''):match('([^\n]*)$') or ''
        if #last_line <= 400 and last_line:match(':%s*$')
            and last_line:find('@', 1, true) and last_line:find('%d') then
            local p_start = nil
            for at in before:gmatch('()<[pP][%s>]') do p_start = at end
            local source_start = math.max(1, block - #before)
            if p_start then
                local raw_start = source_start + p_start - 1
                local between = source:sub(raw_start, block - 1)
                if #between <= 700 and between:find('@', 1, true)
                    and between:find('%d') then
                    local context = html_context(source, raw_start)
                    if context ~= false then return raw_start, nil end
                end
            end
        end
    end
    return nil
end

function M.valid_html_marker(source, position)
    return html_context(source, position) ~= false
end

return M
end)()
local cid_rewriter = require "opensigweave_cid"
-- ==========================================
-- OPENSIGWEAVE CONFIGURATION
-- ==========================================
-- Runtime configuration is supplied by the Rspamd configuration section:
-- opensigweave { api_url = "..."; engine_api_key = "..."; timeout = 5.0; }
local module_options = rspamd_config:get_all_opt("opensigweave") or {}
-- Keep legacy three-module installations working without any offline policy
-- module. When opted in, a missing or invalid module must NOT exempt mail.
local domain_policy = nil
local domain_policy_unavailable = false
if module_options.domain_policy_file ~= nil then
    local loaded, candidate = pcall(require, "opensigweave_domain_policy")
    if loaded and type(candidate) == "table" and type(candidate.must_tempfail) == "function" then
        domain_policy = candidate
    else
        domain_policy_unavailable = true
        rspamd_logger.errx(rspamd_config,
            "OpenSigWeave: configured offline domain policy module is unavailable; technical failures will be temporarily rejected")
    end
end
local ENGINE_API_KEY = module_options.engine_api_key
-- The alternative file source is fixed to an external read-only OSW mount.
-- An arbitrary path or simultaneous inline key is never accepted.
if module_options.engine_api_key_file ~= nil then
    if ENGINE_API_KEY ~= nil
        or module_options.engine_api_key_file ~= "/etc/opensigweave-key/engine.key"
        or type(io) ~= "table" or type(io.open) ~= "function" then
        rspamd_logger.errx(rspamd_config, "OpenSigWeave: invalid protected Engine key configuration")
        return
    end
    local ok, key = pcall(function()
        local handle = io.open(module_options.engine_api_key_file, "rb")
        if not handle then return nil end
        local data = handle:read(4098)
        handle:close()
        if type(data) ~= "string" then return nil end
        if data:sub(-1) == "\n" then data = data:sub(1, -2) end
        if #data < 32 or #data > 4096 or data:find("[^!-~]") then return nil end
        return data
    end)
    if not ok or not key then
        rspamd_logger.errx(rspamd_config, "OpenSigWeave: protected Engine key unavailable or invalid")
        return
    end
    ENGINE_API_KEY = key
end
local API_URL_BASE = module_options.api_url
local REQUEST_TIMEOUT = tonumber(module_options.timeout) or 5.0
local INLINE_IMAGE_MODE = module_options.inline_images or "external"
if INLINE_IMAGE_MODE ~= "external" and INLINE_IMAGE_MODE ~= "cid" then
    rspamd_logger.errx(rspamd_config, "OpenSigWeave: invalid inline_images option; adapter disabled")
    return
end
-- Wire-MIME limits (MiB), kept at 50/50 unless explicitly configured.
-- Reject NaN, infinity, fractional/negative input and all values >100/125.
local MIB = 1024 * 1024
local function configured_mib(value, default, low, high)
    if value == nil then return default end
    if type(value) == "string" then
        if not value:match("^[1-9][0-9]*$") then return nil end
        value = tonumber(value)
    end
    if type(value) ~= "number" or value ~= value
        or value < low or value > high or value ~= math.floor(value) then
        return nil
    end
    return value
end

local input_mib = configured_mib(module_options.max_message_size_mib, 50, 1, 100)
local output_mib = configured_mib(module_options.max_output_size_mib,
    input_mib, input_mib or 1, 125)
if not input_mib or not output_mib or output_mib < input_mib then
    rspamd_logger.errx(rspamd_config,
        "OpenSigWeave: invalid MIME size configuration; require integer max_message_size_mib=1..100 and max_output_size_mib=input..125")
    return
end
local SIZE_LIMITS = {
    input_bytes = input_mib * MIB,
    output_bytes = output_mib * MIB,
}
-- The native Rspamd task:set_message(table) materializes all bytes in its
-- own task pool; refuse excessive Lua tables and oversized outputs first.
local MAX_OUTPUT_CHUNKS = 4096
local function checked_outgoing_size(message)
    if type(message) == "string" then
        return #message <= SIZE_LIMITS.output_bytes and #message or nil
    end
    if type(message) ~= "table" then return nil end
    local count = #message
    if count < 1 or count > MAX_OUTPUT_CHUNKS then return nil end
    for key in pairs(message) do
        if type(key) ~= "number" or key < 1 or key > count
            or key ~= math.floor(key) then return nil end
    end
    local size = 0
    for i = 1, count do
        local piece = message[i]
        local len
        if type(piece) == "string" then
            len = #piece
        elseif type(piece) == "userdata" then
            local ok, value = pcall(function() return piece:len() end)
            if ok then len = value end
        end
        if type(len) ~= "number" or len < 0 or len ~= math.floor(len)
            or len > SIZE_LIMITS.output_bytes - size then
            return nil
        end
        size = size + len
    end
    return size
end

local MAX_RESPONSE_SIZE = tonumber(module_options.max_response_size)
    or (INLINE_IMAGE_MODE == "cid" and 6291456 or 65536)
-- Enabled rejects technical failures; disabled allows them. Historical
-- standard and tempfail names remain accepted for existing installations.
local FAILURE_POLICY = module_options.failure_policy or "disabled"
-- This is an optional additional proof for the independent Submission
-- Milter. It does NOT add a third administrator-visible failure policy.
local SUBMISSION_RECEIPT_URL = module_options.submission_receipt_url
local SUBMISSION_RECEIPT_KEY = module_options.submission_receipt_key
-- Legacy names are accepted for upgrades only; the UI exposes Enabled/Disabled.
if FAILURE_POLICY == "fail_open" or FAILURE_POLICY == "none" then FAILURE_POLICY = "disabled" end
if FAILURE_POLICY == "tempfail" or FAILURE_POLICY == "standard"
    or FAILURE_POLICY == "strict" or FAILURE_POLICY == "light" then FAILURE_POLICY = "enabled" end
if FAILURE_POLICY ~= "disabled" and FAILURE_POLICY ~= "enabled" then
    rspamd_logger.errx(rspamd_config, "OpenSigWeave: invalid failure_policy; use enabled or disabled")
    return
end
-- When enabled, an incomplete receipt configuration must not be interpreted
-- as a successful signing path. The independent Milter will reject if a
-- receipt cannot be issued; existing installs without a gate are unchanged.
if SUBMISSION_RECEIPT_URL ~= nil or SUBMISSION_RECEIPT_KEY ~= nil then
    if FAILURE_POLICY ~= "enabled" or type(SUBMISSION_RECEIPT_URL) ~= "string"
        or not SUBMISSION_RECEIPT_URL:match("^https?://")
        or type(SUBMISSION_RECEIPT_KEY) ~= "string" or #SUBMISSION_RECEIPT_KEY < 32 then
        rspamd_logger.errx(rspamd_config,
            "OpenSigWeave: invalid independent submission receipt configuration")
        return
    end
end

local function should_tempfail(task)
    -- OR policy: global Enabled always rejects technical failures; global
    -- Disabled may pass only with a verified sender-domain Off snapshot.
    if FAILURE_POLICY == "enabled" then return true end
    if domain_policy_unavailable or not domain_policy then return true end
    -- An invalid/unexpected policy implementation must never create an exemption.
    local ok, required = pcall(domain_policy.must_tempfail, task, FAILURE_POLICY, module_options)
    return not ok or required ~= false
end

-- Logging accepts only fixed detail categories and bounded structure counts.
local SAFE_MIME_FIELD_SUBCODES = {
    MIME_FIELD_BOUNDARY_LIKE = true, MIME_FIELD_COLON_MISSING = true,
    MIME_FIELD_NAME_EMPTY = true, MIME_FIELD_NAME_TOO_LONG = true,
    MIME_FIELD_NAME_NON_FTEXT = true, MIME_FIELD_OTHER = true,
}
local SAFE_MIME_PREFIX_KINDS = {
    NONE = true, BARE = true, EXACT_PARENT = true,
    CLOSING_PARENT = true, PARTIAL_PARENT = true,
    PARENT_WITH_SUFFIX = true, PARENT_TRAILING_SPACE = true,
    PARENT_UNKNOWN = true, OTHER_BOUNDARY = true,
}
local SAFE_MIME_PREFIX_STRIPS = { NONE = true, BARE = true, PARENT = true }
local SAFE_MIME_BARE_GUARDS = {
    NONE = true, PART_UNSUPPORTED = true, RAW_PAIR_INVALID = true,
    PARSED_PAIR_INVALID = true, VALID_PAIR = true, VALID_HEADERS = true,
}
local SAFE_MIME_HEADER_NAME_CLASSES = {
    ABSENT = true, CT = true, CTE = true, CDISP = true, CID = true,
    CLENGTH = true, MIMEVERSION = true, OTHER = true, INVALID = true,
    FOLDED = true,
}
local SAFE_MIME_BARE_FRAMING = {
    UNKNOWN = true, NORMAL = true, BARE_CR = true, BLANK_LINE = true,
    MIXED_EOL = true,
}
local function bounded_mime_integer(n, low, high)
    return type(n) == "number" and n >= low and n <= high and n == math.floor(n)
end

local function technical_failure(task, reason, mutation_attempted, mime_reason, mime_part_index, mime_detail)
    local failure_id = rspamd_util.random_hex(8)
    if mime_reason ~= nil then
        -- Never log raw MIME parsing errors, headers, body text or exceptions.
        -- The same failure_id links this bounded code to the SMTP rejection.
        local safe_code = "MIME_REASON_UNKNOWN"
        if type(mime_rewriter.diagnostic_code) == "function" then
            local ok, code = pcall(mime_rewriter.diagnostic_code, mime_reason)
            if ok and type(code) == "string" and #code <= 64
                and code:match("^MIME_[A-Z0-9_]+$") then
                safe_code = code
            end
        end
        -- Only a validated Rspamd traversal index may appear in diagnostics.
        -- Never emit header names, header values, raw MIME or exception text.
        if type(mime_part_index) == "number"
            and mime_part_index >= 1 and mime_part_index <= 256
            and mime_part_index == math.floor(mime_part_index) then
            local safe_structure = ""
            if type(mime_detail) == "table"
                and SAFE_MIME_FIELD_SUBCODES[mime_detail.subcode]
                and bounded_mime_integer(mime_detail.line, 1, 65536)
                and bounded_mime_integer(mime_detail.lines, mime_detail.line, 65536)
                and bounded_mime_integer(mime_detail.raw_bytes, 1, 65536)
                and bounded_mime_integer(mime_detail.parsed_fields, 0, 256) then
                safe_structure = string.format(
                    " mime_subcode=%s mime_line=%d mime_lines=%d mime_raw_bytes=%d mime_parsed_fields=%d",
                    mime_detail.subcode, mime_detail.line, mime_detail.lines,
                    mime_detail.raw_bytes, mime_detail.parsed_fields)
                if mime_detail.subcode == "MIME_FIELD_BOUNDARY_LIKE"
                    and SAFE_MIME_PREFIX_KINDS[mime_detail.prefix_kind]
                    and SAFE_MIME_PREFIX_STRIPS[mime_detail.prior_strip]
                    and bounded_mime_integer(mime_detail.prefix_bytes, 0, 998)
                    and bounded_mime_integer(mime_detail.parent_bytes, 0, 70) then
                    safe_structure = safe_structure .. string.format(
                        " mime_prefix_kind=%s mime_prefix_bytes=%d mime_parent_bytes=%d mime_prior_strip=%s",
                        mime_detail.prefix_kind, mime_detail.prefix_bytes,
                        mime_detail.parent_bytes, mime_detail.prior_strip)
                    if mime_detail.prefix_kind == "BARE"
                        and SAFE_MIME_BARE_GUARDS[mime_detail.bare_guard] then
                        safe_structure = safe_structure
                            .. " mime_bare_guard=" .. mime_detail.bare_guard
                        if SAFE_MIME_HEADER_NAME_CLASSES[mime_detail.bare_raw_a]
                            and SAFE_MIME_HEADER_NAME_CLASSES[mime_detail.bare_raw_b]
                            and SAFE_MIME_HEADER_NAME_CLASSES[mime_detail.bare_parsed_a]
                            and SAFE_MIME_HEADER_NAME_CLASSES[mime_detail.bare_parsed_b]
                            and SAFE_MIME_BARE_FRAMING[mime_detail.bare_framing] then
                            safe_structure = safe_structure .. string.format(
                                " mime_bare_raw=%s_%s mime_bare_parsed=%s_%s mime_bare_framing=%s",
                                mime_detail.bare_raw_a, mime_detail.bare_raw_b,
                                mime_detail.bare_parsed_a, mime_detail.bare_parsed_b,
                                mime_detail.bare_framing)
                        end
                    end
                end
            end
            rspamd_logger.errx(task,
                "OpenSigWeave failure_id=%s reason=%s policy=%s mime_code=%s mime_part=%d%s",
                failure_id, reason, FAILURE_POLICY, safe_code, mime_part_index, safe_structure)
        else
            rspamd_logger.errx(task,
                "OpenSigWeave failure_id=%s reason=%s policy=%s mime_code=%s",
                failure_id, reason, FAILURE_POLICY, safe_code)
        end
    else
        rspamd_logger.errx(task, "OpenSigWeave failure_id=%s reason=%s policy=%s",
            failure_id, reason, FAILURE_POLICY)
    end
    -- Once a message mutation was attempted, a technical failure cannot
    -- safely accept a potentially partially rewritten email, even for Off.
    local defer = mutation_attempted or should_tempfail(task)
    if defer then
        local method_ok, set_pre_result = pcall(function() return task.set_pre_result end)
        if method_ok and type(set_pre_result) == "function" then
            local call_ok, result = pcall(set_pre_result, task, "soft reject",
                "OpenSigWeave: Your email could not be sent because the signature could not be applied. Please try again later. Error ID: "
                    .. failure_id, "opensigweave", nil, 3)
            if not call_ok or result == false then
                rspamd_logger.errx(task, "OpenSigWeave failure_id=%s reason=RSPAMD_REJECTION_API_FAILED", failure_id)
                error("OpenSigWeave: SMTP rejection capability failed")
            end
        else
            rspamd_logger.errx(task, "OpenSigWeave failure_id=%s reason=RSPAMD_TASK_API_INCOMPATIBLE", failure_id)
            error("OpenSigWeave: SMTP rejection capability unavailable")
        end
    end
    return true
end

-- Keep remote calls bounded even if an invalid value is supplied in configuration.
REQUEST_TIMEOUT = math.min(math.max(REQUEST_TIMEOUT, 0.5), 15.0)
MAX_RESPONSE_SIZE = math.min(math.max(math.floor(MAX_RESPONSE_SIZE), 1024),
    INLINE_IMAGE_MODE == "cid" and 8388608 or 1048576)

if type(ENGINE_API_KEY) ~= "string" or #ENGINE_API_KEY < 32 or ENGINE_API_KEY:match("^[Rr][Ee][Pp][Ll][Aa][Cc][Ee]_")
    or type(API_URL_BASE) ~= "string" or not API_URL_BASE:match("^https://") then
    rspamd_logger.errx(rspamd_config, "OpenSigWeave disabled: configure an HTTPS api_url and a unique engine_api_key (minimum 32 characters)")
    return
end

if API_URL_BASE:sub(-1) ~= "/" then
    API_URL_BASE = API_URL_BASE .. "/"
end

-- The old manually configured integration has no runtime interval. Only the
-- managed shell generation enables the primary-controller policy refresh.
if module_options.policy_sync_interval_seconds ~= nil then
    if not domain_policy then
        error("OpenSigWeave: required controller runtime policy capability unavailable")
    end
    local loaded, runtime = pcall(require, "opensigweave_runtime")
    if not loaded or type(runtime) ~= "table" or type(runtime.register) ~= "function" then
        error("OpenSigWeave: required controller runtime module unavailable")
    else
        local registered, enabled = pcall(runtime.register, rspamd_config, module_options, domain_policy)
        if not registered or not enabled then
            error("OpenSigWeave: required controller runtime capability qualification failed")
        end
    end
end

local function url_encode(value)
    return (value:gsub("([^%w%-_%.~])", function(char)
        return string.format("%%%02X", string.byte(char))
    end))
end

-- A receipt is delivered only after a fully successful signed/intentional
-- skip outcome. Both Rspamd modules missing => no receipt can be issued.
-- The last-in-chain independent Milter consumes it once before accepting mail.
local function submission_receipt(task, decision)
    if SUBMISSION_RECEIPT_URL == nil then return true end
    local ok_id, queue_id = pcall(task.get_queue_id, task)
    local ok_from, from = pcall(task.get_from, task, 1)
    local get_user_ok, get_user = pcall(function() return task.get_user end)
    local ok_user, user = false, nil
    if get_user_ok and type(get_user) == "function" then
        ok_user, user = pcall(get_user, task)
    end
    local sender = ok_from and type(from) == "table" and from[1] and from[1].addr
    if not ok_id or type(queue_id) ~= "string" or #queue_id > 64
        or not queue_id:match("^[A-Za-z0-9]+$")
        or not ok_user or type(user) ~= "string" or user == ""
        or not ok_from or type(sender) ~= "string" or sender == "" then
        technical_failure(task, "SUBMISSION_RECEIPT_IDENTITY_MISSING", true)
        return false
    end
    local body = "queue_id=" .. url_encode(queue_id)
        .. "&sender=" .. url_encode(sender)
        .. "&username=" .. url_encode(user)
        .. "&decision=" .. url_encode(decision)
    local ok, scheduled = pcall(rspamd_http.request, {
        url = SUBMISSION_RECEIPT_URL,
        task = task,
        method = 'POST',
        headers = {
            ['X-OSW-Receipt-Key'] = SUBMISSION_RECEIPT_KEY,
            ['Content-Type'] = 'application/x-www-form-urlencoded'
        },
        body = body,
        timeout = 3.0,
        max_size = 2048,
        no_ssl_verify = false,
        callback = function(err, code)
            if err or tonumber(code) ~= 204 then
                technical_failure(task, "SUBMISSION_RECEIPT_DELIVERY_FAILED", true)
            end
        end,
    })
    if not ok or not scheduled then
        technical_failure(task, "SUBMISSION_RECEIPT_NOT_SCHEDULED", true)
        return false
    end
    return true
end

local html_splitters = {
    -- Thunderbird wraps authored text and forwarded content in the SAME
    -- moz-forward-container. Split at the forwarded-message separator,
    -- never at the container opening (which would precede authored text).
    '%-%-+%s*[Ff]orwarded%s+[Mm]essage%s*%-%-+',
    '%-%-+%s*[Ww]eitergeleitete%s+[Nn]achricht%s*%-%-+',
    '<br[^>]*>[%s\r\n]*<br[^>]*>[%s\r\n]*<br[^>]*>[^<]*On .- wrote:',
    '<br[^>]*>[%s\r\n]*<br[^>]*>[^<]*On .- wrote:',
    '<br[^>]*>[%s\r\n]*[^<]*On .- wrote:',
    '<p[^>]*>&nbsp;</p>[%s\r\n]*On .- wrote:',
    -- SOGo also emits reply attribution after <br> or a non-breaking space.
    '<[bB][rR][^>]*>%s*Am%s+[^<]-schrieb%s+',
    '<[bB][rR][^>]*>%s*&nbsp;%s*Am%s+[^<]-schrieb%s+',
    '<[dD][iI][vV][^>]*>%s*&nbsp;%s*Am%s+[^<]-schrieb%s+',
    '<[pP][^>]*>%s*&nbsp;%s*Am%s+[^<]-schrieb%s+',
    -- SOGo places German reply attribution in its own element before the
    -- quoted blockquote. Inserting at blockquote would put our signature
    -- after "Am ... schrieb ..." and break reply chronology.
    '<[dD][iI][vV][^>]*>%s*Am%s+[^<]-schrieb%s+',
    '<[pP][^>]*>%s*Am%s+[^<]-schrieb%s+',
    '<[sS][pP][aA][nN][^>]*>%s*Am%s+[^<]-schrieb%s+',
    '<hr[^>]*>[%s\r\n]*<b>From:</b>',
    '<div[^>]*>[%s\r\n]*<hr[^>]*>[%s\r\n]*<b>From:</b>',
    '<div class="gmail_quote"', '<div class=3D"gmail_quote"',
    '<div class="quote"', '<div class=3D"quote"',
    '<blockquote[^>]*type="cite"', '<blockquote[^>]*type=3D"cite"',
    '<div class="moz%-cite%-prefix">', '<div class=3D"moz%-cite%-prefix">',
    '<hr tabindex="%-%d+"', '<hr tabindex=3D"%-%d+"',
    '<div id="divRplyFwdMsg"', '<div id=3D"divRplyFwdMsg"',
    '<div style="border:none;border%-top:solid', '<div style=3D"border:none;border%-top:solid',
    '<div data%-marker="__QUOTED_TEXT__"', '<div data%-marker=3D"__QUOTED_TEXT__"',
    '<div class="yahoo_quoted"', '<div class=3D"yahoo_quoted"',
    '<blockquote id="isReplyContent"', '<blockquote id=3D"isReplyContent"',
    '<span id="OLK_SRC_BODY_SECTION"', '<span id=3D"OLK_SRC_BODY_SECTION"',
    '<div class="ox-[0-9a-f]+-quote"', '<div class=3D"ox-[0-9a-f]+-quote"'
}

local plain_splitters = {
    -- Before forwarded headers, which may contain a misleading From/To
    -- pair and otherwise split a new signature into the header block.
    '\r?\n%-+%s*[Ff]orwarded%s+[Mm]essage%s*%-+',
    '\r?\n%-+%s*[Ww]eitergeleitete%s+[Nn]achricht%s*%-+',
    '\r?\nOn .- wrote:',
    '\r?\n[ \t]*Am[^\r\n]-schrieb%s+[^\r\n]-:',
    '\r?\nLe .- a écrit%s*:',
    '\r?\nEl .- escribió:',
    '\r?\n_+?\r?\nFrom: .-\r?\nTo: ',
    '\r?\nFrom: .-\r?\nTo: ',
    '\r?\n".-" %S+@%S+',
    '\r?\n> '
}

local function remove_deprecated_selector_markers(html)
    -- Both patterns require fixed literal field names. Avoid reconstructing
    -- an entire large HTML body through two gsubs when neither can match.
    if not html:find("OpenSigWeave:MODE=", 1, true)
        and not html:find("data-opensigweave-mode", 1, true) then
        return html
    end
    -- Remove only the control marker, never the containing element or its user content.
    html = html:gsub("<!%-%-%s*OpenSigWeave:MODE=[%a]+%s*%-%->", "")
    html = html:gsub("%s+data%-opensigweave%-mode%s*=%s*[\"'][%a]+[\"']", "")
    return html
end

local function find_signature_text_marker(task, is_reply)
    -- MIME text/plain and text/html are two representations, not two messages.
    -- The last authored marker is authoritative; prefer HTML when both exist.
    -- Markers in quoted history must never select the new signature.
    local last_html, last_plain = nil, nil
    local marker_prefix_found = false
    for _, part in ipairs(task:get_text_parts() or {}) do
        local data = part:get_content("raw_utf")
        local content = data and tostring(data) or ""
        if content ~= "" then
            local is_html = part:is_html()
            local quote_start = #content + 1
            for _, pattern in ipairs(is_html and html_splitters or plain_splitters) do
                local start_pos = string.find(content, pattern)
                if start_pos and start_pos < quote_start
                    and (not is_html or sogo_quote.valid_html_marker(content, start_pos)) then
                    quote_start = start_pos
                end
            end
            local sogo_forward = sogo_quote.find(content, is_html)
            local sogo_reply = sogo_quote.find_reply(content, is_html)
            for _, candidate in ipairs({sogo_forward, sogo_reply}) do
                if candidate and candidate < quote_start then quote_start = candidate end
            end
            if not (is_reply and quote_start == #content + 1) then
                local current = string.sub(content, 1, quote_start - 1)
                -- Encoded HTML text nodes are equivalent to literal markers.
                current = current:gsub("&lt;", "<"):gsub("&gt;", ">")
                if current:find("<%-%-%-%[") then marker_prefix_found = true end
                local last_in_part = nil
                for name, code in current:gmatch("<%-%-%-%[(.-)%]%-%-%[(.-)%]%-%-%->") do
                    last_in_part = { name = name, code = code }
                end
                if last_in_part then
                    if is_html then last_html = last_in_part else last_plain = last_in_part end
                end
            end
        end
    end
    local marker = last_html or last_plain
    if not marker then
        if marker_prefix_found then return { cleanup = true, valid = false, name = "", code = "" } end
        return nil
    end
    marker.raw = "<---[" .. marker.name .. "]--[" .. marker.code .. "]--->"
    marker.cleanup = true
    marker.valid = marker.name ~= "" and #marker.name <= 255
        and #marker.code == 4 and marker.code:match("^[%w][%w][%w][%w]$") ~= nil
    if not marker.valid then
        -- Keep the invalid last marker from falling back to an earlier selector.
        marker.name = ""
        marker.code = ""
        rspamd_logger.warnx(task, "OpenSigWeave: invalid final signature text marker")
    end
    return marker
end

local function inject_signature(task)
    local mutation_attempted = false
    local processing_failed = false
    local message_processed = false
    local function fail(reason, mime_reason, mime_part_index, mime_detail)
        processing_failed = true
        technical_failure(task, reason, mutation_attempted, mime_reason, mime_part_index, mime_detail)
    end
    local envfrom = task:get_from(1)
    local uname = task:get_user()
    if type(envfrom) ~= "table" or type(envfrom[1]) ~= "table"
        or type(envfrom[1].addr) ~= "string" or envfrom[1].addr == ""
        or type(uname) ~= "string" or uname == "" then return false end
    local class_reason = mime_rewriter.system_mail_skip_reason(task, module_options)
    if class_reason then
        -- This is an intentional unchanged skip, not a successful signature.
        rspamd_logger.infox(task, "OpenSigWeave: system mail not signed (%s)", class_reason)
        return false
    end
    local eligible, reason = mime_rewriter.preflight(task, SIZE_LIMITS)
    if not eligible then
        -- Only protected signed/encrypted/embedded content is a deliberate
        -- policy skip. Processing limits indicate an unsafe technical path:
        -- fail closed for required domains, but allow unchanged mail for Off.
        if reason == "signed, encrypted or embedded message" then
            submission_receipt(task, "protected_skip")
        else
            fail("MIME_PREFLIGHT_UNSAFE", reason)
        end
        rspamd_logger.infox(task, "OpenSigWeave: MIME preflight did not allow rewriting")
        return false
    end
    local original_headers = task:get_raw_headers()
    if original_headers and #original_headers > 256 * 1024 then
        fail("MESSAGE_HEADERS_TOO_LARGE")
        return false
    end

    local sender_email = tostring(envfrom[1].addr):lower()
    local subject = (type(task.get_subject) == "function" and task:get_subject())
        or task:get_header_raw("Subject")
    local is_forward = subject and (
        tostring(subject):lower():match("^%s*fw[d]?:") ~= nil
        or tostring(subject):lower():match("^%s*wg:") ~= nil
    )
    -- Forwards have no In-Reply-To header in many clients. Detect their
    -- subject so quote boundaries receive the same placement safeguards.
    local is_reply = task:get_header_raw('in-reply-to') ~= nil
        or task:get_header_raw('references') ~= nil
    local has_quoted_history = is_reply or is_forward

    -- Only authenticated submissions reach this point (task:get_user() is required above).
    -- A deprecated mode selector is ignored, but stripped so it cannot leak downstream.
    local deprecated_mode_header_count = task:get_header_count('X-OpenSigWeave-Mode')
    -- Defer mutation until a valid engine response: an outage must never
    -- remove even deprecated control headers from an exempt original email.
    local function remove_deprecated_mode_header()
        if deprecated_mode_header_count == 0 then return true end
        -- This can be a partial Milter mutation. Never announce success or
        -- accept unchanged if the mutation returns false or raises.
        mutation_attempted = true
        local ok, applied = pcall(function()
            return task:modify_header('X-OpenSigWeave-Mode', { remove = { 0 } })
        end)
        if not ok or applied == false then
            fail("CONTROL_HEADER_CLEANUP_FAILED")
            return false
        end
        return true
    end
    local signature_marker = find_signature_text_marker(task, has_quoted_history)

    local function remove_text_marker_from_message()
        if not signature_marker or not signature_marker.cleanup then return end
        -- Never mutate multipart boundaries or attachments with raw string replacement.
        local original_ct = task:get_header_raw("Content-Type")
        if original_ct and tostring(original_ct):lower():match("^%s*multipart/") then
            rspamd_logger.warnx(task, "OpenSigWeave: skipping raw marker cleanup for multipart MIME")
            return
        end
        local body_data = task:get_rawbody()
        local headers_data = task:get_raw_headers()
        local body = body_data and tostring(body_data) or ""
        local headers = headers_data and tostring(headers_data) or ""
        local function remove_literal_once(value, literal)
            if not literal or literal == "" then return value, false end
            local first, last, search = nil, nil, 1
            while true do
                local s, e = string.find(value, literal, search, true)
                if not s then break end
                first, last, search = s, e, e + 1
            end
            if not first then return value, false end
            return string.sub(value, 1, first - 1) .. string.sub(value, last + 1), true
        end
        local changed = false
        if signature_marker.raw then
            local remaining = body
            local removed
            repeat
                remaining, removed = remove_literal_once(remaining, signature_marker.raw)
                changed = changed or removed
            until true
            local escaped = signature_marker.raw:gsub("<", "&lt;"):gsub(">", "&gt;")
            repeat
                remaining, removed = remove_literal_once(remaining, escaped)
                changed = changed or removed
            until true
            local quoted_printable = signature_marker.raw:gsub("<", "=3C"):gsub(">", "=3E")
            repeat
                remaining, removed = remove_literal_once(remaining, quoted_printable)
                changed = changed or removed
            until true
            body = remaining
        else
            local cleaned, count = body:gsub("<%-%-%-%[[^\r\n]*", "")
            local escaped_cleaned, escaped_count = cleaned:gsub("&[lL][tT];%-%-%-%[[^\r\n]*", "")
            local qp_cleaned, qp_count = escaped_cleaned:gsub("=3[Cc]%-%-%-%[[^\r\n]*", "")
            if count + escaped_count + qp_count > 0 then body = qp_cleaned; changed = true end
        end
        if changed then
            mutation_attempted = true
            local ok, applied = pcall(task.set_message, task,
                headers:gsub("[\r\n]+$", "") .. "\r\n\r\n" .. body)
            if not ok or applied ~= true then
                fail("POLICY_SKIP_MARKER_CLEANUP_FAILED")
                return false
            end
        end
        return true
    end


    local function fail_api(reason)
        -- Technical API failures must leave original headers, MIME and
        -- user-authored selector markers unchanged for both On and Off.
        fail(reason)
    end

    local inline_assets = nil
    local cid_related_type = nil
    local function set_checked_message(message)
        -- Bound every output path before MIME wrapping or task mutation.
        if not checked_outgoing_size(message) then
            fail("MESSAGE_OUTPUT_RESOURCE_LIMIT")
            return false
        end
        if INLINE_IMAGE_MODE == "cid" and inline_assets and #inline_assets > 0 then
            local ok_cid, wrapped, related_type = pcall(
                cid_rewriter.wrap_chunks, task, message, inline_assets, SIZE_LIMITS)
            if not ok_cid or not wrapped then
                -- The wrapper returns a safe, bounded reason when it rejects
                -- malformed MIME. Do not log the message, base64 asset or
                -- arbitrary Lua exception (which could disclose content).
                local detail = "CID_WRAPPER_EXCEPTION"
                if ok_cid and type(wrapped) == "nil" and type(related_type) == "string" then
                    local known = {
                        ["missing outgoing message"] = true,
                        ["missing message header terminator"] = true,
                        ["invalid folded MIME header"] = true,
                        ["invalid outgoing MIME headers"] = true,
                        ["duplicate top-level MIME content type"] = true,
                        ["missing top-level MIME content type"] = true,
                        ["too many MIME parts"] = true,
                        ["invalid number of inline assets"] = true,
                        ["invalid managed CID image"] = true,
                        ["duplicate content ID"] = true,
                        ["inline assets exceed limit"] = true,
                        ["parsed MIME headers unavailable"] = true,
                        ["duplicate existing content ID headers"] = true,
                        ["invalid existing content ID"] = true,
                        ["existing content ID collision"] = true,
                        ["outgoing message exceeds MIME limit"] = true,
                        ["outgoing MIME headers exceed limit"] = true,
                        ["invalid outgoing MIME chunk"] = true,
                    }
                    detail = known[related_type] and related_type or "CID_WRAPPER_REJECTED"
                end
                if not ok_cid and type(wrapped) == "string" then
                    local line = wrapped:match("opensigweave_cid%.lua:(%d+):")
                    if line then detail = "CID_WRAPPER_EXCEPTION_LINE_" .. line end
                end
                rspamd_logger.errx(task, "OpenSigWeave CID wrap failure detail=%s", detail)
                fail("CID_MIME_REWRITE_FAILED")
                return false
            end
            message = wrapped
            cid_related_type = related_type
        end
        if not checked_outgoing_size(message) then
            fail("MESSAGE_OUTPUT_RESOURCE_LIMIT")
            return false
        end
        mutation_attempted = true
        local ok, applied = pcall(task.set_message, task, message)
        if not ok or applied ~= true then
            fail("MESSAGE_MUTATION_FAILED")
            return false
        end
        if not remove_deprecated_mode_header() then return false end
        message_processed = true
        return true
    end

    local function http_callback(err, code, body, headers)
        if err or code ~= 200 then
            -- The HTTP API may fail at transport, reverse proxy, auth or backend.
            -- Report only bounded status and presence of a transport error:
            -- err/body can include sensitive URLs, headers or message contents.
            local status_code = type(code) == "number" and code or tonumber(code)
            local safe_status = (status_code and status_code >= 100 and status_code <= 599)
                and tostring(status_code) or "unknown"
            local transport_error = err ~= nil and err ~= false and err ~= ""
            rspamd_logger.errx(task, "OpenSigWeave engine HTTP failure status=%s transport_error=%s",
                safe_status, tostring(transport_error))
            fail_api("ENGINE_HTTP_FAILURE")
            return
        end
        if type(body) ~= "string" then fail_api("ENGINE_INVALID_RESPONSE"); return end
        local ok_parser, parser = pcall(ucl.parser)
        if not ok_parser or not parser then fail_api("ENGINE_INVALID_RESPONSE"); return end
        local ok_parse, parsed = pcall(parser.parse_string, parser, body)
        if not ok_parse or not parsed then fail_api("ENGINE_INVALID_RESPONSE"); return end
        local ok_data, data = pcall(parser.get_object, parser)
        if not ok_data or type(data) ~= "table" then fail_api("ENGINE_INVALID_RESPONSE"); return end
        local html_sig = data.html
        if INLINE_IMAGE_MODE == "cid" and data.inline_assets ~= nil
            and type(data.inline_assets) ~= "table" then
            fail_api("ENGINE_INVALID_INLINE_IMAGES")
            return
        end
        if type(html_sig) ~= "string" or type(data.inject_on_replies) ~= "boolean"
            or (data.trim_whitespace ~= nil and type(data.trim_whitespace) ~= "boolean")
            or (data.strip_device_signatures ~= nil and type(data.strip_device_signatures) ~= "boolean") then
            fail_api("ENGINE_INVALID_RESPONSE")
            return
        end

        if INLINE_IMAGE_MODE == "cid" then
            inline_assets = data.inline_assets or {}
            if #inline_assets > 6 then fail_api("ENGINE_INVALID_INLINE_IMAGES"); return end
        end
        local inject_on_replies = data.inject_on_replies
        local trim_whitespace = data.trim_whitespace
        local strip_device_signatures = data.strip_device_signatures
        
        if trim_whitespace == nil then trim_whitespace = true end
        if strip_device_signatures == nil then strip_device_signatures = false end


        local content_type = task:get_header_raw("Content-Type")
        local multipart_message = content_type and tostring(content_type):lower():match("^%s*multipart/") ~= nil
        if not html_sig or html_sig == "" then
            if not remove_deprecated_mode_header() then return end
            if not remove_text_marker_from_message() then return end
            if not processing_failed then submission_receipt(task, "policy_skip") end
            return
        end

        if is_reply and not inject_on_replies then
            if not remove_deprecated_mode_header() then return end
            if not remove_text_marker_from_message() then return end
            rspamd_logger.infox(task, "OpenSigWeave: Reply detected, API flag is FALSE. Skipping.")
            if not processing_failed then submission_receipt(task, "policy_skip") end
            return
        end
        local function html_signature_to_plain(html)
            local plain = html
            plain = plain:gsub("<[aA]%s+([^>]*)>(.-)</[aA]>", function(attrs, label)
                local href = attrs:match('[Hh][Rr][Ee][Ff]%s*=%s*"([^"]+)"')
                    or attrs:match("[Hh][Rr][Ee][Ff]%s*=%s*'([^']+)'")
                local text = label:gsub("<[^>]+>", "")
                text = text:gsub("&nbsp;", " "):gsub("&amp;", "&"):gsub("&lt;", "<"):gsub("&gt;", ">")
                if not href or href == "" then return text end
                local lower_href = href:lower()
                if lower_href:sub(1, 7) == "mailto:" then
                    local target = href:sub(8)
                    if text == "" then return target end
                    if text:lower() == target:lower() then return text end
                    return text .. " (" .. target .. ")"
                end
                if text == "" or text == href then return href end
                return text .. " (" .. href .. ")"
            end)
            return plain:gsub("<[bB][rR][^>]*>", "\n")
                :gsub("<[pP][^>]*>", "\n")
                :gsub("<[lL][iI][^>]*>", "\n- ")
                :gsub("<[^>]+>", "")
                :gsub("&nbsp;", " ")
                :gsub("&amp;", "&")
                :gsub("&lt;", "<")
                :gsub("&gt;", ">")
        end

        local plain_sig = html_signature_to_plain(html_sig)

        -- Use Rspamd's MIME/charset decoding for flat messages as well.
        -- Hand-decoding base64/quoted-printable is insufficient for ISO-8859
        -- and malformed transfer encodings must not be passed through as text.
        local function decoded_flat_body(expect_html)
            local text_parts = task:get_text_parts() or {}
            if #text_parts ~= 1 or text_parts[1]:is_html() ~= expect_html then
                return nil
            end
            local utf = text_parts[1]:get_content("raw_utf")
            return utf and tostring(utf) or nil
        end

        local function clean_trailing_html(html)
            if not trim_whitespace then return html end
            -- Only strip QP soft breaks if one is actually present. The
            -- body is decoded UTF-8 here and often has no '=' sequences;
            -- an unneeded gsub would allocate another full Lua string.
            if html:find("=\r\n", 1, true) or html:find("=\n", 1, true) then
                html = html:gsub("=\r?\n", "")
            end
            -- Every remaining transformation below is end-anchored. Its
            -- suffix ends in whitespace, '=', '0', '>', or UTF-8 NBSP's
            -- terminal byte 160. No matching suffix => no full-body passes.
            if not html:sub(-1):match("[%s=>0\194\160]") then return html end
            local prev
            repeat
                prev = html
                html = html:gsub("[%s\r\n]+$", "")
                html = html:gsub("=20$", "")
                html = html:gsub("=C2=A0$", "")
                html = html:gsub("\194\160$", "")
                html = html:gsub("=$", "")
                
                html = html:gsub("<br[^>]*>[%s\r\n]*$", "")
                html = html:gsub("<br[^>]*>[%s\r\n]*</[dD][iI][vV]>$", "</div>")
                html = html:gsub("<br[^>]*>[%s\r\n]*</[pP]>$", "</p>")
                
                -- The NextCloud / Horde whitespace fixes:
                -- Catch standard empty paragraphs, HTML entity NBSP, and raw UTF-8 (\194\160) NBSP
                html = html:gsub("<[pP][^>]*>[%s\r\n]*</[pP]>$", "")
                html = html:gsub("<[pP][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[pP]>$", "")
                html = html:gsub("<[pP][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[pP]>$", "")
                
                html = html:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*</[dD][iI][vV]>$", "")
                html = html:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*&nbsp;[%s\r\n]*</[dD][iI][vV]>$", "")
                html = html:gsub("<[dD][iI][vV][^>]*>[%s\r\n]*\194\160[%s\r\n]*</[dD][iI][vV]>$", "")
                
                html = html:gsub("</div>[%s\r\n]*<br[^>]*>[%s\r\n]*$", "</div>")
            until html == prev
            return html
        end

        local function clean_trailing_plain(plain)
            if not trim_whitespace then return plain end
            if plain:find("=\r\n", 1, true) or plain:find("=\n", 1, true) then
                plain = plain:gsub("=\r?\n", "")
            end
            -- Exactly the same suffix-preserving early exit as HTML, except
            -- no tag-ending '>' is ever removed in the plain cleaner.
            if not plain:sub(-1):match("[%s=0\194\160]") then return plain end
            local prev
            repeat
                prev = plain
                plain = plain:gsub("[%s\r\n]+$", "")
                plain = plain:gsub("=20$", "")
                plain = plain:gsub("=C2=A0$", "")
                plain = plain:gsub("\194\160$", "")
                plain = plain:gsub("=$", "")
                plain = plain:gsub("\194\160[%s\r\n]*$", "")
            until plain == prev
            return plain
        end

        local function first_quote_boundary(payload, splitters)
            local earliest, paragraph = nil, nil
            local is_html = splitters == html_splitters
            for _, pattern in ipairs(splitters) do
                local position = string.find(payload, pattern)
                if position and (not earliest or position < earliest)
                    and (not is_html or sogo_quote.valid_html_marker(payload, position)) then
                    earliest = position
                end
            end
            local sogo_forward, sogo_paragraph = sogo_quote.find(payload, is_html)
            if sogo_forward and (not earliest or sogo_forward < earliest) then
                earliest, paragraph = sogo_forward, sogo_paragraph
            end
            local reply_start, reply_paragraph = sogo_quote.find_reply(payload, is_html)
            if reply_start and (not earliest or reply_start < earliest) then
                earliest, paragraph = reply_start, reply_paragraph
            end
            -- Return the independent structural results as well, so callers
            -- need not run SOGo source scans again on the identical payload.
            return earliest, paragraph, sogo_forward ~= nil, reply_start ~= nil
        end

        local function splice_body_logic(decoded_payload, splitters, signature, is_html, quote_hint)
            local spliced = decoded_payload
            local success = false

            -- Cache only within this single decoded part. The cache is keyed
            -- by the exact payload: marker or device-footer removal changes
            -- its value, automatically invalidating previous quote positions.
            -- We retain the full SOGo parser/HTML-context validation.
            local scanned_payload, scan_start, scan_paragraph, scan_forward, scan_reply
            local function quote_context(payload)
                if scanned_payload ~= payload then
                    scanned_payload = payload
                    scan_start, scan_paragraph, scan_forward, scan_reply =
                        first_quote_boundary(payload, splitters)
                end
                return scan_start, scan_paragraph, scan_forward, scan_reply
            end

            -- A reprocessed mail that already carries the actual selected
            -- signature in its newly authored portion must not get a second
            -- identical copy. Quoted history alone never suppresses insertion.
            local probe = signature:gsub("^%s+", ""):gsub("%s+$", "")
            if #probe >= 12 then
                local authored_end = quote_hint or quote_context(spliced) or (#spliced + 1)
                -- A literal candidate must appear in the authored prefix
                -- before any slice/HTML comment filtering is required.
                -- This avoids copying large bodies for the usual no-match case.
                local candidate = spliced:find(probe, 1, true)
                if candidate and candidate < authored_end then
                    local authored
                    if is_html then
                        -- HTML comments are invisible, user-controlled content.
                        -- A copied signature inside one must never count as a
                        -- visible, previously injected signature.
                        authored = spliced:sub(1, authored_end - 1)
                        authored = authored:gsub("<!%-%-[%s%S]-%-%->", "")
                    else
                        -- The candidate is already proven to be authored.
                        -- No extra full-prefix copy is necessary for plain text.
                        authored = spliced
                    end
                    if authored:find(probe, 1, true) then
                        rspamd_logger.infox(task, "OpenSigWeave: selected signature already present in authored content")
                        return decoded_payload, false
                    end
                end
            end

            -- Insert at the LAST authored marker, regardless of whether earlier
            -- markers select the same signature or a different one. Earlier
            -- markers remain literal text. The engine validates the selected
            -- (HTML-preferred) marker's four-character checksum.
            if signature_marker and signature_marker.valid then
                local authored_end = quote_hint or quote_context(spliced) or (#spliced + 1)
                local last_start, last_after = nil, nil
                local function consider(pattern)
                    -- Scan the existing string without allocating an authored
                    -- prefix copy. A match must end before quoted history:
                    -- a marker crossing that boundary remains untrusted.
                    for start_pos, _, _, after_pos in spliced:gmatch(pattern) do
                        if start_pos >= authored_end then break end
                        if after_pos <= authored_end
                            and (not last_start or start_pos > last_start) then
                            last_start, last_after = start_pos, after_pos
                        end
                    end
                end
                consider("()<%-%-%-%[(.-)%]%-%-%[(.-)%]%-%-%->()")
                if is_html then
                    consider("()&lt;%-%-%-%[(.-)%]%-%-%[(.-)%]%-%-%-&gt;()")
                end
                if last_start then
                    local replaced = spliced:sub(1, last_start - 1) .. signature .. spliced:sub(last_after)
                    if strip_device_signatures then
                        replaced = replaced:gsub("\\r?\\n[Ss]ent from my [^\\r\\n<]+", "")
                        replaced = replaced:gsub("\\r?\\n[Gg]et Outlook for [^\\r\\n<]+", "")
                        replaced = replaced:gsub("<[bB][rR]%s*/?>[Ss]ent from my [^<]+", "")
                        replaced = replaced:gsub("<[bB][rR]%s*/?>[Gg]et Outlook for [^<]+", "")
                    end
                    replaced = is_html and clean_trailing_html(replaced) or clean_trailing_plain(replaced)
                    rspamd_logger.infox(task, "OpenSigWeave: replaced last explicit signature text marker")
                    return replaced, true
                end
            elseif signature_marker and signature_marker.cleanup then
                local removed = false
                if signature_marker.raw then
                    local function remove_last(value, literal)
                        local first, last, cursor = nil, nil, 1
                        while true do
                            local s, e = string.find(value, literal, cursor, true)
                            if not s then break end
                            first, last, cursor = s, e, e + 1
                        end
                        if not first then return value, false end
                        return value:sub(1, first - 1) .. value:sub(last + 1), true
                    end
                    spliced, removed = remove_last(spliced, signature_marker.raw)
                    if is_html and not removed then
                        local escaped = signature_marker.raw:gsub("<", "&lt;"):gsub(">", "&gt;")
                        spliced, removed = remove_last(spliced, escaped)
                    end
                else
                    local cleaned, count = spliced:gsub("<%-%-%-%[[^\r\n]*", "")
                    local escaped_cleaned, escaped_count = cleaned:gsub("&[lL][tT];%-%-%-%[[^\r\n]*", "")
                    local qp_cleaned, qp_count = escaped_cleaned:gsub("=3[Cc]%-%-%-%[[^\r\n]*", "")
                    spliced = qp_cleaned
                    removed = count + escaped_count + qp_count > 0
                end
                if removed then rspamd_logger.infox(task, "OpenSigWeave: removed unused signature text marker") end
            end

            if strip_device_signatures then
                spliced = spliced:gsub("\r?\n[Ss]ent from my [^\r\n<]+", "")
                spliced = spliced:gsub("\r?\n[Gg]et Outlook for [^\r\n<]+", "")
                spliced = spliced:gsub("<[bB][rR]%s*/?>[Ss]ent from my [^<]+", "")
                spliced = spliced:gsub("<[bB][rR]%s*/?>[Gg]et Outlook for [^<]+", "")
            end

            local html_spacer_top = '\n<br clear="all"><br>\n<div style="display:block; clear:both;">\n'
            local html_spacer_bottom = '\n</div>\n<br>\n'

            -- Do not rely on localized Subject prefixes (Fw:/WG:/etc).
            -- A validated structural SOGo forward/reply is sufficient proof.
            local best_s, paragraph, structural_forward, structural_reply =
                quote_context(spliced)
            if has_quoted_history or structural_forward or structural_reply then
                if quote_hint then best_s, paragraph = quote_hint, nil end
                if is_html and paragraph == false then
                    error("Unsafe nested HTML at verified SOGo quote boundary")
                end

                if best_s then
                    local before = string.sub(spliced, 1, best_s - 1)
                    local after = string.sub(spliced, best_s)

                    if is_html then
                        before = clean_trailing_html(before)
                        if paragraph then
                            before = before .. "</p>"
                            after = paragraph .. after
                        else
                            after = after:gsub("^([%s\r\n]*<[bB][rR]%s*/?>)+", "")
                        end
                        
                        local clean_sig = trim_whitespace and clean_trailing_html(signature):gsub("^[%s\r\n]+", "") or signature
                        spliced = before .. html_spacer_top .. clean_sig .. html_spacer_bottom .. after
                    else
                        before = clean_trailing_plain(before)
                        local clean_sig = trim_whitespace and clean_trailing_plain(signature):gsub("^[%s\r\n]+", "") or signature
                        after = trim_whitespace and after:gsub("^[%s\r\n]+", "") or after
                        
                        spliced = before .. "\r\n\r\n" .. clean_sig .. "\r\n\r\n" .. after
                    end
                    success = true
                    rspamd_logger.infox(task, "OpenSigWeave: Successfully injected inline reply signature.")
                end
            end

            if not success then
                if is_html then
                    local last_body_s = nil
                    for s in string.gmatch(spliced, "()</[bB][oO][dD][yY]>") do last_body_s = s end

                    if last_body_s then
                        local before = string.sub(spliced, 1, last_body_s - 1)
                        local after = string.sub(spliced, last_body_s)
                        before = clean_trailing_html(before)
                        local clean_sig = trim_whitespace and clean_trailing_html(signature):gsub("^[%s\r\n]+", "") or signature
                        
                        spliced = before .. html_spacer_top .. clean_sig .. html_spacer_bottom .. after
                    else
                        local clean_sig = trim_whitespace and clean_trailing_html(signature):gsub("^[%s\r\n]+", "") or signature
                        spliced = clean_trailing_html(spliced) .. html_spacer_top .. clean_sig .. html_spacer_bottom
                    end
                else
                    local clean_sig = trim_whitespace and clean_trailing_plain(signature):gsub("^[%s\r\n]+", "") or signature
                    spliced = clean_trailing_plain(spliced) .. "\r\n\r\n" .. clean_sig .. "\r\n"
                end
                success = true
                rspamd_logger.infox(task, "OpenSigWeave: Successfully appended new email signature to bottom.")
            end
            return spliced, success
        end

        -- Do not fetch/stringify task:get_rawbody() here. Multipart MIME
        -- serialization reads it through bounded rspamd_text views itself;
        -- flat text/html is decoded via task:get_text_parts().
        local ct_raw = task:get_header_raw('Content-Type')
        local ct_header = ct_raw and tostring(ct_raw):lower() or ""
        
        local is_multipart = ct_header:match("^%s*multipart/") ~= nil
        local is_flat_plain = not is_multipart and (ct_header == "" or string.find(ct_header, "text/plain") ~= nil)
        local is_flat_html = not is_multipart and string.find(ct_header, "text/html", 1, true) ~= nil

        -- Only flat text messages need an editable Lua header string.
        -- Multipart messages retain opaque task-owned headers in the MIME writer.
        local raw_headers = ""
        if is_flat_plain or is_flat_html then
            local raw_headers_data = task:get_raw_headers()
            raw_headers = raw_headers_data and tostring(raw_headers_data) or ""
        end

        if is_flat_plain then
            rspamd_logger.errx(task, "OpenSigWeave: Upgrading Flat text/plain to multipart/alternative.")
            
            local enc_raw = task:get_header_raw('Content-Transfer-Encoding')
            local encoding = (enc_raw and tostring(enc_raw) or "7bit"):lower()
            
            local decoded = decoded_flat_body(false)
            if not decoded then
                fail("FLAT_TEXT_DECODE_FAILED")
                return
            end

            decoded = decoded:gsub("^[%s\r\n]+", ""):gsub("[%s\r\n]+$", "")

            local ok_plain, spliced_plain = pcall(splice_body_logic, decoded, plain_splitters, plain_sig, false)
            if not ok_plain then fail("PLAIN_QUOTE_PLACEMENT_FAILED"); return end

            local html_prefix = "<!DOCTYPE html>\n<html>\n<body>\n"
            local function escape_plain_as_html(text)
                return text:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub("\r?\n", "<br>\n")
            end
            -- Keep both alternatives aligned. Detect the quote in the *original*
            -- plain reply before HTML escaping changes its structure.
            local plain_quote = first_quote_boundary(decoded, plain_splitters)
            local html_quote = nil
            local escaped_body
            if plain_quote then
                local authored_html = escape_plain_as_html(decoded:sub(1, plain_quote - 1))
                escaped_body = authored_html .. escape_plain_as_html(decoded:sub(plain_quote))
                html_quote = #html_prefix + #authored_html + 1
            else
                escaped_body = escape_plain_as_html(decoded)
            end
            local html_body = html_prefix .. escaped_body .. "\n</body>\n</html>"
            local ok_html, spliced_html = pcall(splice_body_logic, html_body, html_splitters, html_sig, true, html_quote)
            if not ok_html then fail("HTML_QUOTE_PLACEMENT_FAILED"); return end

            local boundary = "----OpenSigWeaveAlt" .. rspamd_util.random_hex(12)
            
            local qp_plain = tostring(rspamd_util.encode_qp(spliced_plain, 76) or spliced_plain):gsub("[%s\r\n]+$", "")
            local qp_html = tostring(rspamd_util.encode_qp(spliced_html, 76) or spliced_html):gsub("[%s\r\n]+$", "")

            -- Rspamd 4.2.3 task:set_message(table) accepts mixed chunks.
            -- Keep the (potentially large) encoded plain and HTML alternatives
            -- independent until native assembly instead of concatenating an
            -- additional full-size Lua message string.
            local new_multipart_chunks = {
                "--" .. boundary .. "\r\n",
                "Content-Type: text/plain; charset=utf-8\r\n"
                    .. "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
                qp_plain, "\r\n",
                "--" .. boundary .. "\r\n",
                "Content-Type: text/html; charset=utf-8\r\n"
                    .. "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
                qp_html, "\r\n",
                "--" .. boundary .. "--\r\n",
            }

            local new_headers_str = ""
            local skip_mode = false
            local has_ct = false
            local has_cte = false

            for line in raw_headers:gmatch("([^\n]*\n?)") do
                if line == "" then break end
                
                local is_new_header = line:match("^[A-Za-z0-9%-]+:")
                
                if is_new_header then
                    if line:match("^[Cc][Oo][Nn][Tt][Ee][Nn][Tt]%-[Tt][Yy][Pp][Ee]:") then
                        skip_mode = true
                        new_headers_str = new_headers_str .. 'Content-Type: multipart/alternative; boundary="' .. boundary .. '"\r\n'
                        has_ct = true
                    elseif line:match("^[Cc][Oo][Nn][Tt][Ee][Nn][Tt]%-[Tt][Rr][Aa][Nn][Ss][Ff][Ee][Rr]%-[Ee][Nn][Cc][Oo][Dd][Ii][Nn][Gg]:") then
                        skip_mode = true
                        new_headers_str = new_headers_str .. 'Content-Transfer-Encoding: 7bit\r\n'
                        has_cte = true
                    else
                        skip_mode = false
                        new_headers_str = new_headers_str .. line
                    end
                else
                    if not skip_mode then
                        new_headers_str = new_headers_str .. line
                    end
                end
            end

            if not has_ct then
                new_headers_str = new_headers_str .. 'Content-Type: multipart/alternative; boundary="' .. boundary .. '"\r\n'
            end
            if not has_cte then
                new_headers_str = new_headers_str .. 'Content-Transfer-Encoding: 7bit\r\n'
            end
            
            new_headers_str = new_headers_str:gsub("[\r\n]+$", "")
            
            local full_msg = {new_headers_str, "\r\n\r\n"}
            for _, chunk in ipairs(new_multipart_chunks) do
                full_msg[#full_msg + 1] = chunk
            end
            if not set_checked_message(full_msg) then return end
            
            local reply_ok, applied = pcall(task.set_milter_reply, task, {
                remove_headers = {
                    ['Content-Type'] = 0,
                    ['Content-Transfer-Encoding'] = 0
                },
                add_headers = {
                    ['Content-Type'] = { value = cid_related_type or ('multipart/alternative; boundary="' .. boundary .. '"'), order = 1 },
                    ['Content-Transfer-Encoding'] = { value = '7bit', order = 1 }
                }
            })
            if not reply_ok or applied == false then fail("MILTER_REPLY_FAILED") end
            
        elseif is_flat_html then
            local enc_raw = task:get_header_raw('Content-Transfer-Encoding')
            local encoding = (enc_raw and tostring(enc_raw) or "7bit"):lower()
            local decoded = decoded_flat_body(true)
            if not decoded then
                fail("FLAT_HTML_DECODE_FAILED")
                return
            end
            decoded = remove_deprecated_selector_markers(decoded)
            local ok_html, spliced_html = pcall(splice_body_logic, decoded, html_splitters, html_sig, true)
            if not ok_html then fail("HTML_QUOTE_PLACEMENT_FAILED"); return end
            local encoded_html = tostring(rspamd_util.encode_qp(spliced_html, 76) or spliced_html)
            local kept_headers, dropping_cte = {}, false
            for line in raw_headers:gmatch("([^\n]*\n?)") do
                if line == "" then break end
                if line:match("^[A-Za-z0-9%-]+:") then
                    local field = line:lower()
                    dropping_cte = field:match("^content%-transfer%-encoding:") ~= nil
                        or field:match("^content%-type:") ~= nil
                end
                if not dropping_cte then kept_headers[#kept_headers + 1] = line end
            end
            local new_headers = table.concat(kept_headers):gsub("[\r\n]+$", "")
            if not set_checked_message({
                new_headers,
                "\r\nContent-Type: text/html; charset=utf-8\r\n"
                    .. "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
                encoded_html,
            }) then return end
            local reply_ok, applied = pcall(task.set_milter_reply, task, {
                remove_headers = { ['Content-Type'] = 0, ['Content-Transfer-Encoding'] = 0 },
                add_headers = {
                    ['Content-Type'] = { value = cid_related_type or 'text/html; charset=utf-8', order = 1 },
                    ['Content-Transfer-Encoding'] = { value = cid_related_type and '7bit' or 'quoted-printable', order = 1 }
                }
            })
            if not reply_ok or applied == false then fail("MILTER_REPLY_FAILED") end
        elseif is_multipart then
            -- Rspamd parses MIME boundaries; only decoded text is passed to the
            -- existing reply-placement algorithm. Attachments are unchanged.
            local already_present = false
            local rewrite_ok, message, changed_or_reason, failing_part_index, failing_part_detail = pcall(mime_rewriter.rewrite, task, function(decoded, is_html)
                if is_html then decoded = remove_deprecated_selector_markers(decoded) end
                local rewritten, inserted = splice_body_logic(decoded,
                    is_html and html_splitters or plain_splitters,
                    is_html and html_sig or plain_sig, is_html)
                if not inserted and rewritten == decoded then already_present = true end
                return rewritten
            end, SIZE_LIMITS)
            if not rewrite_ok then
                -- A Lua exception can contain message data. Never print it.
                fail("MULTIPART_REWRITE_EXCEPTION", "MIME_REWRITE_EXCEPTION")
            elseif message then
                if not set_checked_message(message) then return end
                -- The Rspamd Milter replaces the message body separately from
                -- envelope headers. When CID wraps an existing multipart root,
                -- the outer Content-Type must follow that new MIME structure.
                if cid_related_type then
                    local reply_ok, applied = pcall(task.set_milter_reply, task, {
                        remove_headers = { ['Content-Type'] = 0 },
                        add_headers = {
                            ['Content-Type'] = { value = cid_related_type, order = 1 }
                        }
                    })
                    if not reply_ok or applied == false then
                        fail("CID_MILTER_HEADER_UPDATE_FAILED")
                        return
                    end
                end
                rspamd_logger.infox(task, "OpenSigWeave: rewritten %s multipart MIME text parts", changed_or_reason)
            elseif changed_or_reason ~= "no editable text was changed" or not already_present then
                -- Preserve the exact internal reason for allowlisted code mapping.
                -- Arbitrary text cannot be emitted by the diagnostic logger.
                fail("MULTIPART_REWRITE_FAILED", changed_or_reason, failing_part_index, failing_part_detail)
            else
                if not remove_deprecated_mode_header() then return end
                rspamd_logger.infox(task, "OpenSigWeave: existing signature retained")
                if not processing_failed then submission_receipt(task, "already_signed") end
                return
            end
        else
            fail("UNSUPPORTED_MESSAGE_TYPE")
        end
        if not processing_failed and message_processed then
            -- Do not emit positive processing evidence before the required
            -- final Milter header update has actually succeeded.
            rspamd_logger.infox(task, "OpenSigWeave processing_success adapter=rspamd")
            submission_receipt(task, "signed")
        end
    end

    -- Rspamd invokes this after the asynchronous HTTP request; exceptions here
    -- would otherwise bypass the enabled failure policy and permit unsigned mail.
    local function guarded_http_callback(err, code, body, headers)
        local ok = pcall(http_callback, err, code, body, headers)
        if not ok then
            fail("ENGINE_CALLBACK_EXCEPTION")
        end
    end

    local request_headers = { ['X-Engine-Key'] = ENGINE_API_KEY }
    if INLINE_IMAGE_MODE == "cid" then
        request_headers['X-OpenSigWeave-Inline-Images'] = "cid"
        -- The additional capability header is ignored by older Engines. The
        -- existing CID header keeps backward-compatible transport behavior.
        if module_options.runtime_installation_id ~= nil then
            request_headers['X-OpenSigWeave-Domain-Images'] = "1"
        end
    end
    if signature_marker then
        request_headers['X-OpenSigWeave-Signature'] = signature_marker.name or ""
        request_headers['X-OpenSigWeave-Signature-Code'] = signature_marker.code or ""
    end

    local request_ok, scheduled = pcall(rspamd_http.request, {
        url = API_URL_BASE .. url_encode(sender_email),
        task = task,
        method = 'GET',
        headers = request_headers,
        timeout = REQUEST_TIMEOUT,
        max_size = MAX_RESPONSE_SIZE,
        no_ssl_verify = false,
        callback = guarded_http_callback
    })

    if not request_ok or not scheduled then
        fail("ENGINE_REQUEST_NOT_SCHEDULED")
    end
    return true
end

-- Guard synchronous prefilter errors too. Authenticate before reporting a failure:
-- inbound unauthenticated mail must never inherit the submission-only policy.
local REQUIRED_TASK_METHODS = {
    "get_user", "get_from", "get_header_raw", "get_header_count", "get_raw_headers",
    "get_rawbody", "get_parts", "get_text_parts", "get_size", "get_newlines_type",
    "set_message", "set_milter_reply", "set_pre_result",
}

local function task_api_compatible(task)
    for _, name in ipairs(REQUIRED_TASK_METHODS) do
        local ok, method = pcall(function() return task[name] end)
        if not ok or type(method) ~= "function" then return false end
    end
    return true
end

local function guarded_inject_signature(task)
    local lookup_ok, get_user = pcall(function() return task.get_user end)
    if not lookup_ok or type(get_user) ~= "function" then
        technical_failure(task, "RSPAMD_AUTH_API_INCOMPATIBLE", true)
        return false
    end
    local auth_ok, user = pcall(get_user, task)
    if not auth_ok then
        technical_failure(task, "RSPAMD_AUTH_API_FAILED", true)
        return false
    end
    if not auth_ok or type(user) ~= "string" or user == "" then
        return false
    end
    if not task_api_compatible(task) then
        technical_failure(task, "RSPAMD_TASK_API_INCOMPATIBLE")
        return false
    end
    local ok, result = pcall(inject_signature, task)
    if not ok then
        technical_failure(task, "INJECTION_EXCEPTION")
        return false
    end
    return result
end

rspamd_config:register_symbol({
    name = 'OPENSIGWEAVE_INJECT',
    type = 'prefilter',
    callback = guarded_inject_signature,
    priority = 0
})
