-- MIME-safe multipart rewrite: use Rspamd's parsed MIME parts, not body regex.
local rspamd_util = require "rspamd_util"
local M = {}
local MAX_MIME_PARTS = 256
-- Standalone callers retain legacy 50/50-MiB defaults. The adapter passes
-- one strictly validated per-instance input/output policy to every module.
local DEFAULT_MESSAGE_BYTES = 50 * 1024 * 1024
local MAX_INPUT_BYTES = 100 * 1024 * 1024
local MAX_OUTPUT_BYTES = 125 * 1024 * 1024
local MAX_SOURCE_PROOF_BYTES = 64 * 1024 * 1024
local MAX_OUTPUT_CHUNKS = 4096

local function finite_integer(n, low, high)
    return type(n) == "number" and n == n
        and n >= low and n <= high and n == math.floor(n)
end

local function runtime_limits(policy)
    if policy == nil then return DEFAULT_MESSAGE_BYTES, DEFAULT_MESSAGE_BYTES end
    if type(policy) ~= "table"
        or not finite_integer(policy.input_bytes, 1024 * 1024, MAX_INPUT_BYTES)
        or not finite_integer(policy.output_bytes,
            policy.input_bytes or 0, MAX_OUTPUT_BYTES) then return nil end
    return policy.input_bytes, policy.output_bytes
end

local function acceptable_input_size(task, maximum)
    return finite_integer(task:get_size(), 0, maximum)
end

local function length_for_proof(value)
    if type(value) == "string" then return #value end
    if type(value) ~= "userdata" then return nil end
    local ok, size = pcall(function() return value:len() end)
    if ok and finite_integer(size, 0, MAX_SOURCE_PROOF_BYTES) then return size end
    return nil
end


-- Only source-owned, finite diagnostic identifiers may cross into logs.
-- Never log a MIME parser reason, header, payload or Lua exception verbatim.
local DIAGNOSTIC_CODES = {
    ["missing MIME part raw header accessor"] = "MIME_PART_HEADER_ACCESSOR_MISSING",
    ["missing MIME part raw headers"] = "MIME_PART_RAW_HEADERS_MISSING",
    ["invalid MIME part raw header type"] = "MIME_PART_RAW_HEADERS_TYPE_INVALID",
    ["invalid MIME part raw header size or NUL"] = "MIME_PART_RAW_HEADERS_INVALID",
    ["malformed MIME part header newline"] = "MIME_PART_HEADER_NEWLINE_INVALID",
    ["empty line inside MIME part headers"] = "MIME_PART_HEADER_BLANK_LINE",
    ["orphan MIME continuation"] = "MIME_PART_HEADER_ORPHAN_FOLD",
    ["malformed MIME part header field"] = "MIME_PART_HEADER_FIELD_INVALID",
    ["unsafe leading MIME boundary prefix"] = "MIME_PART_BOUNDARY_PREFIX_UNSAFE",
    ["duplicate MIME part Content-Type"] = "MIME_PART_CONTENT_TYPE_DUPLICATE",
    ["missing MIME part Content-Type"] = "MIME_PART_CONTENT_TYPE_REQUIRED",
    ["expected a multipart MIME root"] = "MIME_ROOT_UNSUPPORTED",
    ["too many MIME parts"] = "MIME_PARTS_LIMIT_EXCEEDED",
    ["message exceeds MIME rewrite limit"] = "MIME_MESSAGE_SIZE_EXCEEDED",
    ["invalid configured MIME limits"] = "MIME_LIMIT_CONFIG_INVALID",
    ["decoded MIME text exceeds limit"] = "MIME_DECODED_TEXT_SIZE_EXCEEDED",
    ["encoded MIME text exceeds limit"] = "MIME_ENCODED_TEXT_SIZE_EXCEEDED",
    ["rewritten MIME output exceeds limit"] = "MIME_OUTPUT_SIZE_EXCEEDED",
    ["signed, encrypted or embedded message"] = "MIME_PROTECTED_MESSAGE",
    ["multipart container without safe parsed boundary"] = "MIME_BOUNDARY_INVALID",
    ["missing message headers"] = "MIME_MESSAGE_HEADERS_MISSING",
    ["missing original multipart body"] = "MIME_MESSAGE_BODY_MISSING",
    ["invalid original multipart body"] = "MIME_MESSAGE_BODY_INVALID",
    ["top-level MIME delimiters not found"] = "MIME_ROOT_DELIMITERS_MISSING",
    ["inconsistent multipart parent boundary"] = "MIME_PARENT_BOUNDARY_INCONSISTENT",
    ["inconsistent MIME boundary tree"] = "MIME_BOUNDARY_TREE_INCONSISTENT",
    ["text part cannot be decoded safely"] = "MIME_TEXT_DECODE_FAILED",
    ["text transform failed"] = "MIME_TEXT_TRANSFORM_FAILED",
    ["quoted-printable encoding failed"] = "MIME_QP_ENCODING_FAILED",
    ["no editable text was changed"] = "MIME_NO_EDITABLE_TEXT_CHANGED",
    ["MIME_REWRITE_EXCEPTION"] = "MIME_REWRITE_EXCEPTION",
}

function M.diagnostic_code(reason)
    return DIAGNOSTIC_CODES[reason] or "MIME_REASON_UNKNOWN"
end


-- System-mail policy is evaluated before any HTTP request or MIME mutation.
-- A From header and local network origin never authenticate a sender.
function M.system_mail_skip_reason(task, options)
    local env = task:get_from(1)
    if type(env) ~= "table" or type(env[1]) ~= "table"
        or type(env[1].addr) ~= "string" or env[1].addr == "" then
        return "missing_envelope_sender"
    end
    local sender = env[1].addr:lower()
    local raw_type = task:get_header_raw("Content-Type")
    local mime_type = type(raw_type) == "string"
        and raw_type:lower():match("^%s*([^;%s]+)") or nil
    if mime_type == "multipart/report" or mime_type == "message/delivery-status"
        or mime_type == "message/disposition-notification" then
        return "delivery_or_disposition_report"
    end
    for _, field in ipairs({"DKIM-Signature", "ARC-Seal", "ARC-Message-Signature"}) do
        if task:get_header_count(field) > 0 then return "preexisting_authentication_signature" end
    end
    local raw_auto = task:get_header_raw("Auto-Submitted")
    if type(raw_auto) ~= "string" then return nil end
    local auto = raw_auto:lower():match("^%s*([^;%s]+)")
    if auto == nil or auto == "no" then return nil end
    if auto ~= "auto-generated" then return "automatic_reply_or_unknown_class" end

    local user = task:get_user()
    if type(user) ~= "string" or user:lower() ~= sender then
        return "untrusted_automatic_sender"
    end
    local configured = options and options.system_mail_senders
    if type(configured) ~= "table" then return "automatic_sender_not_allowlisted" end
    local seen = 0
    for _, allowed in ipairs(configured) do
        seen = seen + 1
        if seen > 64 then break end
        if type(allowed) == "string" and allowed == sender then return nil end
    end
    return "automatic_sender_not_allowlisted"
end

local function newline(task)
    local t = task:get_newlines_type()
    if t == "cr" then return "\r" end
    if t == "lf" then return "\n" end
    return "\r\n"
end

-- Rspamd 4.2.3 mimepart:get_headers() returns an ordered Lua table;
-- get_raw_headers() returns opaque rspamd_text. Validate the original raw
-- header framing before rewriting, retaining every unaffected byte verbatim.
-- RFC 2045 permits omitted Content-Type on an ordinary text/plain MIME leaf.
-- A malformed explicit header or a multipart without Content-Type still fails.
-- Rspamd 4.2.3 raw original bytes and parsed headers are distinct.
-- Parser tolerance cannot make an invalid raw MIME header safe.
-- SOGo's observed raw-header artifact may contain Content-Type plus
-- either Content-Transfer-Encoding or a nonstandard Content-Length field.
-- Recognize ONLY those two-field pairs and independently verify Rspamd's
-- parsed field names. Rewritten text must never retain stale Content-Length.
local function bare_pair_family(a, b)
    if (a == "content-type" and b == "content-transfer-encoding")
        or (a == "content-transfer-encoding" and b == "content-type") then
        return "CT_CTE"
    end
    if (a == "content-type" and b == "content-length")
        or (a == "content-length" and b == "content-type") then
        return "CT_CLENGTH"
    end
    return "OTHER"
end

local function bare_raw_pair_kind(raw)
    local text = raw:gsub("\r\n", "\n")
    if text:find("\r", 1, true) or text:find("\n\n", 1, true) then
        return "OTHER"
    end
    text = text:gsub("\n+$", "")
    local names = {}
    for line in (text .. "\n"):gmatch("(.-)\n") do
        if #names >= 2 then return "OTHER" end
        local name, value = line:match("^([!-9;-~]+):(.*)$")
        if not name then return "OTHER" end
        name = name:lower()
        if name == "content-length" then
            -- Only bounded decimal metadata; reject injection/overflow.
            local digits = value:match("^[ \t]*(%d+)[ \t]*$")
            if not digits or #digits > 8 then return "OTHER" end
        end
        names[#names + 1] = name
    end
    if #names ~= 2 then return "OTHER" end
    return bare_pair_family(names[1], names[2])
end

local function bare_parsed_pair_kind(part)
    if type(part.get_headers) ~= "function" then return "OTHER" end
    local ok, fields = pcall(part.get_headers, part)
    if not ok or type(fields) ~= "table" or #fields ~= 2 then
        return "OTHER"
    end
    local names = {}
    for i = 1, 2 do
        if type(fields[i]) ~= "table" or type(fields[i].name) ~= "string" then
            return "OTHER"
        end
        names[i] = fields[i].name:lower()
    end
    return bare_pair_family(names[1], names[2])
end

-- Diagnostic metadata may identify allowlisted MIME header NAME classes,
-- never original field names, values, boundary tokens, hashes or message text.
local function safe_header_name_class(name)
    if type(name) ~= "string" then return "INVALID" end
    name = name:lower()
    if name == "content-type" then return "CT" end
    if name == "content-transfer-encoding" then return "CTE" end
    if name == "content-disposition" then return "CDISP" end
    if name == "content-id" then return "CID" end
    if name == "content-length" then return "CLENGTH" end
    if name == "mime-version" then return "MIMEVERSION" end
    if name:match("^[!-9;-~]+$") and #name <= 998 then return "OTHER" end
    return "INVALID"
end

local function safe_bare_header_classes(part, raw)
    local raw_a, raw_b, parsed_a, parsed_b = "ABSENT", "ABSENT", "ABSENT", "ABSENT"
    local framing = "UNKNOWN"
    local start = raw:find("\n", 1, true)
    if start then
        local remainder = raw:sub(start + 1)
        local normalized = remainder:gsub("\r\n", "\n")
        if normalized:find("\r", 1, true) then
            framing = "BARE_CR"
        elseif normalized:find("\n\n", 1, true) then
            framing = "BLANK_LINE"
        elseif remainder:find("\r\n", 1, true) and normalized:find("\n", 1, true)
            and remainder:find("([^\r])\n") then
            framing = "MIXED_EOL"
        else
            framing = "NORMAL"
        end
        normalized = normalized:gsub("\n+$", "")
        local found = {}
        for line in (normalized .. "\n"):gmatch("(.-)\n") do
            if #found >= 3 then break end
            local field = line:match("^([!-9;-~]+):")
            if line:match("^[ \t]") then
                found[#found + 1] = "FOLDED"
            else
                found[#found + 1] = field and safe_header_name_class(field) or "INVALID"
            end
        end
        raw_a, raw_b = found[1] or "ABSENT", found[2] or "ABSENT"
    end
    if type(part.get_headers) == "function" then
        local ok, parsed = pcall(part.get_headers, part)
        if ok and type(parsed) == "table" then
            parsed_a = parsed[1] and safe_header_name_class(parsed[1].name) or "ABSENT"
            parsed_b = parsed[2] and safe_header_name_class(parsed[2].name) or "ABSENT"
        end
    end
    return raw_a, raw_b, parsed_a, parsed_b, framing
end

local function invalid_field_context(part, line, line_number, lines_total, raw_bytes, prior_strip, bare_guard, raw_original)
    local colon = line:find(":", 1, true)
    local subcode
    if not colon and line:sub(1, 2) == "--" then
        subcode = "MIME_FIELD_BOUNDARY_LIKE"
    elseif not colon then
        subcode = "MIME_FIELD_COLON_MISSING"
    elseif colon == 1 then
        subcode = "MIME_FIELD_NAME_EMPTY"
    elseif colon - 1 > 998 then
        subcode = "MIME_FIELD_NAME_TOO_LONG"
    elseif line:sub(1, colon - 1):find("[^!-9;-~]") then
        subcode = "MIME_FIELD_NAME_NON_FTEXT"
    else
        subcode = "MIME_FIELD_OTHER"
    end
    local parsed_fields = 0
    if type(part.get_headers) == "function" then
        local ok, parsed = pcall(part.get_headers, part)
        if ok and type(parsed) == "table" then
            parsed_fields = math.min(#parsed, 256)
        end
    end
    local prefix_kind = "NONE"
    local prefix_bytes, parent_bytes = 0, 0
    if subcode == "MIME_FIELD_BOUNDARY_LIKE" then
        -- Only fixed classes and counts; do not expose MIME boundary tokens,
        -- raw header names/values or their hashes (which permit correlation).
        prefix_bytes = math.min(#line, 998)
        local ok_parent, parent = pcall(function()
            if part:is_multipart() then
                return part:get_enclosing_boundary()
            end
            return part:get_boundary()
        end)
        if not ok_parent or type(parent) ~= "string" then parent = "" end
        parent_bytes = math.min(#parent, 70)
        local marker = "--" .. parent
        if line == "--" then
            prefix_kind = "BARE"
        elseif parent ~= "" and line == marker then
            prefix_kind = "EXACT_PARENT"
        elseif parent ~= "" and line == marker .. "--" then
            prefix_kind = "CLOSING_PARENT"
        elseif parent ~= "" and line:sub(1, 2) == "--"
            and parent:sub(1, #line - 2) == line:sub(3) then
            prefix_kind = "PARTIAL_PARENT"
        elseif parent ~= "" and line:sub(1, #marker) == marker then
            prefix_kind = "PARENT_WITH_SUFFIX"
        elseif parent ~= "" and line:gsub("[ \t]+$", "") == marker then
            prefix_kind = "PARENT_TRAILING_SPACE"
        elseif parent == "" then
            prefix_kind = "PARENT_UNKNOWN"
        else
            prefix_kind = "OTHER_BOUNDARY"
        end
    end
    local raw_a, raw_b, parsed_a, parsed_b, framing =
        "ABSENT", "ABSENT", "ABSENT", "ABSENT", "UNKNOWN"
    if prefix_kind == "BARE" and type(raw_original) == "string" then
        raw_a, raw_b, parsed_a, parsed_b, framing =
            safe_bare_header_classes(part, raw_original)
    end
    return {
        subcode = subcode, line = line_number, lines = lines_total,
        raw_bytes = raw_bytes, parsed_fields = parsed_fields,
        prefix_kind = prefix_kind, prefix_bytes = prefix_bytes,
        parent_bytes = parent_bytes, prior_strip = prior_strip or "NONE",
        bare_guard = bare_guard or "NONE",
        bare_raw_a = raw_a, bare_raw_b = raw_b,
        bare_parsed_a = parsed_a, bare_parsed_b = parsed_b,
        bare_framing = framing,
    }
end


-- A single Content-Type in a text MIME part is legitimate, but an
-- uncorroborated bare "--" is not. Never normalize it based on parsed
-- headers alone: independently match the entire ORIGINAL source part,
-- including the opening and subsequent parent boundaries and encoded body.
-- This remains fail-closed for wire messages containing a real stray "--".
local function source_proves_single_text_header(task, part, headers, input_limit)
    if not task or type(task.get_rawbody) ~= "function"
        or type(part.get_raw_content) ~= "function" then return false end
    local ok_body, body = pcall(task.get_rawbody, task)
    local ok_content, content = pcall(part.get_raw_content, part)
    if not ok_body or not ok_content or not body or not content then
        return false
    end
    local parent = part:get_boundary()
    if type(parent) ~= "string" or parent == "" or #parent > 70
        or parent:find("[\r\n]") then return false end
    -- Only the rare independent SOGo provenance proof needs full strings.
    -- Cap BEFORE tostring(): default 50 MiB behavior remains unchanged;
    -- ambiguous 65-100 MiB messages fail closed rather than overallocate.
    local body_len = length_for_proof(body)
    local payload_len = length_for_proof(content)
    local proof_cap = math.min(MAX_SOURCE_PROOF_BYTES,
        input_limit or DEFAULT_MESSAGE_BYTES)
    if not body_len or body_len > proof_cap
        or not payload_len or payload_len == 0
        or payload_len > proof_cap or #headers > 65536 then
        return false
    end
    local source, payload = tostring(body), tostring(content)
    local marker = "--" .. parent
    for _, eol in ipairs({"\r\n", "\n"}) do
        if headers:sub(-#eol) == eol then
            -- A physical lone "--" after ANY delimiter of this parent
            -- invalidates the source, even if a separate clean-looking
            -- part could otherwise be used as a spoofed proof candidate.
            if source:find(marker .. eol .. "--" .. eol, 1, true) then
                return false
            end
            local proof = marker .. eol .. headers .. eol .. payload
            local at = source:find(proof, 1, true)
            if at and not source:find(proof, at + 1, true)
                and (at == 1 or source:sub(at - #eol, at - 1) == eol) then
                local after = at + #proof
                local next_boundary = after + #eol
                if source:sub(after, next_boundary - 1) == eol
                    and source:sub(next_boundary, next_boundary + #marker - 1)
                        == marker then
                    local suffix = source:sub(next_boundary + #marker)
                    if suffix:sub(1, #eol) == eol
                        or (suffix:sub(1, 2) == "--"
                            and (suffix:sub(3, 2 + #eol) == eol
                                or suffix:sub(3) == "")) then
                        return true
                    end
                end
            end
        end
    end
    return false
end

-- The single "--" exposed by Rspamd may precede any MIME part.
-- Validate the ENTIRE header block against the independently parsed list,
-- including extension fields, before discarding that marker.
local function safe_bare_header_block(part, raw, task, input_limit)
    if type(raw) ~= "string" or #raw > 65536 or raw:find("\0",1,true) then
        return false
    end
    local text=raw:gsub("\r\n","\n")
    if text:find("\r",1,true) or text:find("\n\n",1,true) then
        return false
    end
    text=text:gsub("\n+$","")
    local names,seen,raw_major,raw_minor={},{},nil,nil
    for line in (text .. "\n"):gmatch("(.-)\n") do
        if line == "" then return false end
        if line:match("^[ \t]") then
            if #names == 0 then return false end
        else
            local name,value=line:match("^([!-9;-~]+):(.*)$")
            if not name or #name > 998 or #names >= 16 then return false end
            name=name:lower()
            names[#names+1]=name
            if #names == 1 and name ~= "content-type"
                and name ~= "content-transfer-encoding"
                and name ~= "content-length" then return false end
            if name == "content-type" or name == "content-transfer-encoding"
                or name == "content-length" then
                if seen[name] then return false end
                seen[name]=true
            end
            if name == "content-type" then
                raw_major,raw_minor=value:match(
                    "^%s*([%w!#$&^_.+%-]+)/([%w!#$&^_.+%-]+)")
                if not raw_major or not raw_minor then return false end
            elseif name == "content-length" then
                local digits=value:match("^[ \t]*(%d+)[ \t]*$")
                if not digits or #digits > 8 then return false end
            end
        end
    end
    if not seen["content-type"] or #names == 0 then return false end
    -- Preserve the existing fail-closed regression for an uncorroborated
    -- single-header text leaf. Containers/opaque parts can have just CT.
    if #names == 1 and part:is_text()
        and not source_proves_single_text_header(task, part, raw, input_limit) then
        return false
    end
    local major,minor=part:get_type()
    if type(major) ~= "string" or type(minor) ~= "string"
        or raw_major:lower() ~= major:lower()
        or raw_minor:lower() ~= minor:lower() then return false end
    if type(part.get_headers) ~= "function" then return false end
    local ok,parsed=pcall(part.get_headers,part)
    if not ok or type(parsed) ~= "table" or #parsed ~= #names then
        return false
    end
    local counts={}
    for _,name in ipairs(names) do counts[name]=(counts[name] or 0)+1 end
    for _,field in ipairs(parsed) do
        if type(field) ~= "table" or type(field.name) ~= "string" then
            return false
        end
        local name=field.name:lower()
        if not counts[name] or counts[name] == 0 then return false end
        counts[name]=counts[name]-1
    end
    for _,count in pairs(counts) do if count ~= 0 then return false end end
    return true
end

local function validated_part_headers(part, nl, task, input_limit)
    if type(part.get_raw_headers) ~= "function" then
        return nil, "missing MIME part raw header accessor"
    end
    local ok, original = pcall(part.get_raw_headers, part)
    if not ok or original == nil then return nil, "missing MIME part raw headers" end
    local kind = type(original)
    if kind ~= "string" and kind ~= "userdata" then
        return nil, "invalid MIME part raw header type"
    end
    local raw = tostring(original)
    if #raw > 65536 or raw:find("\0", 1, true) then
        return nil, "invalid MIME part raw header size or NUL"
    end
    -- Rspamd 4.2.3 can expose a delimiter-like first line in raw_headers
    -- although get_headers() has parsed the following MIME fields. The
    -- serializer already emits the enclosing delimiter. Normalize ONLY an
    -- exact parent delimiter, or SOGo's isolated "--" before a two-field
    -- text leaf. Never strip arbitrary leading lines or closing boundaries.
    local normalized_prefix
    local bare_guard = "NONE"
    if raw:sub(1, 2) == "--" then
        local first_eol = raw:find("\n", 1, true)
        if first_eol then
            local first_line = raw:sub(1, first_eol - 1):gsub("\r$", "")
            local parent
            if part:is_multipart() then
                parent = part:get_enclosing_boundary()
            else
                parent = part:get_boundary()
            end
            local exact_parent = type(parent) == "string" and parent ~= ""
                and #parent <= 70 and not parent:find("[\r\n]")
                and first_line == "--" .. parent
            local bare_text = first_line == "--" and not part:is_message()
                and safe_bare_header_block(part, raw:sub(first_eol + 1), task, input_limit)
            if first_line == "--" then
                bare_guard = bare_text and "VALID_HEADERS" or "RAW_PAIR_INVALID"
            end
            if exact_parent or bare_text then
                normalized_prefix = bare_text and "bare" or "parent"
                raw = raw:sub(first_eol + 1)
            end
        end
    end
    -- An absent Content-Type is RFC-valid only for a parsed default
    -- text/plain leaf; Rspamd itself exposes that default via get_type().
    -- Do not infer a type for malformed explicit headers or containers.
    local major, minor = part:get_type()
    local default_plain = not part:is_multipart() and not part:is_message()
        and major == "text" and minor == "plain" and part:is_text()
    local normalized = raw:gsub("\r\n", "\n")
    if normalized:find("\r", 1, true) then
        return nil, "malformed MIME part header newline"
    end
    normalized = normalized:gsub("\n+$", "")
    local lines_total = normalized == "" and 0
        or (select(2, normalized:gsub("\n", "")) + 1)
    local line_number = 0
    local fields = {}
    local current = nil
    local have_ct = false
    if normalized ~= "" then
    for line in (normalized .. "\n"):gmatch("(.-)\n") do
        line_number = line_number + 1
        if line == "" then return nil, "empty line inside MIME part headers" end
        if line:match("^[ \t]") then
            if current == nil then return nil, "orphan MIME continuation" end
            current.raw = current.raw .. nl .. line
        else
            -- RFC 5322 ftext: ASCII 33-57 / 59-126 (colon excluded).
            -- The former whitelist rejected valid SOGo-compatible extension
            -- field names such as X-Trace/ID and X-Trace?Valid.
            local field = line:match("^([!-9;-~]+):")
            if not field or #field > 998 then
                return nil, "malformed MIME part header field",
                    invalid_field_context(part, line, line_number, lines_total, #raw, normalized_prefix and normalized_prefix:upper(), bare_guard, raw)
            end
            local lower = field:lower()
            if lower == "content-type" then
                if have_ct then return nil, "duplicate MIME part Content-Type" end
                have_ct = true
            end
            current = { name = lower, raw = line }
            fields[#fields + 1] = current
        end
    end
    end
    if not have_ct and not default_plain then
        return nil, "missing MIME part Content-Type"
    end
    if normalized_prefix then
        -- Cross-check each field against Rspamd's independent parsed header
        -- list; an unparsed injected field may never disappear silently.
        if type(part.get_headers) ~= "function" then
            return nil, "unsafe leading MIME boundary prefix"
        end
        local parsed_ok, parsed = pcall(part.get_headers, part)
        if not parsed_ok or type(parsed) ~= "table" or #fields == 0
            or #parsed ~= #fields or not have_ct then
            return nil, "unsafe leading MIME boundary prefix"
        end
        if normalized_prefix == "bare" then
            if not safe_bare_header_block(part, raw, task, input_limit) then
                return nil, "unsafe leading MIME boundary prefix"
            end
        else
            -- Exact parent delimiters use the pre-existing ordered check.
            for i, field in ipairs(fields) do
                local candidate = parsed[i]
                if type(candidate) ~= "table" or type(candidate.name) ~= "string"
                    or candidate.name:lower() ~= field.name then
                    return nil, "unsafe leading MIME boundary prefix"
                end
            end
        end
    end
    -- An untouched part remains opaque unless a verified delimiter prefix
    -- was removed; otherwise a second delimiter would corrupt the MIME tree.
    return { original = normalized_prefix and raw or original, fields = fields }
end

local function rewritten_part_headers(validated, is_html, nl)
    local result = {}
    for _, header in ipairs(validated.fields) do
        local name = header.name
        -- A rewritten text body has a different transfer encoding and byte
        -- length. Retaining SOGo's old per-part Content-Length would be stale.
        if name ~= "content-type" and name ~= "content-transfer-encoding"
            and name ~= "content-length" then
            result[#result + 1] = header.raw
        end
    end
    result[#result + 1] = "Content-Type: text/" .. (is_html and "html" or "plain") .. "; charset=utf-8"
    result[#result + 1] = "Content-Transfer-Encoding: quoted-printable"
    return table.concat(result, nl) .. nl
end

local function is_protected(part)
    if part:is_message() then return true end
    local major, minor = part:get_type()
    major, minor = (major or ""):lower(), (minor or ""):lower()
    if major == "multipart" and (minor == "signed" or minor == "encrypted") then return true end
    if major == "application" and (minor == "pkcs7-mime" or minor == "x-pkcs7-mime"
        or minor == "pgp-encrypted" or minor == "pkcs7-signature" or minor == "pgp-signature") then return true end
    return false
end

-- Preflight before the engine HTTP request: signed/encrypted and encapsulated
-- messages must not be touched, including their top-level headers.
function M.preflight(task, policy)
    local input_limit = runtime_limits(policy)
    if not input_limit then return false, "invalid configured MIME limits" end
    if not acceptable_input_size(task, input_limit) then
        return false, "message exceeds MIME rewrite limit"
    end
    local parts = task:get_parts() or {}
    if #parts > MAX_MIME_PARTS then return false, "too many MIME parts" end
    for _, part in ipairs(parts) do
        if is_protected(part) then return false, "signed, encrypted or embedded message" end
    end
    return true
end

-- Rspamd 4.2.3 rspamd_text has native find(), len() and sub() methods.
-- Its find() implementation returns offsets RELATIVE TO init, unlike Lua
-- string.find() which returns absolute offsets. Normalize both here.
-- Keep Rspamd task-owned text views alive only during the current rewrite.
local function bytes_length(value)
    if type(value) == "string" then return #value end
    if type(value) == "userdata" then return value:len() end
    return nil
end

local function find_literal(value, needle, start)
    start = start or 1
    local size = bytes_length(value)
    if not size or start > size then return nil end
    if type(value) == "string" then
        return value:find(needle, start, true)
    end
    local a, b = value:find(needle, start)
    if not a then return nil end
    return a + start - 1, b + start - 1
end

local function bytes_view(value, first, last)
    if first > last then return "" end
    -- For userdata this returns a non-owning rspamd_text view, not a Lua
    -- string copy. Its source is task-owned and remains valid in this call.
    return value:sub(first, last)
end

local function bytes_end_with(value, nl)
    local size = bytes_length(value)
    if not size or size < #nl then return false end
    local tail = bytes_view(value, size - #nl + 1, size)
    -- At most 2 bytes are stringified; never stringify a full attachment.
    if type(tail) ~= "string" then tail = tostring(tail) end
    return tail == nl
end

local function close_boundaries(emit, stack, target)
    local found = false
    for _, boundary in ipairs(stack) do
        if boundary == target then found = true; break end
    end
    if not found then return false end
    while #stack > 0 and stack[#stack] ~= target do
        emit("--" .. table.remove(stack) .. "--")
    end
    return true
end

-- transform(decoded_utf8, is_html) returns rewritten UTF-8 content or nil.
-- Returns a complete message as chunks for task:set_message, or nil + reason.
function M.rewrite(task, transform, policy)
    local input_limit, output_limit = runtime_limits(policy)
    if not input_limit then return nil, "invalid configured MIME limits" end
    local parts = task:get_parts() or {}
    if #parts == 0 or not parts[1]:is_multipart() then
        return nil, "expected a multipart MIME root"
    end
    if #parts > MAX_MIME_PARTS then return nil, "too many MIME parts" end
    if not acceptable_input_size(task, input_limit) then
        return nil, "message exceeds MIME rewrite limit"
    end
    for _, part in ipairs(parts) do
        if is_protected(part) then return nil, "signed, encrypted or embedded message" end
        if part:is_multipart() then
            local boundary = part:get_boundary()
            if type(boundary) ~= "string" or boundary == "" or #boundary > 70
                or boundary:find("[\r\n]") then
                return nil, "multipart container without safe parsed boundary"
            end
        end
    end
    local nl = newline(task)
    -- Preflight the exact raw header representation that will be serialized.
    -- In particular, a bare '--' line between a boundary and Content-Type
    -- is NOT a MIME header. Reject the entire rewrite before any mutation.
    local validated = {}
    for index = 2, #parts do
        local info, err, detail = validated_part_headers(parts[index], nl, task, input_limit)
        if not info then return nil, err, index, detail end
        validated[index] = info
    end
    local header = task:get_raw_headers()
    if not header then return nil, "missing message headers" end

    -- Preserve top-level preamble/epilogue as source-owned rspamd_text
    -- views. Rspamd get_parts() omits both; copying task:get_rawbody() into
    -- one Lua string duplicates even attachments which are never modified.
    local preamble, epilogue = "", nil
    if type(task.get_rawbody) == "function" then
        local raw = task:get_rawbody()
        if raw == nil then return nil, "missing original multipart body" end
        local raw_len = bytes_length(raw)
        if not raw_len or raw_len > input_limit then
            return nil, "invalid original multipart body"
        end
        local delimiter = "--" .. parts[1]:get_boundary()
        local first = find_literal(raw, delimiter, 1)
        local closer = delimiter .. "--"
        local last, after_close, start_at = nil, nil, 1
        while true do
            local a, b = find_literal(raw, closer, start_at)
            if not a then break end
            last, after_close, start_at = a, b, b + 1
        end
        if not first or not last or last < first then
            return nil, "top-level MIME delimiters not found"
        end
        if first > 1 then preamble = bytes_view(raw, 1, first - 1) end
        epilogue = bytes_view(raw, after_close + 1, raw_len)
    end
    -- Incremental output budget; never accumulate unbounded parts or
    -- hand an oversized message to Rspamd's native message pool.
    local chunks, written, overflow = {}, 0, false
    local function add_chunk(content)
        if overflow then return end
        local len = bytes_length(content)
        if not finite_integer(len, 0, output_limit)
            or len > output_limit - written
            or #chunks >= MAX_OUTPUT_CHUNKS then
            overflow = true
            return
        end
        chunks[#chunks + 1] = content
        written = written + len
    end
    add_chunk(tostring(header):gsub("[\r\n]+$", "") .. nl .. nl)
    if bytes_length(preamble) > 0 then add_chunk(preamble) end
    if overflow then return nil, "rewritten MIME output exceeds limit" end
    local function emit(content, add_nl)
        add_chunk(content)
        if add_nl ~= false then add_chunk(nl) end
    end
    local function emit_boundary(line)
        -- Check only the final 1-2 bytes of the last chunk. A full
        -- tostring(rspamd_text) here would copy a multi-MiB attachment.
        local last = chunks[#chunks] or ""
        if not bytes_end_with(last, nl) then add_chunk(nl) end
        emit(line)
    end
    local stack, active, changed = {}, nil, 0
    for index, part in ipairs(parts) do
        local boundary = part:get_boundary()
        if part:is_multipart() then
            if index > 1 then
                -- A nested multipart is a CHILD of its enclosing boundary,
                -- not a child of whichever multipart happened to be visited
                -- previously. Unwind siblings before opening this container.
                local enclosing = part:get_enclosing_boundary()
                if not enclosing or not close_boundaries(emit_boundary, stack, enclosing) then
                    return nil, "inconsistent multipart parent boundary"
                end
                emit_boundary("--" .. enclosing)
            end
            stack[#stack + 1] = boundary
            active = boundary
            if index > 1 then
                local headers = part:get_raw_headers()
                if validated[index] then emit(validated[index].original) end
            end
        else
            if boundary then
                if active and boundary ~= active then
                    if not close_boundaries(emit_boundary, stack, boundary) then
                        return nil, "inconsistent MIME boundary tree"
                    end
                end
                active = boundary
                emit_boundary("--" .. boundary)
            end
            local major, minor = part:get_type()
            major, minor = (major or ""):lower(), (minor or ""):lower()
            local eligible = not part:is_attachment() and major == "text"
                and (minor == "plain" or minor == "html") and part:is_text()
            if eligible then
                local text_part = part:get_text()
                local raw_utf = text_part and text_part:get_content("raw_utf")
                if not raw_utf then return nil, "text part cannot be decoded safely" end
                local decoded_size = bytes_length(raw_utf)
                if not finite_integer(decoded_size, 0, output_limit) then
                    return nil, "decoded MIME text exceeds limit"
                end
                local original = tostring(raw_utf)
                local updated = transform(original, minor == "html")
                if type(updated) ~= "string" then return nil, "text transform failed" end
                if #updated > output_limit then return nil, "decoded MIME text exceeds limit" end
                if updated ~= original then
                    local part_headers = rewritten_part_headers(validated[index], minor == "html", nl)
                    local encoded = rspamd_util.encode_qp(updated, 76, task:get_newlines_type())
                    if not encoded then return nil, "quoted-printable encoding failed" end
                    local encoded_size = bytes_length(encoded)
                    if not finite_integer(encoded_size, 0, output_limit) then
                        return nil, "encoded MIME text exceeds limit"
                    end
                    emit(part_headers)
                    emit(encoded)
                    emit("")
                    changed = changed + 1
                else
                    emit(validated[index].original)
                    emit(part:get_raw_content(), false)
                end
            else
                emit(validated[index].original)
                emit(part:get_raw_content(), false)
            end
        end
        if overflow then return nil, "rewritten MIME output exceeds limit" end
    end
    while #stack > 0 do
        local closing = table.remove(stack)
        emit_boundary("--" .. closing .. "--")
        if #stack == 0 and epilogue ~= nil then
            -- The final MIME closing delimiter is followed by the original
            -- epilogue, including its original newline sequence.
            local previous_size = bytes_length(chunks[#chunks]) or 0
            local epilogue_size = bytes_length(epilogue)
            if not finite_integer(epilogue_size, 0, output_limit)
                or epilogue_size > output_limit - (written - previous_size) then
                overflow = true
            else
                written = written - previous_size + epilogue_size
                chunks[#chunks] = epilogue
            end
        end
        if overflow then return nil, "rewritten MIME output exceeds limit" end
    end
    if overflow then return nil, "rewritten MIME output exceeds limit" end
    if changed == 0 then return nil, "no editable text was changed" end
    return chunks, changed
end

return M
