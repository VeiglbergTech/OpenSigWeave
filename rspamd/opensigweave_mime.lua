-- MIME-safe multipart rewrite: use Rspamd's parsed MIME parts, not body regex.
local rspamd_util = require "rspamd_util"
local M = {}
local MAX_MESSAGE_BYTES = 20 * 1024 * 1024
local MAX_MIME_PARTS = 256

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

-- Update text part metadata only. Rspamd already exposes an ordered, parsed
-- MIME-header list, so do not attempt to parse its opaque raw-header buffer
-- ourselves. Preserve every original field except the two metadata fields that
-- must change when the body is re-encoded.
-- Rspamd mimepart:get_headers() and get_raw_headers() return opaque
-- rspamd_text, NOT a table of parsed fields. Validate actual raw header
-- framing before emitting any part, including parts we leave unchanged.
-- Unchanged parts reuse the original raw bytes verbatim.
local function validated_part_headers(part, nl)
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
    if #raw == 0 or #raw > 65536 or raw:find("\0", 1, true) then
        return nil, "invalid MIME part raw header size or NUL"
    end
    local normalized = raw:gsub("\r\n", "\n")
    if normalized:find("\r", 1, true) then
        return nil, "malformed MIME part header newline"
    end
    normalized = normalized:gsub("\n+$", "")
    local fields = {}
    local current = nil
    local have_ct = false
    for line in (normalized .. "\n"):gmatch("(.-)\n") do
        if line == "" then return nil, "empty line inside MIME part headers" end
        if line:match("^[ \t]") then
            if current == nil then return nil, "orphan MIME continuation" end
            current.raw = current.raw .. nl .. line
        else
            local field = line:match("^([%w!#$%%&'*+%.%^_|~%-]+):")
            if not field or #field > 78 then
                return nil, "malformed MIME part header field"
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
    if not have_ct then return nil, "missing MIME part Content-Type" end
    return { original = original, fields = fields }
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
function M.preflight(task)
    if task:get_size() > MAX_MESSAGE_BYTES then return false, "message exceeds MIME rewrite limit" end
    local parts = task:get_parts() or {}
    if #parts > MAX_MIME_PARTS then return false, "too many MIME parts" end
    for _, part in ipairs(parts) do
        if is_protected(part) then return false, "signed, encrypted or embedded message" end
    end
    return true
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
function M.rewrite(task, transform)
    local parts = task:get_parts() or {}
    if #parts == 0 or not parts[1]:is_multipart() then
        return nil, "expected a multipart MIME root"
    end
    if #parts > MAX_MIME_PARTS then return nil, "too many MIME parts" end
    if task:get_size() > MAX_MESSAGE_BYTES then return nil, "message exceeds MIME rewrite limit" end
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
        local info, err = validated_part_headers(parts[index], nl)
        if not info then return nil, err end
        validated[index] = info
    end
    local header = task:get_raw_headers()
    if not header then return nil, "missing message headers" end

    -- Preserve top-level preamble/epilogue; Rspamd's get_parts() walk only
    -- exposes MIME parts. Discarding those bytes would change valid mail.
    local preamble, epilogue = "", nil
    if type(task.get_rawbody) == "function" then
        local body = task:get_rawbody()
        if not body then return nil, "missing original multipart body" end
        local raw = tostring(body)
        local delimiter = "--" .. parts[1]:get_boundary()
        local first = raw:find(delimiter, 1, true)
        local closer = delimiter .. "--"
        local last, after_close, start_at = nil, nil, 1
        while true do
            local a, b = raw:find(closer, start_at, true)
            if not a then break end
            last, after_close, start_at = a, b, b + 1
        end
        if not first or not last or last < first then
            return nil, "top-level MIME delimiters not found"
        end
        preamble = raw:sub(1, first - 1)
        epilogue = raw:sub(after_close + 1)
    end
    local chunks = { tostring(header):gsub("[\r\n]+$", "") .. nl .. nl }
    if preamble ~= "" then chunks[#chunks + 1] = preamble end
    local function emit(content, add_nl)
        chunks[#chunks + 1] = content
        if add_nl ~= false then chunks[#chunks + 1] = nl end
    end
    local function emit_boundary(line)
        -- Boundary delimiters MUST start on a new line. Rspamd's raw
        -- attachment payload need not end with CRLF; do not concatenate
        -- a delimiter directly onto the final encoded byte.
        local last = tostring(chunks[#chunks] or "")
        if last:sub(-#nl) ~= nl then chunks[#chunks + 1] = nl end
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
                local original = tostring(raw_utf)
                local updated = transform(original, minor == "html")
                if type(updated) ~= "string" then return nil, "text transform failed" end
                if updated ~= original then
                    local part_headers = rewritten_part_headers(validated[index], minor == "html", nl)
                    local encoded = rspamd_util.encode_qp(updated, 76, task:get_newlines_type())
                    if not encoded then return nil, "quoted-printable encoding failed" end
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
    end
    while #stack > 0 do
        local closing = table.remove(stack)
        emit_boundary("--" .. closing .. "--")
        if #stack == 0 and epilogue ~= nil then
            -- The final MIME closing delimiter is followed by the original
            -- epilogue, including its original newline sequence.
            chunks[#chunks] = epilogue
        end
    end
    if changed == 0 then return nil, "no editable text was changed" end
    return chunks, changed
end

return M
