-- Add bounded CID image parts without changing the bytes of existing MIME leaves.
-- The first related part is the fully rendered original email MIME body.
local rspamd_util = require "rspamd_util"
local M = {}
local MAX_IMAGES = 6
local MAX_ENCODED_BYTES = 6 * 1024 * 1024
local DEFAULT_OUTPUT_BYTES = 50 * 1024 * 1024
local MAX_CONFIGURED_INPUT_BYTES = 100 * 1024 * 1024
local MAX_CONFIGURED_OUTPUT_BYTES = 125 * 1024 * 1024

local function output_limit_for(policy)
    if policy == nil then return DEFAULT_OUTPUT_BYTES end
    if type(policy) ~= "table" then return nil end
    local input, output = policy.input_bytes, policy.output_bytes
    if type(input) ~= "number" or type(output) ~= "number"
        or input ~= input or output ~= output
        or input < 1024 * 1024 or input > MAX_CONFIGURED_INPUT_BYTES
        or output < input or output > MAX_CONFIGURED_OUTPUT_BYTES
        or input ~= math.floor(input) or output ~= math.floor(output) then
        return nil
    end
    return output
end

local function newline(task)
    local kind = task:get_newlines_type()
    if kind == "cr" then return "\r" end
    if kind == "lf" then return "\n" end
    return "\r\n"
end

local function safe_asset(asset)
    if type(asset) ~= "table" then return false end
    local filename = asset.filename
    local cid = asset.content_id
    local media = asset.content_type
    local encoded = asset.base64
    if type(filename) ~= "string" or type(cid) ~= "string"
        or type(media) ~= "string" or type(encoded) ~= "string" then return false end
    local digest, extension = filename:match("^([a-f0-9]+)%.([a-z]+)$")
    if not digest or #digest ~= 64 then return false end
    local types = { png = "image/png", jpg = "image/jpeg",
        gif = "image/gif", webp = "image/webp" }
    if media ~= types[extension] then return false end
    -- The engine binds each CID to the actual immutable content-addressed file.
    if cid ~= ("osw-" .. digest .. "@assets.opensigweave.invalid") then return false end
    if #encoded == 0 or #encoded > 3 * 1024 * 1024
        or not encoded:match("^[A-Za-z0-9+/]+=?=?$") or #encoded % 4 ~= 0 then return false end
    return true
end

-- The production path keeps unchanged MIME body segments as original
-- rspamd_text views. Rspamd 4.2.3 task:set_message(table) materializes its
-- final native pool buffer once; this avoids the *additional* full Lua copies.
-- Never use tostring() on a full rspamd_text message or attachment.
local MAX_HEADER_BYTES = 256 * 1024

local function chunk_length(chunk)
    if type(chunk) == "string" then return #chunk end
    if type(chunk) ~= "userdata" then return nil end
    local ok, len = pcall(function() return chunk:len() end)
    if not ok or type(len) ~= "number" or len < 0
        or len ~= math.floor(len) then return nil end
    return len
end

local function chunk_slice(chunk, first, last)
    if first > last then return "" end
    if type(chunk) == "string" then return chunk:sub(first, last) end
    local ok, view = pcall(function() return chunk:sub(first, last) end)
    if not ok or type(view) ~= "userdata" or chunk_length(view) ~= last - first + 1 then
        return nil
    end
    return view
end

local function short_bytes(chunk, first, last)
    local view = chunk_slice(chunk, first, last)
    if view == nil then return nil end
    if type(view) == "string" then return view end
    local ok, value = pcall(tostring, view)
    if not ok or type(value) ~= "string" or #value ~= last - first + 1 then
        return nil
    end
    return value
end

-- Validates every indexed entry and refuses sparse/associative chunk tables:
-- ipairs() alone could silently drop all data after the first nil.
local function validated_chunks(message, output_limit)
    if type(message) == "string" then return {message}, {#message}, #message end
    if type(message) ~= "table" then return nil, "missing outgoing message" end
    local count = #message
    if count == 0 then return nil, "missing outgoing message" end
    for key in pairs(message) do
        if type(key) ~= "number" or key < 1 or key > count or key ~= math.floor(key) then
            return nil, "invalid outgoing MIME chunk"
        end
    end
    local lengths, total = {}, 0
    for i = 1, count do
        local len = chunk_length(message[i])
        if not len then return nil, "invalid outgoing MIME chunk" end
        total = total + len
        if total > output_limit then
            return nil, "outgoing message exceeds MIME limit"
        end
        lengths[i] = len
    end
    return message, lengths, total
end

-- Inspect at most the top-level header limit, never the full attachment.
-- The CRLFCRLF terminator may straddle any combination of Lua/rspamd_text
-- chunks. Only this bounded prefix becomes a Lua string.
local function split_original(chunks, lengths, nl)
    local terminator = nl .. nl
    local prefix, prefix_size, split = {}, 0, nil
    local limit = MAX_HEADER_BYTES + #terminator
    for i = 1, #chunks do
        if prefix_size >= limit then break end
        local take = math.min(lengths[i], limit - prefix_size)
        if take > 0 then
            local sample = short_bytes(chunks[i], 1, take)
            if sample == nil then return nil, "invalid outgoing MIME chunk" end
            prefix[#prefix + 1] = sample
            prefix_size = prefix_size + take
            local candidate = table.concat(prefix)
            split = candidate:find(terminator, 1, true)
            if split then
                if split - 1 > MAX_HEADER_BYTES then
                    return nil, "outgoing MIME headers exceed limit"
                end
                local body_start = split + #terminator
                local body, body_lengths, seen = {}, {}, 0
                for index = 1, #chunks do
                    local length = lengths[index]
                    -- body_start is one-based over the unmodified original.
                    local start = body_start - seen
                    if start <= length and length > 0 then
                        local piece
                        if start <= 1 then
                            piece = chunks[index]
                        else
                            piece = chunk_slice(chunks[index], start, length)
                        end
                        if not piece then return nil, "invalid outgoing MIME chunk" end
                        body[#body + 1] = piece
                        body_lengths[#body_lengths + 1] = length - math.max(1, start) + 1
                    end
                    seen = seen + length
                end
                return candidate:sub(1, split - 1), body, body_lengths
            end
        end
    end
    if prefix_size >= limit then return nil, "outgoing MIME headers exceed limit" end
    return nil, "missing message header terminator"
end

local function body_ends_with(body, lengths, nl)
    local tail, remaining = {}, #nl
    for i = #body, 1, -1 do
        if remaining == 0 then break end
        local size = lengths[i]
        local take = math.min(size, remaining)
        if take > 0 then
            local part = short_bytes(body[i], size - take + 1, size)
            if not part then return nil end
            table.insert(tail, 1, part)
            remaining = remaining - take
        end
    end
    return remaining == 0 and table.concat(tail) == nl
end

function M.wrap_chunks(task, message, assets, policy)
    local output_limit = output_limit_for(policy)
    if not output_limit then return nil, "invalid configured MIME limits" end
    if type(assets) ~= "table" or #assets == 0 or #assets > MAX_IMAGES then
        return nil, "invalid number of inline assets"
    end
    local source, lengths, total = validated_chunks(message, output_limit)
    if not source then return nil, lengths end
    if total > output_limit then return nil, "outgoing message exceeds MIME limit" end
    local nl = newline(task)
    local original_headers, body, body_lengths = split_original(source, lengths, nl)
    if not original_headers then return nil, body end
    local outer, inner = {}, {}
    local seen_ct, seen_mime = false, false
    local destination = nil
    for line in (original_headers .. nl):gmatch("(.-)" .. nl) do
        if line:match("^[ \t]") then
            if not destination or #destination == 0 then return nil, "invalid folded MIME header" end
            destination[#destination] = destination[#destination] .. nl .. line
        else
            local name = line:match("^([%w%-]+):")
            if not name then return nil, "invalid outgoing MIME headers" end
            name = name:lower()
            if name == "content-type" then
                if seen_ct then return nil, "duplicate top-level MIME content type" end
                seen_ct = true
            elseif name == "mime-version" then
                seen_mime = true
            end
            if name:match("^content%-") then destination = inner else destination = outer end
            destination[#destination + 1] = line
        end
    end
    if not seen_ct then return nil, "missing top-level MIME content type" end
    local parts = type(task.get_parts) == "function" and (task:get_parts() or {}) or {}
    if #parts + #assets + 1 > 256 then return nil, "too many MIME parts" end

    local size = 0
    local unique = {}
    for _, asset in ipairs(assets) do
        if not safe_asset(asset) then return nil, "invalid managed CID image" end
        if unique[asset.content_id:lower()] then return nil, "duplicate content ID" end
        unique[asset.content_id:lower()] = true
        size = size + #asset.base64
        if size > MAX_ENCODED_BYTES then return nil, "inline assets exceed limit" end
    end
    -- Real Rspamd mimepart:get_headers() returns opaque rspamd_text, NOT
    -- an array of header fields. Query Content-ID directly through the
    -- documented mimepart:get_header_raw() API instead.
    for _, part in ipairs(parts) do
        if type(part.get_header_raw) == "function" then
            local count = type(part.get_header_count) == "function"
                and part:get_header_count("Content-ID") or 0
            if count and count > 1 then return nil, "duplicate existing content ID headers" end
            local raw = part:get_header_raw("Content-ID")
            if raw ~= nil then
                local value = tostring(raw):gsub("^%s+", ""):gsub("%s+$", "")
                local id = value:match("^<([^<>]+)>$") or value:match("^(%S+)$")
                if not id then return nil, "invalid existing content ID" end
                if unique[id:lower()] then return nil, "existing content ID collision" end
            end
        elseif type(part.get_headers) == "function" then
            -- Standalone Lua tests or older mocks may expose a parsed table;
            -- never assume a real Rspamd MIME part has that representation.
            local headers = part:get_headers()
            if type(headers) ~= "table" then return nil, "parsed MIME headers unavailable" end
            for _, header in ipairs(headers) do
                if type(header) == "table" and type(header.name) == "string"
                    and header.name:lower() == "content-id" then
                    local value = header.value or header.decoded
                    if type(value) ~= "string" then return nil, "invalid existing content ID" end
                    local id = value:match("<([^>]+)>") or value:match("^%s*(%S+)%s*$")
                    if id and unique[id:lower()] then return nil, "existing content ID collision" end
                end
            end
        end
    end
    for _, header in ipairs(inner) do
        if header:lower():match("^content%-id:") then
            local id = header:match("<([^>]+)>")
            if id and unique[id:lower()] then return nil, "existing content ID collision" end
        end
    end
    if total + size + 4096 + #assets * 1024 > output_limit then
        return nil, "outgoing message exceeds MIME limit"
    end
    if not seen_mime then outer[#outer + 1] = "MIME-Version: 1.0" end

    local boundary = "----OSWCID" .. rspamd_util.random_hex(16)
    -- RFC 2387/2557 require type= to name the actual first (root) MIME part.
    -- Its original Content-Type can be text/html, multipart/alternative,
    -- multipart/mixed or another supported root. Do not assume HTML.
    local root_type = nil
    for _, header in ipairs(inner) do
        -- Strip the root Content-Type parameters; RFC 2387 requires type to
        -- match the first related child's media type, including subtypes
        -- such as multipart/alternative or text/html.
        local kind = header:lower():match("^content%-type:%s*([^;%s]+)")
        if kind and kind:match("^[%w!#$&^_.+%-]+/[%w!#$&^_.+%-]+$") then
            root_type = kind
            break
        end
    end
    if not root_type then return nil, "missing root MIME content type" end
    local related_ct = 'multipart/related; type="' .. root_type .. '"; boundary="' .. boundary .. '"'
    outer[#outer + 1] = "Content-Type: " .. related_ct
    local chunks = {
        table.concat(outer, nl), nl, nl,
        "--" .. boundary, nl,
        table.concat(inner, nl), nl, nl,
    }
    -- Keep original attachment/body userdata, retaining zero-copy views
    -- until the documented native task:set_message(table) boundary.
    for i = 1, #body do chunks[#chunks + 1] = body[i] end
    local terminated = body_ends_with(body, body_lengths, nl)
    if terminated == nil then return nil, "invalid outgoing MIME chunk" end
    if not terminated then chunks[#chunks + 1] = nl end
    for _, asset in ipairs(assets) do
        -- Lua patterns do not support {76}; construct RFC 2045 compliant
        -- base64 lines explicitly (maximum 76 printable characters per line).
        local lines = {}
        for offset = 1, #asset.base64, 76 do
            lines[#lines + 1] = asset.base64:sub(offset, offset + 75)
        end
        local encoded = table.concat(lines, nl)
        chunks[#chunks + 1] = "--" .. boundary .. nl
        chunks[#chunks + 1] = "Content-Type: " .. asset.content_type .. nl
        chunks[#chunks + 1] = "Content-Disposition: inline; filename=\"" .. asset.filename .. "\"" .. nl
        chunks[#chunks + 1] = "Content-Transfer-Encoding: base64" .. nl
        chunks[#chunks + 1] = "Content-ID: <" .. asset.content_id .. ">" .. nl .. nl
        chunks[#chunks + 1] = encoded
        if encoded:sub(-#nl) ~= nl then chunks[#chunks + 1] = nl end
    end
    chunks[#chunks + 1] = "--" .. boundary .. "--" .. nl
    -- Exact check in addition to the pre-allocation conservative guard:
    -- never pass an oversized output into Rspamd's native message pool.
    local output_size = 0
    for _, piece in ipairs(chunks) do
        local len = chunk_length(piece)
        if not len then return nil, "invalid outgoing MIME chunk" end
        output_size = output_size + len
        if output_size > output_limit then
            return nil, "outgoing message exceeds MIME limit"
        end
    end
    return chunks, related_ct
end

-- Compatibility-only API: callers expecting a fully materialized Lua string.
-- The production injector uses wrap_chunks() directly.
function M.wrap(task, message, assets, policy)
    local output_limit = output_limit_for(policy)
    if not output_limit then return nil, "invalid configured MIME limits" end
    if type(message) == "table" then
        local pieces, total = {}, 0
        local count = #message
        for key in pairs(message) do
            if type(key) ~= "number" or key < 1 or key > count or key ~= math.floor(key) then
                return nil, "invalid outgoing MIME chunk"
            end
        end
        for i = 1, count do
            local piece = message[i]
            if type(piece) == "userdata" then
                local ok, raw = pcall(tostring, piece)
                if not ok or type(raw) ~= "string" then
                    return nil, "invalid outgoing MIME chunk"
                end
                piece = raw
            end
            if type(piece) ~= "string" then return nil, "invalid outgoing MIME chunk" end
            total = total + #piece
            if total > output_limit then return nil, "outgoing message exceeds MIME limit" end
            pieces[#pieces + 1] = piece
        end
        message = table.concat(pieces)
    end
    local chunks, content_type = M.wrap_chunks(task, message, assets, policy)
    if not chunks then return nil, content_type end
    -- All chunks are strings in this legacy path.
    return table.concat(chunks), content_type
end

return M
