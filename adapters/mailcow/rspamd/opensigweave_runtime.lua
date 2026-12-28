-- One existing controller worker owns policy refresh and heartbeat. No task
-- callback, external process or automatic administrative configuration update.
local http = require "rspamd_http"
local util = require "rspamd_util"
local logger = require "rspamd_logger"
local ucl = require "ucl"
local task_api = require "rspamd_task"
local M = {}
local CACHE = "/etc/opensigweave-policy/runtime/policy.json"
local HEARTBEAT = "/etc/opensigweave-policy/runtime/heartbeat.json"
local ADMIN = "/etc/opensigweave-policy/policy.json"
local MAX_POLICY = 65536

local function has_function(object, name)
    if object == nil then return false end
    local ok, value = pcall(function() return object[name] end)
    return ok and type(value) == "function"
end

local function task_api_compatible(config)
    if not has_function(task_api, "create") then return false end
    local created, task = pcall(task_api.create, config)
    if not created or task == nil then return false end

    local user_lookup_ok, get_user = pcall(function() return task.get_user end)
    local user_call_ok, user = false, nil
    if user_lookup_ok and type(get_user) == "function" then
        local called, value = pcall(get_user, task)
        user_call_ok = called and (value == nil or type(value) == "string")
        user = value
    end

    local reject_lookup_ok, set_pre_result = pcall(function() return task.set_pre_result end)
    local reject_call_ok, reject_result = false, nil
    if reject_lookup_ok and type(set_pre_result) == "function" then
        reject_call_ok, reject_result = pcall(set_pre_result, task, "soft reject",
            "OpenSigWeave runtime qualification", "opensigweave", nil, 3)
    end
    local verify_lookup_ok, has_pre_result = pcall(function() return task.has_pre_result end)
    local verified, has_result, action = false, false, nil
    if verify_lookup_ok and type(has_pre_result) == "function" then
        verified, has_result, action = pcall(has_pre_result, task)
    end

    local destroy_ok, destroy = pcall(function() return task.destroy end)
    if destroy_ok and type(destroy) == "function" then pcall(destroy, task) end
    return user_call_ok and (user == nil or type(user) == "string")
        and reject_call_ok and reject_result ~= false
        and verified and has_result == true and action == "soft reject"
end

local function hex(value, size)
    return type(value) == "string" and #value == size and not value:find("[^a-f0-9]")
end

local function write_cache(path, raw)
    -- This directory is a dedicated bind mount, writable only by the Rspamd
    -- service identity. A random same-directory name avoids collisions and
    -- rename publishes a complete file to all workers at once.
    local suffix = util.random_hex(32)
    if not hex(suffix, 32) then return false end
    local temporary = path .. "." .. suffix .. ".tmp"
    local fd = util.create_file(temporary, 384) -- 0600, independent of umask
    if not fd then return false end
    if not util.close_file(fd) then os.remove(temporary); return false end
    local file = io.open(temporary, "wb")
    if not file then os.remove(temporary); return false end
    local written = file:write(raw)
    local closed = file:close()
    if not written or not closed or not os.rename(temporary, path) then
        os.remove(temporary)
        return false
    end
    return true
end

local function write_policy(raw)
    return write_cache(CACHE, raw)
end

function M.register(config, options, policy)
    local interval = options.policy_sync_interval_seconds
    local base = type(options.api_url) == "string" and options.api_url:match("^(https://[A-Za-z0-9.:%[%]%-]+)/api/v1/engine/signatures/$")
    if type(interval) ~= "number" or interval ~= math.floor(interval) or interval < 30 or interval > 3600
        or not base or type(options.engine_api_key) ~= "string" or #options.engine_api_key < 32
        or not hex(options.runtime_installation_id, 32) or not hex(options.runtime_root_sha256, 64)
        or not hex(options.runtime_source_commit, 40) or not hex(options.runtime_content_sha256, 64)
        or not hex(options.runtime_config_revision, 64)
        or type(options.runtime_engine_version) ~= "string" or #options.runtime_engine_version > 24
        or (options.runtime_channel ~= "stable" and options.runtime_channel ~= "beta")
        or type(options.runtime_rspamd_version) ~= "string" or #options.runtime_rspamd_version > 64
        or options.domain_policy_file ~= ADMIN or options.domain_policy_runtime_file ~= CACHE
        or type(policy.decode_snapshot) ~= "function" or type(policy.read_current) ~= "function"
        or type(util.random_hex) ~= "function" or type(util.get_time) ~= "function"
        or type(util.create_file) ~= "function" or type(util.close_file) ~= "function"
        or not has_function(config, "add_on_load") or not has_function(config, "add_periodic")
        or not has_function(http, "request") or not has_function(ucl, "to_format")
        or not has_function(ucl, "parser") or not has_function(logger, "infox")
        or not task_api_compatible(config) then
        logger.errx(config, "OpenSigWeave: required Rspamd runtime capabilities are unavailable")
        return false
    end

    local function on_load(cfg, ev_base, worker)
        if not has_function(worker, "is_primary_controller")
            or not has_function(cfg, "add_periodic") then
            error("OpenSigWeave: required controller worker capabilities are unavailable")
        end
        local controller_ok, primary = pcall(worker.is_primary_controller, worker)
        if not controller_ok or type(primary) ~= "boolean" then
            error("OpenSigWeave: controller worker identity could not be verified")
        end
        if not primary then return end
        local pending = false
        local last_success = nil
        local function observed_ms()
            return math.floor(util.get_time() * 1000)
        end
        local function write_heartbeat()
            local raw = ucl.to_format({schema=1, event="heartbeat",
                installation_id=options.runtime_installation_id,
                source_commit=options.runtime_source_commit,
                content_sha256=options.runtime_content_sha256,
                applied_config_revision=options.runtime_config_revision,
                observed_at=observed_ms()}, "json-compact")
            return type(raw) == "string" and #raw <= 4096 and write_cache(HEARTBEAT, raw)
        end
        local function complete()
            pending = false
        end
        local function report(result, current)
            pending = true
            local body = ucl.to_format({schema_version=2, adapter="mailcow_rspamd",
                installation_id=options.runtime_installation_id, root_sha256=options.runtime_root_sha256,
                observed_at=observed_ms(), installation_state="installed", event="heartbeat",
                source_commit=options.runtime_source_commit, content_sha256=options.runtime_content_sha256,
                engine_version=options.runtime_engine_version, channel=options.runtime_channel,
                rspamd_version=options.runtime_rspamd_version, applied_config_revision=options.runtime_config_revision,
                policy_version=current and current.policy_version or nil,
                last_sync_result=result, last_successful_sync_at=last_success,
                integrity="unknown", compatibility="unknown"}, "json-compact")
            local ok, started = pcall(http.request, {url=base .. "/api/v1/engine/adapter-status",
                config=cfg, ev_base=ev_base, method="POST", body=body, timeout=10,
                max_size=4096, no_ssl_verify=false, headers={["X-Engine-Key"]=options.engine_api_key,
                ["Content-Type"]="application/json"}, callback=function(err, code, body)
                    local accepted = false
                    if not err and code == 200 and body then
                        local ok, value = pcall(function()
                            local parser = ucl.parser()
                            if not parser:parse_string(tostring(body)) then return nil end
                            return parser:get_object()
                        end)
                        accepted = ok and type(value) == "table" and value.status == "accepted"
                    end
                    if accepted then
                        local receipt_ok, recorded = pcall(write_heartbeat)
                        if receipt_ok and recorded then
                            logger.infox(cfg, "OpenSigWeave: managed controller heartbeat accepted")
                        else
                            logger.warnx(cfg, "OpenSigWeave: accepted controller heartbeat receipt could not be recorded")
                        end
                    else
                        logger.warnx(cfg, "OpenSigWeave: runtime status delivery failed or host binding rejected")
                    end
                    complete()
                end})
            if not ok or not started then complete() end
        end
        local function policy_result(err, code, body)
            local result = "failed"
            if not err and code == 200 and body then
                local raw = tostring(body)
                local snapshot = policy.decode_snapshot(raw, true)
                local current = policy.read_current(ADMIN, CACHE)
                if snapshot and (not current or (snapshot.generated_at > current.generated_at
                    or (snapshot.generated_at == current.generated_at and snapshot.policy_version == current.policy_version)))
                    and write_policy(raw) then
                    last_success = observed_ms()
                    result = "success"
                end
            end
            local current = policy.read_current(ADMIN, CACHE)
            if not current then result = "failed" end
            if result ~= "success" then logger.warnx(cfg, "OpenSigWeave: policy refresh failed; retaining last valid policy") end
            report(result, current)
        end
        local function tick()
            if pending then return true end
            pending = true
            local ok, started = pcall(http.request, {url=base .. "/api/v1/mail/domain-policy",
                config=cfg, ev_base=ev_base, method="GET", timeout=10, max_size=MAX_POLICY,
                no_ssl_verify=false, headers={["X-Engine-Key"]=options.engine_api_key,
                ["Accept-Encoding"]="identity"}, callback=function(err, code, body)
                    local handled = pcall(policy_result, err, code, body)
                    if not handled then
                        logger.warnx(cfg, "OpenSigWeave: periodic policy callback failed")
                        complete()
                    end
                end})
            if not ok or not started then
                local handled = pcall(policy_result, true, 0, nil)
                if not handled then complete() end
            end
            return true
        end
        local scheduled, handle = pcall(function() return cfg:add_periodic(ev_base, interval, tick) end)
        if not scheduled or handle == false then
            error("OpenSigWeave: required controller periodic runtime registration failed")
        end
        report("unknown", policy.read_current(ADMIN, CACHE))
    end
    local registered, result = pcall(function() return config:add_on_load(on_load) end)
    if not registered or result == false then
        logger.errx(config, "OpenSigWeave: Rspamd rejected controller capability registration")
        return false
    end
    return true
end

return M
