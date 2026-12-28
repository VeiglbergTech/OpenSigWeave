-- Real callback logic, simulated Rspamd worker/HTTP/filesystem interfaces.
local source = arg and arg[1]
if not source then
    local installed = io.open("/etc/osw-adapter/lua/opensigweave_runtime.lua", "rb")
    if installed then
        installed:close()
        source = "/etc/osw-adapter/lua/opensigweave_runtime.lua"
    else
        source = "adapters/mailcow/rspamd/opensigweave_runtime.lua"
    end
end
local requests, on_load, periodic, policy_writes, heartbeat_writes, formats, status_body = {}, nil, nil, {}, {}, {}, nil
local warnings, accepted_heartbeats = 0, 0
local task_mode = "ok"
local now = 1800000000
local CACHE = "/etc/opensigweave-policy/runtime/policy.json"
local HEARTBEAT = "/etc/opensigweave-policy/runtime/heartbeat.json"
local ADMIN = "/etc/opensigweave-policy/policy.json"
local current = {generated_at=now-1, policy_version=string.rep("a",64)}
package.loaded.rspamd_http = {request=function(opts) requests[#requests+1] = opts; return true end}
package.loaded.rspamd_util = {get_time=function() return now end, random_hex=function(n) return string.rep("b",n) end,
    create_file=function(path,mode)
        assert((path:sub(1,#CACHE)==CACHE or path:sub(1,#HEARTBEAT)==HEARTBEAT) and mode==384)
        return 42
    end,
    close_file=function(fd) assert(fd==42); return true end}
package.loaded.rspamd_logger = {errx=function() end, warnx=function() warnings=warnings+1 end,
    infox=function(_, message) if message == "OpenSigWeave: managed controller heartbeat accepted" then
        accepted_heartbeats=accepted_heartbeats+1 end end}
package.loaded.ucl = {to_format=function(body)
    formats[#formats+1] = body
    if body.schema_version == 2 then status_body = body end
    return "fixture"
end,
    parser=function() local value; return {parse_string=function(_, body) value=body; return true end,
        get_object=function() return {status=value} end} end}
package.loaded.rspamd_task = {create=function()
    local task = {}
    task.get_user=function() if task_mode == "throw_get_user" then error("fixture") end end
    task.set_pre_result=function(_, action)
        if task_mode == "throw_set_pre_result" then error("fixture") end
        if task_mode == "false_set_pre_result" then return false end
        task.action=action
    end
    task.has_pre_result=function()
        if task_mode == "misreports_pre_result" then return false, nil end
        return task.action ~= nil, task.action
    end
    task.destroy=function() end
    if task_mode == "missing_get_user" then task.get_user=nil end
    if task_mode == "missing_set_pre_result" then task.set_pre_result=nil end
    return task
end}
local config = {add_on_load=function(_, fn) on_load=fn end,
    add_periodic=function(_, ev, interval, fn) assert(ev == "ev" and interval == 30); periodic=fn end}
local options = {policy_sync_interval_seconds=30, api_url="https://engine.example.test/api/v1/engine/signatures/",
    engine_api_key=string.rep("k",64), runtime_installation_id=string.rep("a",32), runtime_root_sha256=string.rep("b",64),
    runtime_source_commit=string.rep("c",40), runtime_content_sha256=string.rep("d",64), runtime_config_revision=string.rep("e",64),
    runtime_engine_version="2026.12-beta", runtime_channel="beta", runtime_rspamd_version="4.2.3",
    domain_policy_file=ADMIN, domain_policy_runtime_file=CACHE}
local policy = {decode_snapshot=function(raw, fresh)
    assert(fresh)
    if raw == "valid" then return {generated_at=now, policy_version=string.rep("f",64)} end
end, read_current=function(admin, runtime) assert(admin==ADMIN and runtime==CACHE); return current end}
local original_open, original_rename, original_remove = io.open, os.rename, os.remove
io.open=function(path, mode)
    assert(mode=="wb" and (path:sub(1,#CACHE)==CACHE or path:sub(1,#HEARTBEAT)==HEARTBEAT)
        and path:match("%.[a-f0-9]+%.tmp$"))
    local target = path:sub(1,#HEARTBEAT)==HEARTBEAT and heartbeat_writes or policy_writes
    return {write=function(_,raw) target[#target+1]=raw; return true end, close=function() return true end}
end
os.rename=function(_,path)
    assert(path==CACHE or path==HEARTBEAT)
    if path == CACHE then current={generated_at=now,policy_version=string.rep("f",64)} end
    return true
end
os.remove=function() error("unexpected remove") end
local module = assert(loadfile(source))()
assert(module.register(config,options,policy))
for _, mode in ipairs({"missing_get_user", "throw_get_user", "missing_set_pre_result",
    "throw_set_pre_result", "false_set_pre_result", "misreports_pre_result"}) do
    task_mode=mode
    assert(not module.register(config,options,policy), "incompatible task API must block registration: " .. mode)
end
task_mode="ok"
local rejecting_on_load = {add_on_load=function() return false end, add_periodic=function() end}
assert(not module.register(rejecting_on_load,options,policy),
    "Rspamd rejecting controller runtime registration must fail qualification")
local throwing_on_load = {add_on_load=function() error("fixture") end, add_periodic=function() end}
assert(not module.register(throwing_on_load,options,policy),
    "throwing Rspamd controller registration must fail qualification")
local broken_periodic, broken_on_load = {}, nil
broken_periodic.add_on_load=function(_, fn) broken_on_load=fn end
broken_periodic.add_periodic=function() error("fixture") end
assert(module.register(broken_periodic,options,policy))
assert(not pcall(broken_on_load,broken_periodic,"ev",{is_primary_controller=function() return true end}),
    "throwing periodic registration must fail controller qualification")
local without_periodic = {add_on_load=function() end}
assert(not module.register(without_periodic,options,policy),
    "missing Rspamd periodic scheduler must fail capability qualification")
local saved_http_request = package.loaded.rspamd_http.request
package.loaded.rspamd_http.request = nil
assert(not module.register(config,options,policy),
    "missing Rspamd HTTP request API must fail capability qualification")
package.loaded.rspamd_http.request = saved_http_request
on_load(config,"ev",{is_primary_controller=function() return false end})
assert(not periodic)
local controller_ok = pcall(on_load,config,"ev",{})
assert(not controller_ok, "unverifiable controller worker identity must fail closed")
on_load(config,"ev",{is_primary_controller=function() return true end})
assert(periodic)
assert(#requests==1 and requests[1].method=="POST", "primary registration must send a runtime heartbeat")
requests[1].callback(nil,200,"accepted")
assert(accepted_heartbeats==1)
assert(#heartbeat_writes==1 and formats[2].schema==1 and formats[2].event=="heartbeat")
assert(formats[2].installation_id==string.rep("a",32)
    and formats[2].source_commit==string.rep("c",40)
    and formats[2].content_sha256==string.rep("d",64)
    and formats[2].applied_config_revision==string.rep("e",64)
    and formats[2].observed_at==now*1000,
    "accepted controller heartbeat must publish a generation-bound host receipt")
assert(periodic() and periodic() and #requests==2)
assert(requests[2].method=="GET" and requests[2].no_ssl_verify==false and requests[2].max_size==65536)
requests[2].callback(nil,200,"valid")
assert(#policy_writes==1 and #heartbeat_writes==1 and #requests==3
    and status_body.last_sync_result=="success" and status_body.integrity=="unknown")
assert(status_body.policy_version==string.rep("f",64) and status_body.last_successful_sync_at==now*1000)
assert(periodic() and #requests==3)
requests[3].callback(nil,200,"accepted")
assert(#heartbeat_writes==2)
assert(warnings==0)
now=now+30
assert(periodic() and #requests==4)
requests[4].callback("outage",503,nil)
assert(#policy_writes==1 and status_body.last_sync_result=="failed" and status_body.last_successful_sync_at==(now-30)*1000)
requests[5].callback("outage",503)
now=now+30
assert(periodic() and #requests==6)
requests[6].callback(nil,200,"valid")
assert(#policy_writes==2 and status_body.last_sync_result=="success")
local before=warnings
requests[7].callback(nil,200,"host_conflict")
assert(warnings==before+1 and #heartbeat_writes==2,
    "rejected Engine heartbeat must not publish a qualification receipt")
-- Recreated primary controller starts a new independent cycle; invalid policy
-- never replaces the last known good file.
on_load(config,"ev",{is_primary_controller=function() return true end})
now=now+30
assert(#requests==8 and requests[8].method=="POST")
requests[8].callback(nil,200,"accepted")
assert(periodic() and #requests==9)
requests[9].callback(nil,200,"invalid")
assert(#policy_writes==2 and status_body.last_sync_result=="failed")
io.open, os.rename, os.remove=original_open,original_rename,original_remove
print("Primary controller, accepted heartbeat receipt, no overlap, policy refresh and recovery PASS")
