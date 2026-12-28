-- Real callback logic, simulated Rspamd worker/HTTP/filesystem interfaces.
local source = arg[1] or "adapters/mailcow/rspamd/opensigweave_runtime.lua"
local requests, on_load, periodic, writes, status_body = {}, nil, nil, {}, nil
local warnings = 0
local now = 1800000000
local CACHE = "/etc/opensigweave-policy/runtime/policy.json"
local ADMIN = "/etc/opensigweave-policy/policy.json"
local current = {generated_at=now-1, policy_version=string.rep("a",64)}
package.loaded.rspamd_http = {request=function(opts) requests[#requests+1] = opts; return true end}
package.loaded.rspamd_util = {get_time=function() return now end, random_hex=function(n) return string.rep("b",n) end,
    create_file=function(path,mode) assert(path:sub(1,#CACHE)==CACHE and mode==384); return 42 end,
    close_file=function(fd) assert(fd==42); return true end}
package.loaded.rspamd_logger = {errx=function() end, warnx=function() warnings=warnings+1 end}
package.loaded.ucl = {to_format=function(body) status_body = body; return "fixture" end,
    parser=function() local value; return {parse_string=function(_, body) value=body; return true end,
        get_object=function() return {status=value} end} end}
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
    assert(mode=="wb" and path:sub(1,#CACHE)==CACHE and path:sub(#CACHE+1):match("^%.[a-f0-9]+%.tmp$"))
    return {write=function(_,raw) writes[#writes+1]=raw; return true end, close=function() return true end}
end
os.rename=function(_,path) assert(path==CACHE); current={generated_at=now,policy_version=string.rep("f",64)}; return true end
os.remove=function() error("unexpected remove") end
local module = assert(loadfile(source))()
assert(module.register(config,options,policy))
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
assert(periodic() and periodic() and #requests==1)
assert(requests[1].method=="GET" and requests[1].no_ssl_verify==false and requests[1].max_size==65536)
requests[1].callback(nil,200,"valid")
assert(#writes==1 and #requests==2 and status_body.last_sync_result=="success" and status_body.integrity=="unknown")
assert(status_body.policy_version==string.rep("f",64) and status_body.last_successful_sync_at==now*1000)
assert(periodic() and #requests==2)
requests[2].callback(nil,200,"accepted")
assert(warnings==0)
now=now+30
assert(periodic() and #requests==3)
requests[3].callback("outage",503,nil)
assert(#writes==1 and status_body.last_sync_result=="failed" and status_body.last_successful_sync_at==(now-30)*1000)
requests[4].callback("outage",503)
now=now+30
assert(periodic() and #requests==5)
requests[5].callback(nil,200,"valid")
assert(#writes==2 and status_body.last_sync_result=="success")
local before=warnings
requests[6].callback(nil,200,"host_conflict")
assert(warnings==before+1)
-- Recreated primary controller starts a new independent cycle; invalid policy
-- never replaces the last known good file.
on_load(config,"ev",{is_primary_controller=function() return true end})
now=now+30
assert(periodic() and #requests==7)
requests[7].callback(nil,200,"invalid")
assert(#writes==2 and status_body.last_sync_result=="failed")
requests[8].callback(nil,200,"accepted")
io.open, os.rename, os.remove=original_open,original_rename,original_remove
print("Primary controller, no overlap, policy refresh, heartbeat and recovery PASS")
