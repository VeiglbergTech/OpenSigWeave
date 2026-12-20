package.path = 'adapters/mailcow/rspamd/?.lua;' .. package.path
-- CI fixture: the separately registered guard must reject authenticated mail
-- when the injection callback is missing, but never affect incoming messages.
local errors = {}
package.preload["rspamd_logger"] = function()
    return {
        errx = function(_, fmt, id)
            errors[#errors + 1] = string.format(fmt, id)
        end
    }
end
-- A legacy installation has no domain-policy file/module at all. The guard
-- must still register and evaluate its historical global Failure Policy.
package.preload["opensigweave_domain_policy"] = function()
    error("unconfigured legacy guard must not load the optional policy module")
end
package.preload["ucl"] = function()
    return { parser = function() return {parse_string = function() return true end, get_object = function() return {} end} end }
end
package.preload["rspamd_util"] = function()
    return { random_hex = function(n) assert(n == 8); return "0011aabb" end }
end

local registered
local injector
local enabled = true
local failure_policy = "enabled"
local domain_policy_file = nil
rspamd_config = {
    get_all_opt = function(_, name)
        if name == "opensigweave" then return { failure_policy = failure_policy,
            domain_policy_file = domain_policy_file } end
        assert(name == "opensigweave_guard")
        return { enabled = enabled }
    end,
    get_symbol_callback = function(_, name)
        assert(name == "OPENSIGWEAVE_INJECT")
        return injector
    end,
    register_symbol = function(_, symbol)
        registered = symbol
    end,
}

local function task_case(user)
    local status = {}
    local task = {
        get_user = function() return user end,
        set_pre_result = function(_, action, message, module, _, priority)
            status.action = action
            status.message = message
            status.module = module
            status.priority = priority
        end
    }
    return task, status
end

dofile("adapters/mailcow/rspamd/opensigweave_guard.lua")
assert(registered and registered.name == "OPENSIGWEAVE_GUARD")
assert(registered.type == "postfilter")
assert(registered.flags == "empty,nostat")
local check = registered.callback

local inbound, inbound_result = task_case(nil)
assert(check(inbound) == false and not inbound_result.action,
    "unauthenticated inbound mail must be untouched")

local plugin_missing, missing_result = task_case("test@example.org")
assert(check(plugin_missing) == true)
assert(missing_result.action == "soft reject", "missing plugin must tempfail")
assert(missing_result.message:find("Error ID: 0011aabb", 1, true))
assert(missing_result.module == "opensigweave_guard")
assert(missing_result.priority == 3)
assert(#errors == 1 and errors[1]:find("SIGNATURE_PLUGIN_NOT_LOADED", 1, true))

injector = function() end
local healthy, healthy_result = task_case("test@example.org")
assert(check(healthy) == false and not healthy_result.action,
    "loaded signature plugin must not be blocked")

rspamd_config.get_symbol_callback = function() error("symbol table unavailable") end
local lookup_error, lookup_result = task_case("test@example.org")
assert(check(lookup_error) == true and lookup_result.action == "soft reject",
    "unable to verify registration must tempfail")

enabled = false
registered = nil
dofile("adapters/mailcow/rspamd/opensigweave_guard.lua")
assert(registered == nil, "guard must remain opt-in")

enabled = true
failure_policy = "disabled"
registered = nil
dofile("adapters/mailcow/rspamd/opensigweave_guard.lua")
assert(registered ~= nil, "global Disabled without Off evidence needs the opt-in guard")
failure_policy = "enabled"

-- Domain requirements apply even if the global policy is Disabled.
package.loaded["opensigweave_domain_policy"] = nil
package.preload["opensigweave_domain_policy"] = function() return {
    must_tempfail = function(task, policy)
        local sender = task:get_from(1)[1].addr
        return policy == "enabled" or sender ~= "sender@optional.test"
    end
} end
domain_policy_file = "/etc/rspamd/local.d/opensigweave-domain-policy.json"
failure_policy = "disabled"
rspamd_config.get_symbol_callback = function() return nil end
registered = nil
dofile("adapters/mailcow/rspamd/opensigweave_guard.lua")
assert(registered ~= nil, "Disabled must still enforce domain-level On")
local domain_guard = registered.callback
local off, off_result = task_case("sender@optional.test")
off.get_from = function() return {{addr="sender@optional.test"}} end
assert(domain_guard(off) == false and off_result.action == nil,
    "verified Off and global Disabled must pass without injector")
local on, on_result = task_case("sender@required.test")
on.get_from = function() return {{addr="sender@required.test"}} end
assert(domain_guard(on) == true and on_result.action == "soft reject",
    "domain On must reject despite global Disabled")
local inbound_domain, inbound_domain_result = task_case(nil)
inbound_domain.get_from = function() error("inbound sender must not be evaluated") end
assert(domain_guard(inbound_domain) == false and inbound_domain_result.action == nil,
    "unauthenticated incoming mail unaffected by opted-in guard")
failure_policy = "enabled"
registered = nil
dofile("adapters/mailcow/rspamd/opensigweave_guard.lua")
assert(registered and registered.callback(off) == true,
    "global Enabled must reject even with verified Off")
domain_policy_file = nil
failure_policy = "enabled"

for _, alias in ipairs({"standard", "tempfail", "strict", "light"}) do
    failure_policy = alias
    registered = nil
    dofile("adapters/mailcow/rspamd/opensigweave_guard.lua")
    assert(registered ~= nil, "legacy enabled alias must register guard: " .. alias)
end
for _, alias in ipairs({"none", "fail_open", "disabled"}) do
    failure_policy = alias
    registered = nil
    dofile("adapters/mailcow/rspamd/opensigweave_guard.lua")
    assert(registered ~= nil, "unknown required status must register guard: " .. alias)
end

-- The optional guard must respect the same intentionally skipped mail classes.
local function system_guard_case(auto, sender)
    local task, state = task_case("service@example.test")
    task.get_from = function() return {{addr=sender or "service@example.test"}} end
    task.get_header_raw = function(_, name)
        if name:lower() == "auto-submitted" then return auto end
        if name:lower() == "content-type" then return "text/plain" end
        return nil
    end
    task.get_header_count = function() return 0 end
    return task, state
end
local guard_auto, guard_auto_r = system_guard_case("auto-generated")
assert(check(guard_auto) == false and guard_auto_r.action == nil,
    "unallowlisted auto-generated mail is not a missing-signature failure")
local guard_reply, guard_reply_r = system_guard_case("auto-replied")
assert(check(guard_reply) == false and guard_reply_r.action == nil,
    "automatic replies must not trigger missing-injector rejection")
local original_opt = rspamd_config.get_all_opt
rspamd_config.get_all_opt = function(self, name)
    local options = original_opt(self, name)
    if name == "opensigweave" then options.system_mail_senders = {"service@example.test"} end
    return options
end
failure_policy = "enabled"
registered = nil
dofile("adapters/mailcow/rspamd/opensigweave_guard.lua")
assert(registered ~= nil)
local trusted_guard, trusted_guard_result = system_guard_case("auto-generated")
assert(registered.callback(trusted_guard) == true
    and trusted_guard_result.action == "soft reject",
    "trusted system sender must fail closed if the injector is missing")
rspamd_config.get_all_opt = original_opt

io.stderr:write("OpenSigWeave guard fixture passed\\n")
