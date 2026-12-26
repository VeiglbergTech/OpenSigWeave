-- Offline policy decisions with a controlled parser, I/O and clock.
package.path = 'adapters/mailcow/rspamd/?.lua;' .. package.path
local fixture
local file_available = true
local saved_open, saved_time = io.open, os.time
io.open = function(path, mode)
    if not file_available or path ~= '/tmp/osw-policy-fixture.json' then return nil end
    return {read=function(_, bytes) return 'OSW_POLICY_FIXTURE' end, close=function() end}
end
local clock = 1000
os.time = function() return clock end
package.preload['ucl'] = function() return {parser=function()
    return {parse_string=function() return true end, get_object=function() return fixture end}
end} end
package.preload['rspamd_cryptobox_hash'] = function() return {
    create_specific=function(kind)
        assert(kind == 'sha256')
        local payload
        return {
            update=function(_, s) payload = s end,
            hex=function()
                if payload == '{"example.test":false,"sub.example.test":true}' then return '8753c6e3ec13424cefc1b9d9aa2987ccbe2c01cfd5892b75388f5017447a50e6' end
                return string.rep('0', 64)
            end
        }
    end
} end
local policy = require 'opensigweave_domain_policy'
local opts = {domain_policy_file='/tmp/osw-policy-fixture.json'}
local t = {
    get_user=function() return 'tester' end,
    get_from=function() return {{addr='tester@EXAMPLE.test'}} end,
    get_header_raw=function() error('untrusted From header must never be used') end,
}
fixture = {format='opensigweave-domain-policy-v2',generated_at=900,
    policy_version='8753c6e3ec13424cefc1b9d9aa2987ccbe2c01cfd5892b75388f5017447a50e6',
    domains={['example.test']=false, ['sub.example.test']=true}}
assert(policy.must_tempfail(t, 'enabled', opts), 'global Enabled rejects even verified Off')
assert(not policy.must_tempfail(t, 'disabled', opts), 'Off independent of global mode')
local admin_open = io.open
opts.domain_policy_runtime_file = '/tmp/osw-runtime-fixture.json'
io.open = function(path, mode)
    if path == opts.domain_policy_runtime_file then return nil, 'missing', 2 end
    return admin_open(path, mode)
end
assert(not policy.must_tempfail(t, 'disabled', opts), 'missing runtime uses verified admin policy')
io.open = function(path, mode)
    if path == opts.domain_policy_runtime_file then
        return {read=function() return nil end, close=function() end}
    end
    return admin_open(path, mode)
end
assert(policy.must_tempfail(t, 'disabled', opts), 'corrupt runtime must not revive older Off')
io.open = function(path, mode)
    if path == opts.domain_policy_runtime_file then
        return {read=function() return 'OSW_POLICY_FIXTURE' end, close=function() end}
    end
    return nil, 'missing', 2
end
assert(policy.must_tempfail(t, 'disabled', opts), 'missing admin anchor must not revive an old runtime Off')
io.open = admin_open
opts.domain_policy_runtime_file = nil
local canonical = '{"format":"opensigweave-domain-policy-v2","generated_at":900,"policy_version":"'
    .. fixture.policy_version .. '","domains":{"example.test":false,"sub.example.test":true}}'
assert(policy.decode_snapshot(canonical, true), 'fresh exact canonical snapshot')
assert(not policy.decode_snapshot(canonical .. '\n', true), 'noncanonical fresh response refused')
assert(not policy.decode_snapshot(canonical:gsub('"generated_at":900', '"generated_at":900,"generated_at":900'), true),
    'duplicate fields refused even with permissive parser')
local required = {get_user=t.get_user, get_from=function() return {{addr='tester@sub.example.test'}} end}
assert(policy.must_tempfail(required, 'enabled', opts), 'Enabled must reject required domain')
assert(policy.must_tempfail(required, 'disabled', opts), 'domain On overrides global Disabled')
local unknown = {get_user=t.get_user, get_from=function() return {{addr='tester@unknown.test'}} end}
assert(policy.must_tempfail(unknown, 'enabled', opts), 'Enabled must reject unknown domains')
assert(policy.must_tempfail(unknown, 'disabled', opts), 'unknown domain cannot prove required Off')
local unrelated = {get_user=t.get_user, get_from=function() return {{addr='tester@otherexample.test'}} end}
assert(policy.must_tempfail(unrelated, 'enabled', opts), 'no suffix inheritance in Enabled')
local unauth = {get_user=function() return nil end,get_from=function() error('unsafe') end}
assert(policy.must_tempfail(unauth, 'enabled', opts), 'unauthenticated is not an exemption')
clock = 1000 + 45 * 86400
assert(not policy.must_tempfail(t, 'disabled', opts), 'v2 Off with global Disabled survives >24 hours')
clock = 1000
opts.domain_policy_force_required = {'EXAMPLE.test'}
assert(policy.must_tempfail(t, 'enabled', opts), 'local required override applies in Enabled')
assert(policy.must_tempfail(t, 'disabled', opts), 'emergency On overrides global Disabled')
opts.domain_policy_force_required = {'other.test'}
assert(not policy.must_tempfail(t, 'disabled', opts), 'strict override must be exact')
opts.domain_policy_force_required = {'*.example.test'}
assert(policy.must_tempfail(t, 'enabled', opts), 'invalid emergency override fails closed in Enabled')
opts.domain_policy_force_required = nil
fixture.domains['bad name.test']=false
assert(policy.must_tempfail(t, 'enabled', opts), 'malformed entry invalidates snapshot')
assert(policy.must_tempfail(t, 'disabled', opts), 'corrupt snapshot does not prove Off')
fixture.domains['bad name.test']=nil
fixture.policy_version='garbled'
assert(policy.must_tempfail(t, 'enabled', opts), 'invalid policy version invalidates snapshot')
fixture.policy_version='8753c6e3ec13424cefc1b9d9aa2987ccbe2c01cfd5892b75388f5017447a50e6'
fixture.domains['sub.example.test']=false
assert(policy.must_tempfail(required, 'enabled', opts),
    'forged Off exemption for required domain must fail on digest mismatch')
fixture.domains['sub.example.test']=true
file_available=false
assert(policy.must_tempfail(t, 'enabled', opts), 'Enabled rejects when policy file is missing')
assert(policy.must_tempfail(t, 'disabled', opts), 'missing policy does not prove Off')
file_available=true
-- Backward compatibility: v1 still honors expiry; v2 is required for indefinite offline use.
fixture = {format='opensigweave-domain-policy-v1',generated_at=900,expires_at=1900,
  domains={['example.test']=false}}
assert(not policy.must_tempfail(t, 'disabled', opts), 'legacy active policy')
assert(not policy.must_tempfail(t, 'disabled', opts),
    'unexpired v1 Off exemption works only with global Disabled')
clock = 1901
assert(policy.must_tempfail(t, 'enabled', opts), 'legacy expired must fail closed')
assert(policy.must_tempfail(t, 'disabled', opts), 'expired v1 cannot prove Off')
assert(policy.must_tempfail(t, 'disabled', {}), 'missing snapshot cannot prove Off')
assert(policy.must_tempfail(t, 'enabled', {}), 'legacy global enabled')
io.open, os.time = saved_open, saved_time
io.stderr:write('Offline domain policy decisions passed\n')
