/* End-to-end controller contract: provider-local group drafts and existing APIs.
 * No external IdP, browser, mail server or production installation is involved.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('static/js/portal.js', 'utf8');
const start = source.indexOf('function identityProviderManager() {');
const end = source.indexOf('function signatureManager()', start);
assert.ok(start !== -1 && end > start);

const roles = ['administrator', 'signature_administrator', 'auditor',
    'signature_user', 'backup_administrator'].map(value => ({value, label:value}));
let next = 10;
const clone = value => JSON.parse(JSON.stringify(value));
const store = {
    providers: [
        {id:'first', display_name:'First OIDC', provider_type:'oidc', is_enabled:true,
            configured:true, settings:{OIDC_CLIENT_ID:'first-client', OIDC_DISCOVERY_URL:'https://first.example'}},
        {id:'second', display_name:'Second OIDC', provider_type:'oidc', is_enabled:true,
            configured:true, settings:{OIDC_CLIENT_ID:'second-client', OIDC_DISCOVERY_URL:'https://second.example'}},
        {id:'directory', display_name:'Directory', provider_type:'ldap', is_enabled:true,
            configured:true, settings:{LDAP_URL:'ldaps://dc.example', LDAP_VERIFY_CERTIFICATE:true}}
    ],
    maps: {
        first: [{id:'m1',provider_id:'first',group_value:'WebAdmins',role:'administrator',is_enabled:true},
                {id:'m2',provider_id:'first',group_value:'Auditors',role:'auditor',is_enabled:false}],
        second: [{id:'m3',provider_id:'second',group_value:'Different',role:'signature_user',is_enabled:true}],
        directory: []
    },
    provisioning: {
        first: [], second: [],
        directory:[{id:'p1',provider_id:'directory',group_value:'AllowedMail',is_enabled:false}]
    }
};
const calls = [];
const notices = [];
const copied = [];
let failNextWrite = false;
function response(body, status=200) { return {ok:status<400, status, json:async()=>clone(body)}; }
async function fetch(url, opts={}) {
    const method = opts.method || 'GET';
    const u = new URL(url, 'https://test.example');
    const path = u.pathname;
    calls.push({path, method, body:opts.body});
    if (path === '/api/admin/local-browser-session-settings')
        return response({duration_seconds:3600, offer_remember_me:true,
                         remember_duration_seconds:86400});
    if (path === '/api/admin/oidc-role-mappings/roles') return response(roles);
    if (path === '/api/admin/oidc-redirect-default')
        return response({redirect_uri_template:'https://sign.example/auth/{slug}'});
    if (path === '/api/admin/identity-providers' && method === 'GET') return response(store.providers);
    if (path.startsWith('/api/admin/identity-providers/') && method === 'PUT') {
        const id = decodeURIComponent(path.split('/').pop());
        const item = store.providers.find(item=>item.id===id);
        assert.ok(item);
        Object.assign(item, JSON.parse(opts.body), {id:item.id});
        return response(item);
    }
    if (path === '/api/admin/identity-providers' && method === 'POST') {
        const item=JSON.parse(opts.body);item.slug=item.id;
        // As the API does when the other purpose already owns this ID.
        if (store.providers.some(other=>other.id===item.id)) item.id+='-0a1b2c';
        store.providers.push(item);return response(item,201);
    }
    const endpoints = [
        ['/api/admin/oidc-role-mappings', store.maps, true],
        ['/api/admin/idp-provisioning-groups', store.provisioning, false]
    ];
    for (const [prefix, db, mapping] of endpoints) {
        if (path !== prefix && !path.startsWith(prefix+'/')) continue;
        const id = path === prefix ? '' : decodeURIComponent(path.slice(prefix.length+1));
        if (method === 'GET') return response(db[u.searchParams.get('provider_id')] || []);
        if (failNextWrite) {failNextWrite=false;return response({detail:'Simulated write rejection'},409);}
        if (method === 'POST') {
            const item={id:'created-'+(++next),...JSON.parse(opts.body)};
            (db[item.provider_id] ||= []).push(item);
            return response(item,201);
        }
        let found;
        for (const entries of Object.values(db)) {
            const row = entries.find(item=>item.id===id);
            if (row) { found = {row, entries};break; }
        }
        if (!found) return response({detail:'Not found'},404);
        if (method === 'DELETE') {
            found.entries.splice(found.entries.indexOf(found.row),1);
            return response(null,204);
        }
        if (method === 'PUT') {
            const updated=JSON.parse(opts.body);
            assert.equal(updated.provider_id,found.row.provider_id,
                'An edit must never move a mapping to another provider');
            Object.assign(found.row,updated);return response(found.row);
        }
    }
    throw new Error('Unexpected request: '+method+' '+url);
}
const context={
    navigator:{clipboard:{writeText:async value=>{copied.push(value);}}},
    fetch, notify:(message,type)=>notices.push({message,type}),
    portalTabData:{register:()=>{}},
    document:{querySelectorAll:()=>[]},
    window:{dispatchEvent:()=>{}},
    Event:class Event{constructor(type){this.type=type;}},
    CustomEvent:class CustomEvent{},
    URL,
};
const identityProviderManager = vm.runInNewContext(
    source.slice(source.indexOf("// BEGIN SHARED ERROR DIAGNOSTICS"), source.indexOf("// END SHARED ERROR DIAGNOSTICS")) + "\n" + source.slice(start,end)+'\nidentityProviderManager;', context);
async function run() {
    const editor = identityProviderManager();
    editor.$nextTick=async()=>{};
    await editor.fetchAll();
    assert.equal(editor.mappingRoles.length,5);
    const policy = editor.form.browser_session_settings;
    policy.offer_remember_me = true;
    policy.remember_duration_seconds = 28800;
    editor.updateProviderStandardDuration({target:{value:"86400"}});
    assert.equal(policy.remember_duration_seconds,604800);
    assert.deepEqual(Array.from(editor.providerRememberDurationOptions(),v=>v.value),[604800,2592000]);
    editor.updateProviderStandardDuration({target:{value:"2592000"}});
    assert.equal(policy.offer_remember_me,false);
    assert.equal(editor.providerRememberUnavailable(),true);
    assert.equal(editor.providerRememberDurationOptions().length,0);
    editor.updateProviderStandardDuration({target:{value:"900"}});
    assert.equal(editor.providerRememberUnavailable(),false);
    assert.equal(policy.offer_remember_me,false);
    assert.equal(Object.hasOwn(editor.validSessionPolicy(policy),"remember_duration_seconds"),false);
    editor.updateProviderRememberEnabled({target:{checked:true}});
    assert.equal(policy.offer_remember_me,true);
    assert.ok(editor.providerRememberDurationOptions().some(v=>v.value===policy.remember_duration_seconds));
    assert.equal(editor.validSessionPolicy({duration_seconds:3600,offer_remember_me:true,remember_duration_seconds:3600}),null);
    assert.ok(!calls.some(call=>call.path === '/api/admin/oidc-role-mappings' ||
        call.path === '/api/admin/idp-provisioning-groups'),
        'Group API calls must be lazy until an actual provider is edited');

    await editor.openProviderEditor(store.providers[0], 'web');
    assert.equal(editor.editorMappings.length,2);
    assert.equal(editor.editorMappings[1].is_enabled,false);
    editor.addEditorMapping();
    let added=editor.editorMappings.at(-1);
    added.group_value='WebAdmins';added.role='administrator';
    assert.match(editor.validateEditorGroups(),/Duplicate/);
    assert.equal(editor.editorMappings.length,3);
    added.role='auditor'; // Same Remote Group, different Local Role: permitted.
    assert.equal(editor.validateEditorGroups(),'');
    editor.deleteEditorMapping(1);
    await editor.saveProvider();
    assert.equal(editor.editing,false);
    assert.deepEqual(store.maps.first.map(item=>item.role).sort(),
        ['administrator','auditor']);
    assert.equal(store.maps.first.some(item=>item.group_value==='Auditors'),false);
    assert.deepEqual(store.maps.second.map(item=>item.group_value),['Different'],
        'Editing a provider must not touch a different provider');
    assert.ok(calls.some(call=>call.path==='/api/admin/oidc-role-mappings/m2'&&
        call.method==='DELETE'));

    await editor.openProviderEditor(store.providers[0], 'web');
    assert.equal(editor.editorMappings.length,2,'Mappings must survive reload');
    assert.equal(editor.editorMappings.filter(item=>item.group_value==='WebAdmins').length,2);
    editor.editorMappings[0].group_value='Bad\nGroup';
    assert.match(editor.validateEditorGroups(),/invalid/);
    editor.editorMappings[0].group_value='WebAdmins';

    await editor.openProviderEditor(store.providers[1], 'web');
    assert.deepEqual(editor.editorMappings.map(item=>item.group_value),['Different']);
    const beforeProvisioningCalls=calls.length;
    await editor.openProviderEditor(store.providers[2], 'provisioning');
    assert.equal(editor.editorCanMap(),false,'Provisioning editor must not expose web-role mapping');
    assert.equal(editor.editorCanProvision(),true);
    assert.equal(editor.editorMappings.length,0,'Provisioning editor must not fetch web-role mappings');
    assert.ok(!calls.slice(beforeProvisioningCalls).some(call=>
        call.path==='/api/admin/oidc-role-mappings'),
        'Provisioning editor must not query web-role mapping endpoint');
    assert.equal(editor.editorProvisioningGroups[0].is_enabled,false);
    editor.addEditorProvisioningGroup();
    editor.editorProvisioningGroups.at(-1).group_value='AllowedMail';
    assert.match(editor.validateEditorGroups(),/Duplicate/);
    editor.editorProvisioningGroups.at(-1).group_value='FieldSales';
    assert.equal(editor.validateEditorGroups(),'');
    await editor.saveProvider();
    assert.equal(store.provisioning.directory.length,2);
    assert.equal(store.provisioning.directory[0].is_enabled,false,
        'Existing disabled provisioning entries must stay disabled');
    assert.equal(store.maps.directory.length,0,
        'Provisioning groups must never implicitly grant a Web Interface role');

    const beforeWebCalls=calls.length;
    await editor.openProviderEditor(store.providers[2], 'web');
    assert.equal(editor.editorCanMap(),true,'LDAP web login still supports web-role mapping');
    assert.equal(editor.editorCanProvision(),false,'Web editor must not expose provisioning groups');
    assert.equal(editor.editorProvisioningGroups.length,0,'Web editor must not fetch provisioning groups');
    assert.ok(!calls.slice(beforeWebCalls).some(call=>
        call.path==='/api/admin/idp-provisioning-groups'),
        'Web editor must not query provisioning endpoint');
    editor.addEditorMapping();
    editor.editorMappings.at(-1).group_value='DirectoryAdmin';
    editor.editorMappings.at(-1).role='administrator';
    failNextWrite=true;
    await editor.saveProvider();
    assert.equal(editor.editing,true,'Error must leave editor open');
    assert.equal(store.maps.directory.length,0,'Rejected write never grants a role');
    assert.ok(notices.some(item=>item.type==='error'&&item.message.includes('Error: OSW-REQ-004') && !item.message.includes('Simulated write rejection')));
    await editor.saveProvider();
    assert.equal(store.maps.directory.length,1,'Retry must succeed exactly once');

    await editor.openProviderEditor(store.providers[0], 'web');
    editor.editorMappings[0].group_value='IgnoredEdit';
    await editor.openProviderEditor(store.providers[1], 'web');
    assert.deepEqual(editor.editorMappings.map(item=>item.group_value),['Different'],
        'Switching providers must discard the previous unsaved draft');
    assert.equal(store.maps.first.some(item=>item.group_value==='IgnoredEdit'),false);

    // Redirect URI: follow the slug, keep manual edits, copy, reset.
    const settle = () => new Promise(resolve => setImmediate(resolve));
    editor.newWebProvider(); await settle();
    editor.form.id='dir'; await editor.providerSlugChanged();
    assert.equal(editor.form.settings.OIDC_REDIRECT_URI,'https://sign.example/auth/dir');
    editor.form.id='directory'; await editor.providerSlugChanged();
    assert.equal(editor.form.settings.OIDC_REDIRECT_URI,'https://sign.example/auth/directory');
    editor.form.settings.OIDC_REDIRECT_URI='https://proxy.example/auth/directory';
    await editor.providerSlugChanged();
    assert.equal(editor.form.settings.OIDC_REDIRECT_URI,'https://proxy.example/auth/directory',
        'A manual redirect URI must never be overwritten');
    await editor.copyRedirectUri();
    assert.deepEqual(copied,['https://proxy.example/auth/directory']);
    editor.resetRedirectUri();
    assert.equal(editor.form.settings.OIDC_REDIRECT_URI,'https://sign.example/auth/directory');

    // Slug "directory" already belongs to a provisioning provider. Group rows
    // must be written for the new internal ID, never for the other provider.
    const directoryMaps=clone(store.maps.directory);
    editor.form.display_name='Directory login';
    editor.addEditorMapping();
    editor.editorMappings.at(-1).group_value='SharedSlug';
    await editor.saveProvider();
    assert.equal(editor.editing,false);
    assert.deepEqual(store.maps.directory,directoryMaps);
    assert.equal(store.maps['directory-0a1b2c'][0].group_value,'SharedSlug');
    const shared=store.providers.at(-1);
    await editor.openProviderEditor(shared,'web'); await settle();
    assert.equal(editor.form.id,'directory','The editor shows the public slug');
    assert.equal(editor.form.original_id,'directory-0a1b2c');
    assert.equal(editor.editorMappings.length,1);

    // The cached template must not turn a provisioning provider into a login provider.
    editor.newWebProvider(); await settle();
    editor.newProvisioningProvider(); await settle();
    editor.changeType({target:{value:'authentik'}});
    editor.form.id='newak';editor.form.display_name='New Authentik';
    await editor.providerSlugChanged();
    await editor.saveProvider();
    const provisioned=JSON.parse(calls.filter(call=>call.method==='POST' &&
        call.path==='/api/admin/identity-providers').at(-1).body);
    assert.equal(provisioned.id,'newak');
    assert.equal(provisioned.configuration_section,'provisioning');
    assert.equal(provisioned.settings.OIDC_REDIRECT_URI,'',
        'Provisioning providers must not receive a hidden redirect URI');

    // Opening an existing provider never rewrites its stored redirect URI.
    store.providers[1].settings.OIDC_REDIRECT_URI='https://old.example/auth/second';
    await editor.openProviderEditor(store.providers[1],'web'); await settle();
    assert.equal(editor.form.settings.OIDC_REDIRECT_URI,'https://old.example/auth/second');
    assert.equal(editor.redirectDefault(),'https://sign.example/auth/second');
    console.log('Provider-local identity group editor: OK');
}
run().catch(error=>{console.error(error);process.exitCode=1;});
