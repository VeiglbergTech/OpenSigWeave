/* Real system-status controller with a mocked settings/command API. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const source = fs.readFileSync("static/js/portal.js", "utf8");
const start = source.indexOf("function systemStatusManager() {");
const end = source.indexOf('document.addEventListener("alpine:init"', start);
assert.ok(start !== -1 && end > start);
const calls = [], copied = [], notices = [];
const timers = new Map();
let activeUi = null, mutateReplacementDuringRequest = false;
let nextTimerId = 1;
const actions = ["install","update","sync","status","verify","rollback","uninstall","uninstall-all","repair"];
const approved = {
  mail_server: "mailcow_rspamd", failure_policy: "enabled",
  monitoring_enabled: false, monitoring_interval: 300, controller_url: "",
  engine_url: "https://engine.example.test/api/v1/engine/signatures/",
  bootstrap: {root:"/opt/mailcow", policy_sync_interval_seconds:30, adapter_settings:null},
  target: {engine_version:"2026.12-beta", channel:"beta", source_commit:"a".repeat(40),
           content_sha256:"b".repeat(64), manifest_verified:true, installable:true},
  desired_config_revision:"c".repeat(64), host_report:{status:"not_reported"},
  management:{available:Object.fromEntries(actions.map(a=>[a,true])),reason:""}
};
let data = structuredClone(approved), changedTarget = false;
let systemSnapshot = null;
const copyFixture = "fixture exact token-free command";
const registrationToken = "oswreg_test-only-registration-token";
const context = {
  window: { location: { protocol: "https:", origin: "https://engine.example.test" } },
  navigator: { clipboard: { async writeText(value) { copied.push(value); } } },
  setTimeout(callback, delay) {
    const id = nextTimerId++;
    timers.set(id, {callback, delay});
    return id;
  },
  clearTimeout(id) { timers.delete(id); },
  notify: (message, type) => notices.push({message, type}),
  document: {body: {dataset: {canManageSystem: "false"}}},
  fetch: async (url, opts) => {
    calls.push({url,...opts});
    if (url === "/api/admin/system-status") {
      assert.equal(opts.cache, "no-store");
      return {ok: true, json: async () => structuredClone(systemSnapshot)};
    }
    if (/\/api\/admin\/mail-adapter-credentials\/[^/]+\/replace$/.test(url)) {
      assert.equal(opts.method,"POST");
      assert.equal(opts.cache,"no-store");
      const body = JSON.parse(opts.body);
      assert.equal(body.action,"repair");
      assert.equal(body.source_commit,data.target.source_commit);
      assert.equal(body.content_sha256,data.target.content_sha256);
      if (mutateReplacementDuringRequest) {
        activeUi.target = {...activeUi.target, source_commit:"e".repeat(40)};
      }
      return {ok:true,status:200,json:async()=>({command:"sudo -- /opt/mailcow/osw-adapter.sh repair --replace-credential",registration_token:registrationToken,token_expires_at:new Date(Date.now()+600000).toISOString()})};
    }
    if (url === "/api/admin/mail-adapter-command") {
      const body = JSON.parse(opts.body);
      assert.equal(opts.method,"POST");
      assert.equal(opts.cache,"no-store");
      assert.equal(body.config_revision,data.desired_config_revision);
      assert.equal(body.source_commit,data.target.source_commit);
      if (changedTarget) {
        data.target = {...data.target, source_commit:"d".repeat(40)};
        return {ok:false,status:409,json:async()=>({error_code:"OSW-ADP-004",detail:"changed"})};
      }
      const response = {command:body.action==="install"?copyFixture:"sudo -- /opt/mailcow/osw-adapter.sh "+body.action};
      if (body.action === "install" || body.action === "repair") {
        response.registration_token = registrationToken;
        response.token_expires_at = new Date(Date.now()+600000).toISOString();
      }
      return {ok:true,status:200,json:async()=>response};
    }
    assert.equal(url, "/api/admin/mail-adapter-setup");
    if (opts.method === "PUT") {
      const body = JSON.parse(opts.body);
      data = { ...data, ...body };
      if (body.mail_server !== "mailcow_rspamd") {
        data.bootstrap = {};
        data.target = null;
        data.management = {available:{},reason:""};
      }
    }
    return { ok: true, json: async () => structuredClone(data) };
  }
};
vm.createContext(context);
vm.runInContext(source.slice(source.indexOf("// BEGIN SHARED ERROR DIAGNOSTICS"), source.indexOf("// END SHARED ERROR DIAGNOSTICS")) + "\n" + source.slice(start, end) + "\nthis.create = systemStatusManager;", context);
(async () => {
  const diagnostic = (response, data) => vm.runInContext("oswResponseError(testResponse, testData)", Object.assign(context, {testResponse:response,testData:data}));
  const reference = "1".repeat(32);
  assert.equal(diagnostic({status:409,headers:{get:name=>name.endsWith("Code")?"OSW-DOM-002":reference}}, {detail:"secret"}), "Error: OSW-DOM-002 · Ref: "+reference);
  assert.equal(diagnostic({status:502}, {detail:"<html>secret</html>"}), "Error: OSW-SYS-003");
  assert.equal(diagnostic({status:200,ok:true}, {error_code:"OSW-UNKNOWN-999",correlation_id:"secret"}), "Error: OSW-NET-002");
  assert.equal(diagnostic({status:403}, {error_code:"OSW-AUTH-002",correlation_id:reference}), "Error: OSW-AUTH-002 · Ref: "+reference);
  assert.equal(diagnostic({status:403}, {error_code:"OSW-AUTH-002",correlation_id:"secret"}), "Error: OSW-AUTH-002");
  const ui = context.create();
  activeUi = ui;
  assert.equal(ui.managementTab, "status");
  assert.equal(await ui.loadAdapterSettings(), true);
  assert.equal(ui.adapterSettingsDirty, false);
  assert.equal(ui.commandReady("install"), true);
  assert.equal(await ui.copyAdapterCommand("install"), true);
  assert.deepEqual(copied, [copyFixture]);
  assert.equal(ui.adapterRegistrationToken, registrationToken);
  assert.equal(copyFixture.includes(registrationToken), false, "the one-time token must stay separate from the command");
  const tokenTimerId = ui.adapterTokenTimer;
  assert.ok(timers.get(tokenTimerId).delay > 599000 && timers.get(tokenTimerId).delay <= 600000,
    "the displayed one-time token must expire at the 10-minute server deadline");
  await ui.copyAdapterToken();
  assert.equal(copied.at(-1), registrationToken, "copying the token is a separate, explicit action");
  assert.equal(notices.at(-1).message, "One-time registration token copied.");
  timers.get(tokenTimerId).callback();
  timers.delete(tokenTimerId);
  assert.equal(ui.adapterRegistrationToken, "", "the displayed one-time token must clear on expiry");
  ui.showAdapterToken(registrationToken, new Date(Date.now()-1000).toISOString());
  assert.equal(ui.adapterRegistrationToken, "", "already-expired tokens must never be shown");
  assert.ok(!JSON.stringify(ui).includes(copyFixture));
  ui.bootstrap.root = "/opt/mailcow-other";
  assert.equal(ui.commandReady("install"), false);
  assert.equal(await ui.copyAdapterCommand("install"), false);
  ui.bootstrap.policy_sync_interval_seconds = 45;
  ui.adapterOptions.inline_images = "cid";
  ui.adapterOptions.max_message_size_mib = 25;
  ui.adapterOptions.max_output_size_mib = 30;
  ui.systemSenders = "service@example.test";
  ui.controllerUrl = "http://disabled-invalid";
  assert.equal(await ui.saveAdapterSettings(), true);
  const payload = JSON.parse(calls.at(-1).body);
  assert.equal(payload.bootstrap.root,"/opt/mailcow-other");
  assert.equal(payload.bootstrap.policy_sync_interval_seconds,45);
  assert.equal(payload.bootstrap.adapter_settings.inline_images,"cid");
  assert.equal(payload.bootstrap.adapter_settings.max_message_size_mib,100);
  assert.equal(payload.bootstrap.adapter_settings.max_output_size_mib,125);
  assert.equal(payload.bootstrap.adapter_settings.system_mail_senders[0],"service@example.test");
  assert.equal("controller_url" in payload,false);
  for (const obsolete of ["version","channel","bootstrap_sha256","publisher_key_id","action"])
    assert.equal(obsolete in payload.bootstrap,false);
  assert.equal(ui.adapterSettingsDirty,false);
  assert.equal(await ui.copyAdapterCommand("sync"),true);
  assert.equal(ui.adapterRegistrationToken, "", "non-enrollment commands must not leave a registration token visible");
  changedTarget = true;
  const settingsReadsBefore = calls.filter(item=>item.url === "/api/admin/mail-adapter-setup" && item.method !== "PUT").length;
  assert.equal(await ui.copyAdapterCommand("install"),false);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(copied.length,3, "a stale-target rejection must not copy a command or another token");
  assert.equal(calls.filter(item=>item.url === "/api/admin/mail-adapter-setup" && item.method !== "PUT").length,
    settingsReadsBefore+1, "409 must refresh verified non-secret metadata after the copy busy flag clears");
  assert.equal(ui.target.source_commit,"d".repeat(40));
  assert.equal(ui.adapterSettingsDirty,false);
  assert.equal(ui.commandReady("install"),true);
  changedTarget = false;
  assert.equal(await ui.replaceAdapterCredential("credential-1"),true);
  assert.match(copied.at(-1),/--replace-credential/);
  assert.equal(copied.at(-1).includes(registrationToken),false);
  assert.equal(ui.adapterRegistrationToken,registrationToken);
  const copiedBeforeStaleReplacement = copied.length;
  mutateReplacementDuringRequest = true;
  assert.equal(await ui.replaceAdapterCredential("credential-1"),false);
  assert.equal(copied.length,copiedBeforeStaleReplacement,"stale replacement targets must not reach the clipboard");
  assert.equal(ui.adapterRegistrationToken,"","stale replacement tokens must not remain visible");
  mutateReplacementDuringRequest = false;
  ui.target = {...ui.target, source_commit:"d".repeat(40)};
  ui.hostReport = {status:"reported",fresh_until:Math.floor(Date.now()/1000)+90,
    installation_state:"installed",integrity:"verified",configuration_status:"synchronized",
    compatibility:"host_reported_preflight_passed",update_status:"content_matches",
    policy_version:"d".repeat(64),sync_result:"success",last_contact_at:1700000000,
    last_successful_sync_at:1700000000};
  ui.policyDesiredVersion = "d".repeat(64);
  const states = () => Object.fromEntries(ui.compactStatusRows.map(r=>[r.label,r.status]));
  assert.equal(states().Adapter,"Online");
  assert.equal(states()["Policy synchronization"],"Synchronized");
  assert.equal(states().Integrity,"Verified");
  assert.equal(states().Compatibility,"Compatible");
  assert.equal(states().Updates,"Up to date");
  assert.equal(ui.adapterConfigurationStatus,"Synchronized");
  ui.hostReport.configuration_status = "out_of_sync";
  assert.equal(ui.adapterConfigurationStatus,"Out of sync");
  ui.hostReport.status = "stale";
  assert.equal(states().Adapter,"Unknown");
  assert.equal(states().Integrity,"Unknown");
  assert.equal(states()["Policy synchronization"],"Stale");
  systemSnapshot = {
    checked_at: new Date().toISOString(), status:"healthy",
    policy_sync:{desired_version:"d".repeat(64)},
    adapter_host_report:{...ui.hostReport,status:"reported",policy_version:"c".repeat(64)},
  };
  assert.equal(await ui.refresh(),true,"Manual refresh must work without a WebSocket");
  assert.equal(states()["Policy synchronization"],"Out of sync");
  systemSnapshot.adapter_host_report = {...systemSnapshot.adapter_host_report,
    policy_version:"d".repeat(64),sync_result:"unknown",last_successful_sync_at:null};
  assert.equal(await ui.refresh(),true);
  assert.equal(states()["Policy synchronization"],"Pending");
  systemSnapshot.adapter_host_report.sync_result = "failed";
  assert.equal(await ui.refresh(),true);
  assert.equal(states()["Policy synchronization"],"Failed");
  systemSnapshot.adapter_host_report.sync_result = "success";
  systemSnapshot.adapter_host_report.last_successful_sync_at = Math.floor(Date.now()/1000);
  assert.equal(await ui.refresh(),true);
  assert.equal(states()["Policy synchronization"],"Synchronized");
  ui.applyStatus({...systemSnapshot, checked_at:"2000-01-01T00:00:00Z", adapter_host_report:{}});
  assert.equal(states()["Policy synchronization"],"Synchronized", "An older live event must not replace the refreshed evidence");
  systemSnapshot.adapter_host_report = {};
  assert.equal(await ui.refresh(),true);
  assert.equal(states()["Policy synchronization"],"Unavailable");
  ui.mailServer = "stalwart";
  assert.equal("bootstrap" in ui.adapterFormPayload(),false);
  assert.equal(await ui.saveAdapterSettings(),true);
  assert.equal(ui.commandReady("install"),false);
  const template = fs.readFileSync("templates/index.html","utf8");
  assert.match(template,/id="osw-mail-tab-configuration"/);
  assert.match(template,/id="osw-mail-tab-status"/);
  assert.ok(template.indexOf('id="osw-mail-tab-status"') < template.indexOf('id="osw-mail-tab-configuration"'));
  assert.doesNotMatch(template,/x-model(?:\.number)?="adapterOptions\.(?:inline_images|max_message_size_mib|max_output_size_mib|timeout|max_response_size)"/);
  assert.match(template,/x-model="inlineImageMode"/);
  assert.match(template,/id="osw-mail-advanced-diagnostics"/);
  assert.match(template,/:disabled="!commandReady\(item.id\)"/);
  assert.doesNotMatch(template,/x-html="(?:management|target)/);
  assert.doesNotMatch(template,/publisher_key_id|signature_verified|osw-adapter-command"/);
  assert.match(template,/no-echo host prompt if requested/);
  console.log("Adapter UI: two tabs, central settings, compact evidence, authenticated clipboard PASS");
})().catch(error => { console.error(error); process.exitCode = 1; });
