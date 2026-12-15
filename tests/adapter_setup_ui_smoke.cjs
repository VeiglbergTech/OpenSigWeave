/* Test real system-status controller with a mocked settings API.
 * No host commands, network download, or secret material. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const source = fs.readFileSync("static/js/portal.js", "utf8");
const start = source.indexOf("function systemStatusManager() {");
const end = source.indexOf('document.addEventListener("alpine:init"', start);
assert.ok(start !== -1 && end > start);
const calls = [];
const copied = [];
const notices = [];
const approved = {
  mail_server: "mailcow_rspamd", failure_policy: "enabled",
  monitoring_enabled: false, monitoring_interval: 300, controller_url: "",
  engine_url: "https://engine.example.test/api/v1/engine/signatures/",
  bootstrap: { root: "/opt/mailcow", action: "auto", adopt_unmanaged: false, switch_channel: false },
  release_selection: { engine_version:"2026.12-beta", channel:"beta", version:"0.1.0",
    signature_verified:true, valid_until: Math.floor(Date.now()/1000)+300, compatibility_scope:"engine_only" },
  instructions: { commands: "one exact\nverified command", release_id: "fixture", valid_until: Math.floor(Date.now()/1000)+300 }
};
let data = structuredClone(approved);
const context = {
  window: { location: { protocol: "https:", origin: "https://engine.example.test" } },
  navigator: { clipboard: { async writeText(value) { copied.push(value); } } },
  notify: (message, type) => notices.push({message, type}),
  fetch: async (url, opts) => {
    assert.equal(url, "/api/admin/mail-adapter-setup");
    calls.push(opts);
    if (opts.method === "PUT") {
      const body = JSON.parse(opts.body);
      data = { ...data, ...body, instructions: { commands: body.mail_server === "mailcow_rspamd" ? "new exact\nverified command" : "", valid_until: Math.floor(Date.now()/1000)+300 } };
      if (body.mail_server !== "mailcow_rspamd") data.release_selection = null;
    }
    return { ok: true, json: async () => structuredClone(data) };
  }
};
vm.createContext(context);
vm.runInContext(source.slice(start, end) + "\nthis.create = systemStatusManager;", context);
(async () => {
  const ui = context.create();
  assert.equal(await ui.loadAdapterSettings(), true);
  assert.equal(ui.adapterSettingsDirty, false);
  assert.equal(ui.adapterCommandsReady, true);
  assert.equal(await ui.copyAdapterCommands(), true);
  assert.deepEqual(copied, [approved.instructions.commands]);
  ui.bootstrap.root = "/opt/mailcow-other";
  assert.equal(ui.adapterCommandsReady, false);
  assert.equal(await ui.copyAdapterCommands(), false);
  assert.equal(copied.length, 1);
  assert.equal(ui.selectedEngineVersion, "2026.12-beta");
  assert.equal(ui.selectedAdapterVersion, "0.1.0");
  assert.equal(ui.selectedAdapterVerification, "Signature verified");
  assert.equal(await ui.saveAdapterSettings(), true);
  const payload = JSON.parse(calls.at(-1).body);
  assert.match(notices.at(-1).message, /Apply the generated server steps; SMTP signing is not yet verified\./);
  assert.equal(payload.bootstrap.root, "/opt/mailcow-other");
  assert.equal("version" in payload.bootstrap, false);
  assert.equal("channel" in payload.bootstrap, false);
  assert.equal("bootstrap_sha256" in payload.bootstrap, false);
  assert.equal("publisher_key_id" in payload.bootstrap, false);
  assert.equal("bootstrap_pins_confirmed" in payload, false);
  assert.equal(ui.adapterSettingsDirty, false);
  assert.equal(await ui.copyAdapterCommands(), true);
  assert.deepEqual(copied, [approved.instructions.commands, "new exact\nverified command"]);
  ui.failurePolicy = "disabled";
  assert.equal(ui.adapterCommandsReady, false);
  assert.equal(await ui.saveAdapterSettings(), true);
  ui.adapterInstructions.valid_until = 1;
  assert.equal(ui.adapterCommandsReady, false);
  assert.equal(await ui.copyAdapterCommands(), false);
  assert.equal(await ui.loadAdapterSettings(), true);
  data.instructions.commands = "changed verified command";
  assert.equal(await ui.copyAdapterCommands(), false);
  assert.equal(copied.length, 2);
  assert.equal(await ui.copyAdapterCommands(), true);
  assert.equal(copied.at(-1), "changed verified command");
  ui.mailServer = "stalwart";
  assert.equal(ui.adapterCommandsReady, false);
  assert.equal("bootstrap" in ui.adapterFormPayload(), false);
  assert.equal(await ui.saveAdapterSettings(), true);
  assert.match(notices.at(-1).message, /No approved host command is available; SMTP signing is not yet verified\./);
  assert.equal(ui.adapterCommandsReady, false);
  assert.equal(await ui.copyAdapterCommands(), false);
  ui.hostReport = {status:"reported", integrity:"verified", installed_adapter_version:"0.1.0",
    compatibility:"host_reported_candidate_compatible", candidate_check_status:"verified", candidate_scope:"latest",
    update_status:"approved_update_candidate",
    policy_version:"d".repeat(64), last_contact_at:1700000000};
  ui.policyDesiredVersion = "d".repeat(64);
  assert.equal(ui.hostReportStatus, "Reported by host");
  assert.match(ui.hostUpdateStatus, /local compatibility check required/);
  assert.equal(ui.hostPolicyComparison, "Reported version matches desired policy");
  assert.match(ui.hostCheckCommand, /check --report-status --json$/);
  assert.match(ui.hostCompatibilityDisplay, /compatible by host/);
  assert.equal(ui.hostCandidateStatus, "Newest release checked locally");
  ui.hostReport.candidate_update_available = true;
  assert.match(ui.hostCandidateAvailability, /Newer signed candidate/);
  ui.hostReport = {status:"stale", integrity:"verified"};
  assert.equal(ui.hostCheckCommand, "");
  assert.equal(ui.hostPolicyComparison, "Unknown");
  ui.hostReport = {status:"host_conflict"};
  assert.equal(ui.hostReportStatus, "Conflicting installations");
  const template = fs.readFileSync("templates/index.html", "utf8");
  assert.match(template, /id="osw-copy-adapter-command"[^>]+:disabled="!adapterCommandsReady"/);
  assert.match(template, /id="osw-adapter-command" x-text="adapterInstructions.commands"/);
  assert.doesNotMatch(template, /x-html="adapterInstructions/);
  assert.doesNotMatch(template, /copyAdapterConfig\(\)/);
  assert.doesNotMatch(template, /x-model(?:\.trim)?="bootstrap\.(?:version|channel|bootstrap_sha256|publisher_key_id)"/);
  console.log("Adapter setup UI: automatic signed selection, saved-state and exact clipboard PASS");
})().catch(error => { console.error(error); process.exitCode = 1; });
