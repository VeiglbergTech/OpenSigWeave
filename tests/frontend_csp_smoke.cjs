const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { JSDOM } = require("jsdom");

const dom = new JSDOM(`<!doctype html>
<html><body>
  <div id="portal" x-data="portalShell"><button id="portal-preview" @click="previewUserSignature()">Preview</button></div>
  <div id="rules" x-data="ruleManager">
    <span id="action" x-text="form.action_mode"></span>
    <button id="switch" type="button" @click="setAction('GROUP')">Switch</button>
    <template x-for="signature in matchingSignatures" :key="signature.id">
      <span class="signature" x-text="signature.name"></span>
    </template>
  </div>
  <div id="toasts" x-data="toastManager" @notify.window="add($event)">
    <span id="toast-message" x-text="toasts.length ? toasts[0].msg : ''"></span>
  </div>
  <div id="toggle" x-data="toggleManager">
    <button id="toggle-button" type="button" @click="open()">Toggle</button>
    <span id="toggle-state" x-text="show ? 'open' : 'closed'"></span><p id="toggle-content" x-show="show" x-cloak>Visible</p>
  </div>
</body></html>`, {
  url: "https://opensigweave.test/",
  runScripts: "outside-only",
});

global.window = dom.window;
global.document = dom.window.document;
global.MutationObserver = dom.window.MutationObserver;
global.Element = dom.window.Element;
global.HTMLElement = dom.window.HTMLElement;
global.Node = dom.window.Node;
global.ShadowRoot = dom.window.ShadowRoot;
global.Document = dom.window.Document;
global.HTMLTemplateElement = dom.window.HTMLTemplateElement;
global.CustomEvent = dom.window.CustomEvent;
global.getComputedStyle = dom.window.getComputedStyle.bind(dom.window);
for (const key of Object.getOwnPropertyNames(dom.window)) {
  if (typeof dom.window[key] === "function" && global[key] === undefined) {
    global[key] = dom.window[key];
  }
}

window.portalShell = () => ({
  previewUserSignature() { window.dispatchEvent(new CustomEvent("preview-requested", { detail: "ok" })); },
});
window.ruleManager = () => ({
  form: { action_mode: "SIGNATURE" },
  signatures: [
    { id: "a", name: "Primary", is_active: true },
    { id: "b", name: "Secondary", is_active: true },
    { id: "c", name: "Disabled", is_active: false },
  ],
  get matchingSignatures() {
    return this.signatures.filter(item => item.is_active);
  },
  setAction(action) {
    this.form.action_mode = action;
  },
});

window.toastManager = () => ({
  toasts: [],
  add(event) {
    this.toasts.push({ msg: event.detail.msg });
  },
});
window.toggleManager = () => ({
  show: false,
  open() {
    this.show = true;
  },
});
global.ruleManager = window.ruleManager;
global.toastManager = window.toastManager;

const imported = require("@alpinejs/csp");
const Alpine = imported.default || imported;
Alpine.data("portalShell", window.portalShell);
Alpine.data("ruleManager", window.ruleManager);
Alpine.data("toastManager", window.toastManager);
Alpine.data("toggleManager", window.toggleManager);
window.Alpine = Alpine;
Alpine.start();

const tick = () => new Promise(resolve => setTimeout(resolve, 0));

(async () => {
  await tick();
  assert.equal(document.getElementById("action").textContent, "SIGNATURE");
  let previewRequested = false;
  window.addEventListener("preview-requested", event => { previewRequested = event.detail === "ok"; });
  document.getElementById("portal-preview").click();
  await tick();
  assert.equal(previewRequested, true);
  assert.deepEqual(
    [...document.querySelectorAll(".signature")].map(node => node.textContent),
    ["Primary", "Secondary"],
  );

  document.getElementById("switch").click();
  await tick();
  assert.equal(document.getElementById("action").textContent, "GROUP");
  assert.deepEqual(
    [...document.querySelectorAll(".signature")].map(node => node.textContent),
    ["Primary", "Secondary"],
  );

  window.dispatchEvent(new CustomEvent("notify", { detail: { msg: "CSP build active" } }));
  await tick();
  assert.equal(document.getElementById("toast-message").textContent, "CSP build active");

  document.getElementById("toggle-button").click();
  await tick();
  assert.equal(document.getElementById("toggle-state").textContent, "open");
  assert.equal(document.getElementById("toggle-content").hasAttribute("x-cloak"), false);

  const template = fs.readFileSync("templates/index.html", "utf8");
  const portalJs = fs.readFileSync("static/js/portal.js", "utf8");

  const notifications = [];
  window.addEventListener("notify", event => notifications.push(event.detail));
  window.fetch = async () => ({ ok: true, json: async () => [] });
  const signatureContext = {
    window,
    document,
    fetch: (...args) => window.fetch(...args),
    CustomEvent: window.CustomEvent,
    notify: (message, type) => notifications.push({ message, type }),
    Alpine: { data() {} },
    userData: {},
  };
  vm.runInNewContext(portalJs, signatureContext, { filename: "portal.js" });
  const describeError = vm.runInNewContext("oswResponseError", signatureContext);
  const reference = "0123456789abcdef0123456789abcdef";
  const diagnostic = (code, status) => ({ status, headers: { get: key => key === "X-OSW-Error-Code" ? code : reference } });
  assert.match(describeError(diagnostic("OSW-SIG-021", 422)), /already uses this name.*OSW-SIG-021.*Ref: 0123/);
  assert.match(describeError(diagnostic("OSW-IDP-013", 409)), /provider ID is already in use.*OSW-IDP-013.*Ref: 0123/);
  assert.match(describeError(diagnostic("OSW-REQ-007", 422)), /missing or invalid values.*OSW-REQ-007/);
  assert.doesNotMatch(describeError(diagnostic("OSW-REQ-007", 422), { detail: "secret payload" }), /already|secret/);
  assert.equal(describeError(diagnostic("unknown", 500), { detail: "secret payload" }), "Error: OSW-SYS-002");
  const signatureEditor = vm.runInNewContext("signatureManager()", signatureContext);
  const validationReference = "1".repeat(32);
  const validationResponse = (kind, code = "OSW-SIG-011") => ({
    ok: false, status: 422,
    headers: { get: key => ({ "X-OSW-Error-Code": code, "X-OSW-Correlation-ID": validationReference })[key] },
    clone: () => ({ json: async () => ({
      error_code: code,
      validation: { kind, line: 1, column: 4, message: "private raw parser HTML" },
    }) }),
  });
  const readTemplateError = vm.runInNewContext("oswReadTemplateError", signatureContext);
  const placeholderError = await readTemplateError(validationResponse("placeholder"));
  assert.equal(placeholderError.notice.title, "Invalid placeholder syntax");
  assert.equal(placeholderError.notice.example, "{{ first_name }}");
  assert.equal(placeholderError.notice.location, "Line 1, column 4");
  assert.equal(placeholderError.notice.reference, validationReference);
  assert.equal(placeholderError.notice.code, "OSW-SIG-011");
  assert.doesNotMatch(placeholderError.message, /private raw parser HTML|html_content/);
  assert.equal((await readTemplateError(validationResponse("block"))).notice.title, "Invalid template block");
  assert.equal((await readTemplateError(validationResponse("comment"))).notice.title, "Invalid template comment");
  assert.equal((await readTemplateError(validationResponse("expression"))).notice.title, "Unsupported template expression");
  assert.equal((await readTemplateError(validationResponse("unknown"))).notice.title, "Invalid signature template");
  assert.equal((await readTemplateError(validationResponse("placeholder", "OSW-REQ-007"))).notice, null);
  signatureEditor.editing = true;
  window.fetch = async () => validationResponse("placeholder");
  await signatureEditor.validateTemplateNow("{{ first_name )) }}");
  assert.equal(signatureEditor.templateValidationError.title, "Invalid placeholder syntax");
  window.fetch = async () => ({ ok: true, json: async () => [] });
  await signatureEditor.validateTemplateNow("{{ first_name }}");
  assert.equal(signatureEditor.templateValidationError, null);
  signatureEditor.form.id = "signature-id";
  signatureEditor.editing = true;
  const historicalReference = "2".repeat(32);
  window.fetch = async () => ({
    ok: true,
    headers: { get: () => null },
    json: async () => ({
      id: "version-id",
      html_content: "<p>{{ broken ) }}</p>",
      template_validation: {
        valid: false,
        kind: "placeholder",
        line: 1,
        column: 4,
        message: "private raw parser HTML",
        correlation_id: historicalReference,
      },
    }),
  });
  await signatureEditor.loadVersion("version-id");
  assert.equal(signatureEditor.templateValidationError.reference, historicalReference);
  assert.equal(signatureEditor.templateValidationError.code, "OSW-SIG-011");
  assert.doesNotMatch(JSON.stringify(signatureEditor.templateValidationError), /private raw parser HTML|html_content/);
  signatureEditor.editing = false;
  assert.equal(typeof signatureEditor.insertGroupTag, "undefined",
    "the discontinued tag-insertion UI helper must be removed");
  assert.equal(template.includes("Advanced: Insert signature group tag"), false,
    "the signatures editor must not expose the removed tag picker");
  assert.equal(template.includes('id="group-preview-domain"'), true,
    "domain selection belongs to the on-demand group preview dialog");
  assert.equal(template.includes('id="group-advanced-preview-domain"'), false,
    "the redundant Advanced Preview dialog must be removed");
  assert.match(template, /x-show="previewPickerOpen"/,
    "domain selection must be hidden until multiple domains are eligible");
  assert.equal(template.includes('>Advanced Preview</button>'), false,
    "the group table must expose only one preview action");

  const groupManager = vm.runInNewContext("signatureGroupManager()", signatureContext);
  const groupRequests = [];
  let groupResponses = [];
  window.fetch = async (url, options = {}) => {
    groupRequests.push({ url, options });
    const response = groupResponses.shift() || { ok: true, json: async () => [] };
    return response;
  };
  groupResponses = [
    { ok: true, json: async () => [{ id: "g1", name: "Sales", slug: "sales", domain_ids: [2], is_active: true,
      members: [{ signature_id: "s1", weight: 1, is_enabled: true }] }] },
    { ok: true, json: async () => [{ id: "s1", name: "Corporate", is_active: true, domain_ids: [] }] },
    { ok: true, json: async () => [{ id: 2, domain_name: "example.test", is_active: true }] },
  ];
  await groupManager.fetchAll();
  assert.equal(groupManager.groups[0].slug, "sales");
  assert.deepEqual([...groupManager.previewDomainsForGroup(groupManager.groups[0])].map(item => item.id), [2],
    "eligible domains must consider both group and member scopes");
  assert.equal(groupManager.signatureName("missing"), "Missing signature");
  assert.equal(groupManager.signatureName("s1"), "Corporate",
    "full names must be available to the responsive group member layout");
  assert.equal(typeof groupManager.compactSignatureName, "undefined",
    "fixed three-character abbreviations must not be used");
  groupManager.editGroup(groupManager.groups[0]);
  groupManager.toggleDomain("3", true);
  groupManager.toggleDomain("2", false);
  assert.deepEqual([...groupManager.form.domain_ids], [3]);
  groupManager.form.name = "  Sales Team  ";
  groupManager.form.slug = "";
  groupResponses = [{ ok: true, json: async () => ({}) }, ...[
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
  ]];
  await groupManager.saveGroup();
  const updateRequest = groupRequests.at(-4);
  assert.equal(updateRequest.url, "/api/admin/signature-groups/g1");
  assert.equal(updateRequest.options.method, "PUT");
  assert.deepEqual(JSON.parse(updateRequest.options.body), {
    name: "Sales Team", slug: null, domain_ids: [3], is_active: true,
  });
  assert.equal(groupManager.editing, false);

  const previewGroup = { id: "g/1", name: "Preview", is_active: true, domain_ids: [2],
    members: [{ signature_id: "s1", weight: 1, is_enabled: true }] };
  groupManager.domains = [{ id: 2, domain_name: "example.test", is_active: true }];
  groupManager.signatures = [{ id: "s1", name: "Corporate", is_active: true, domain_ids: [] }];
  let previewHtml = "";
  window.addEventListener("open-preview", event => { previewHtml = event.detail.html; });
  groupResponses = [{ ok: true, json: async () => ({
    html: "<p>Preview</p>", rotation_state_changed: false
  }) }];
  await groupManager.previewGroup(previewGroup);
  assert.equal(groupRequests.at(-1).url, "/api/admin/signature-groups/g%2F1/preview?domain_id=2");
  assert.equal(previewHtml, "<p>Preview</p>");
  assert.match(notifications.at(-1).msg, /does not change rotation history/);
  assert.equal(groupManager.previewDomainsForGroup({ ...previewGroup, domain_ids: [99] }).length, 0,
    "group domain restrictions must not be bypassed");
  assert.equal(groupManager.previewDomainsForGroup({ ...previewGroup,
    members: [{ signature_id: "s1", weight: 1, is_enabled: false }] }).length, 0,
    "disabled group members must not qualify for a preview");

  groupResponses = [{ ok: true, json: async () => ({
    html: "<p>Direct Preview</p>", rotation_state_changed: false
  }) }];
  groupManager.openGroupPreview(previewGroup);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(groupManager.previewPickerOpen, false,
    "one eligible domain must preview directly");
  assert.equal(groupRequests.at(-1).url, "/api/admin/signature-groups/g%2F1/preview?domain_id=2");
  assert.equal(previewHtml, "<p>Direct Preview</p>");

  const multipleDomainGroup = { ...previewGroup, domain_ids: [2, 3] };
  groupManager.domains = [
    { id: 2, domain_name: "example.test", is_active: true },
    { id: 3, domain_name: "example.org", is_active: true },
  ];
  groupManager.openGroupPreview(multipleDomainGroup);
  assert.equal(groupManager.previewPickerOpen, true,
    "multiple eligible domains must open a domain picker");
  assert.equal(groupManager.previewPickerDomainId, "2");
  groupManager.previewPickerDomainId = "3";
  groupResponses = [{ ok: true, json: async () => ({
    html: "<p>Selected Domain Preview</p>", rotation_state_changed: false
  }) }];
  await groupManager.previewSelectedGroup();
  assert.equal(groupManager.previewPickerOpen, false);
  assert.equal(groupRequests.at(-1).url, "/api/admin/signature-groups/g%2F1/preview?domain_id=3");
  assert.equal(previewHtml, "<p>Selected Domain Preview</p>");

  groupManager.memberForm = { group_id: "g1", signature_id: "s1", weight: "4" };
  groupResponses = [{ ok: true, json: async () => ({}) }, ...[
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
  ]];
  await groupManager.addMember();
  const addRequest = groupRequests.at(-4);
  assert.equal(addRequest.url, "/api/admin/signature-groups/g1/members");
  assert.deepEqual(JSON.parse(addRequest.options.body), { signature_id: "s1", weight: 4, is_enabled: true });

  groupResponses = [{ ok: true, json: async () => ({}) }];
  await groupManager.saveMember({ id: "g1" }, { signature_id: "s1", weight: "5", is_enabled: false });
  assert.equal(groupRequests.at(-1).options.method, "PUT");
  assert.deepEqual(JSON.parse(groupRequests.at(-1).options.body), { signature_id: "s1", weight: 5, is_enabled: false });

  window.confirm = () => true;
  groupResponses = [{ ok: true, json: async () => ({}) }, ...[
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
  ]];
  await groupManager.removeMember({ id: "g1" }, { signature_id: "s1" });
  assert.equal(groupRequests.at(-4).url, "/api/admin/signature-groups/g1/members/s1");
  assert.equal(groupRequests.at(-4).options.method, "DELETE");

  groupResponses = [{ ok: true, json: async () => ({}) }, ...[
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
  ]];
  await groupManager.deleteGroup({ id: "g1", name: "Sales" });
  assert.equal(groupRequests.at(-4).url, "/api/admin/signature-groups/g1");
  assert.equal(groupRequests.at(-4).options.method, "DELETE");
  // Exercise the real ruleManager implementation, not only the CSP fixture.
  const rulesManager = vm.runInNewContext("ruleManager()", signatureContext);
  const ruleRequests = [];
  let ruleResponses = [];
  window.fetch = async (url, options = {}) => {
    ruleRequests.push({ url, options });
    const response = ruleResponses.shift() || { ok: true, json: async () => [] };
    return response;
  };
  ruleResponses = [
    { ok: true, json: async () => [{ id: "r1", name: "Existing", action_mode: "GROUP", group_id: "g1", conditions: [{ kind: "sender_equals", value: "sales@example.test" }] }] },
    { ok: true, json: async () => [
      { id: "s1", name: "Primary", is_active: true },
      { id: "s2", name: "Inactive", is_active: false },
      { id: "s3", name: "Secondary", is_active: true },
    ] },
    { ok: true, json: async () => [{ id: "g1", name: "Sales" }] },
  ];
  await rulesManager.fetchAll();
  assert.equal(rulesManager.rules[0].name, "Existing");
  assert.equal(rulesManager.groups[0].id, "g1");
  rulesManager.form.action_mode = "SIGNATURE";
  assert.deepEqual([...rulesManager.matchingSignatures].map(item => item.id), ["s1", "s3"]);
  rulesManager.editRule(rulesManager.rules[0]);
  assert.equal(rulesManager.form.group_id, "g1");
  assert.equal(rulesManager.form.signature_id, "");
  rulesManager.changeAction();
  assert.equal(rulesManager.form.group_id, "");
  assert.equal(rulesManager.form.signature_id, "");
  rulesManager.newRule();
  rulesManager.form.name = "  Sales routing  ";
  rulesManager.form.action_mode = "GROUP";
  rulesManager.form.group_id = "g1";
  rulesManager.addCondition();
  rulesManager.form.conditions[0] = { kind: "sender_equals", key: "", value: "sales@example.test" };
  rulesManager.addCondition();
  rulesManager.form.conditions[1].value = "signature-users";
  ruleResponses = [{ ok: true, json: async () => ({ id: "r2" }) },
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] }];
  await rulesManager.saveRule();
  const savedRule = ruleRequests.find(request => request.url === "/api/admin/rules" && request.options.method === "POST");
  assert.ok(savedRule, "Creating a rule must use the rules API");
  assert.deepEqual(JSON.parse(savedRule.options.body), {
    id: null, name: "  Sales routing  ", priority: 0, action_mode: "GROUP",
    signature_id: null, group_id: "g1", is_enabled: true,
    conditions: [
      { kind: "sender_equals", key: "", value: "sales@example.test" },
      { kind: "sender_equals", key: "", value: "signature-users" },
    ],
  });
  assert.equal(rulesManager.editing, false);
  window.confirm = () => true;
  ruleResponses = [{ ok: true, json: async () => ({}) },
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] },
    { ok: true, json: async () => [] }];
  await rulesManager.deleteRule({ id: "r2", name: "Sales routing" });
  const deleteRule = ruleRequests.find(request => request.url === "/api/admin/rules/r2" && request.options.method === "DELETE");
  assert.ok(deleteRule, "Deleting a rule must use its identifier in the DELETE endpoint");

  // A stale GET from before a rule update must never overwrite the newer
  // result after saving the priority. Force the older refresh to finish last.
  let releaseStaleRules;
  const staleRulesReady = new Promise(resolve => { releaseStaleRules = resolve; });
  let ruleFetchIndex = 0;
  window.fetch = async url => {
    const isStale = ruleFetchIndex++ < 5;
    return {
      ok: true,
      json: async () => {
        if (isStale) await staleRulesReady;
        return url === "/api/admin/rules"
          ? [{ id: "r1", name: "Timed rule", priority: isStale ? 10 : 42, conditions: [] }]
          : [];
      },
    };
  };
  const olderRuleLoad = rulesManager.fetchAll();
  const newerRuleLoad = rulesManager.fetchAll();
  await newerRuleLoad;
  releaseStaleRules();
  await olderRuleLoad;
  assert.equal(rulesManager.rules[0].priority, 42,
    "out-of-order rule responses must preserve the latest saved priority");

  // Exercise identity-provider form state without a second network fetch.
  const identityManager = vm.runInNewContext("identityProviderManager()", signatureContext);
  identityManager.newWebProvider();
  identityManager.changeType({ target: { value: "oidc" } });
  assert.equal(identityManager.form.provider_type, "oidc");
  assert.equal(identityManager.form.settings.OIDC_SCOPES, "openid email profile groups");
  identityManager.editProvider({
    id: "oidc-main",
    display_name: "Company OIDC",
    provider_type: "oidc",
    is_enabled: true,
    settings: {
      OIDC_DISCOVERY_URL: "https://idp.example.org/.well-known/openid-configuration",
      OIDC_CLIENT_ID: "opensigweave",
      OIDC_REDIRECT_URI: "https://signatures.example.org/auth/oidc-main",
    },
  }, "web");
  assert.equal(identityManager.editing, true);
  assert.equal(identityManager.form.settings.OIDC_DISCOVERY_URL,
    "https://idp.example.org/.well-known/openid-configuration");
  assert.equal(identityManager.form.settings.OIDC_CLIENT_ID, "opensigweave");
  assert.equal(identityManager.form.settings.OIDC_CLIENT_SECRET, "");

  const themeScript = fs.readFileSync("static/js/theme.js", "utf8");
  const portalCss = fs.readFileSync("static/css/portal.css", "utf8");
  assert.match(template, /include 'theme_toggle.html'/, "Portal must expose the shared appearance toggle");
  const themeToggle = fs.readFileSync("templates/theme_toggle.html", "utf8");
  assert.match(themeToggle, /id="theme-toggle"/);
  assert.match(themeToggle, /data-theme-icon="light"/);
  assert.match(themeToggle, /data-theme-icon="dark"/);
  assert.match(template, /src="\/static\/js\/theme.js\?v=[^"]+"/, "Theme must initialize before first paint");
  assert.match(themeScript, /opensigweave\.theme\.v1/, "Browser should retain the selected theme");
  assert.match(themeScript, /aria-pressed/, "Toggle must advertise its active state");
  // Branding drives button colors in both themes; invalid or missing values
  // fall back to the default accent and every shade stays readable.
  {
    const listeners = {}, applied = {}, body = { dataset: {} }, theme = { theme: "dark" };
    const surfaces = { dark: "#29292f", light: "#e9eef5" };
    const contrast = (a, b) => {
      const [x, y] = [a, b].map(hex => [1, 3, 5].reduce((sum, at, index) => {
        const value = parseInt(hex.slice(at, at + 2), 16) / 255;
        return sum + [.2126, .7152, .0722][index]
          * (value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4);
      }, 0));
      return (Math.max(x, y) + .05) / (Math.min(x, y) + .05);
    };
    const on = (name, handler) => { listeners[name] = handler; };
    vm.runInNewContext(fs.readFileSync("static/js/branding.js", "utf8"), {
      document: { addEventListener: on, body,
        documentElement: { dataset: theme, style: { setProperty: (key, value) => { applied[key] = value; } } } },
      window: { addEventListener: on },
      getComputedStyle: () => ({ getPropertyValue: key =>
        ({ "--osw-accent": " #ff7043", "--osw-surface-raised": surfaces[theme.theme] })[key] || "" }),
    });
    listeners.DOMContentLoaded();
    assert.equal(applied["--osw-action-accent"], "#c25533", "Unbranded buttons keep the default accent");
    for (const color of ["#0057b8", "#ffff00", "#000000", "#ffffff"]) for (const mode of ["dark", "light"]) {
      theme.theme = mode;
      listeners["opensigweave-branding-change"]({ detail: { app_color: color } });
      assert.equal(applied["--osw-brand-chosen"], color);
      assert.ok(contrast(applied["--osw-action-accent"], "#ffffff") >= 4.5, color + " button fill in " + mode);
      assert.ok(contrast(applied["--osw-action-hover"], "#ffffff") >= 4.5, color + " hover fill in " + mode);
      assert.ok(contrast(applied["--osw-button-accent"], surfaces[mode]) >= 4.5, color + " icon and focus in " + mode);
    }
    for (const invalid of ["", "red", "#12"]) {
      listeners["opensigweave-branding-change"]({ detail: { app_color: invalid } });
      assert.equal(applied["--osw-action-accent"], "#c25533", "Invalid branding must restore the default accent");
    }
  }
  assert.match(portalCss, /\.ck\.ck-dropdown__panel/, "CKEditor menus need themed surfaces");
  assert.match(portalCss, /--osw-text/, "Theme foreground colors must be defined");
  assert.match(portalCss, /ck-editor__editable[\s\S]*?background: #fff !important/, "Email canvas must be white");
  assert.match(template, /<summary class="cursor-pointer">Scheduling priority<\/summary>/,
    "Scheduling precedence must remain accessible in a collapsible help section");
  for (const retiredMode of ["AU" + "TO", "PROF" + "ESSIONAL", "INTER" + "NAL"]) {
    assert.ok(!template.includes("<option>" + retiredMode + "</option>"),
      "User-facing retired signature mode options must be removed");
  }
  assert.match(template, /id="outlook-markup-warning"[^>]*role="alert"/,
    "Personal editor must warn when Outlook-specific markup is detected");
  assert.match(template, /id="admin-outlook-markup-warning"[^>]*role="alert"/,
    "Admin editor must warn when Outlook-specific markup is detected");
  assert.match(template, /@click="openGroupPreview\(group\)"[^>]*>Preview<\/button>/,
    "Every group must expose the unified preview action");
  assert.match(portalJs, /async previewGroup\(group, domainId = null\)[\s\S]*?\/api\/admin\/signature-groups\//,
    "Group preview must retain the administrator preview API");
  assert.match(portalJs, /rotation history\./, "Preview must explain rotation safety");
  assert.match(portalJs, /open-preview[\s\S]*?result\.html/,
    "The API HTML must reach the preview modal");
  assert.match(portalJs, /Alpine\.data\("identityProviderManager", identityProviderManager\)/,
    "Identity provider Alpine component must be registered");
  assert.match(template, /\/static\/vendor\/alpine\/3\.17\.5\/cdn\.min\.js\?v=/);
  assert.doesNotMatch(template, /alpinejs@3\.17\.5\/dist\/cdn\.min\.js/);
  assert.doesNotMatch(template, /x-data="\{ showHtml: false \}"/);
  assert.doesNotMatch(template, /document\.getElementById\(/);
  assert.doesNotMatch(template, /https:\/\/cdn\.jsdelivr\.net\/npm\/@alpinejs/);
  // Exercise real two-tab mailserver markup with the CSP evaluator.
  const adapterController = vm.runInNewContext("systemStatusManager()", signatureContext);
  const approvedAdapter = {
    mail_server:"mailcow_rspamd", failure_policy:"enabled", monitoring_enabled:false, monitoring_interval:300,
    controller_url:"", engine_url:"https://engine.example.test/api/v1/engine/signatures/",
    bootstrap:{root:"/opt/mailcow",policy_sync_interval_seconds:30,adapter_settings:null},
    target:{engine_version:"2026.12-beta",channel:"beta",source_commit:"a".repeat(40),content_sha256:"b".repeat(64),manifest_verified:true,installable:true},
    desired_config_revision:"c".repeat(64),
    management:{available:{install:true,update:true,sync:true,status:true,verify:true,rollback:true,uninstall:true,"uninstall-all":true,repair:true},reason:""},
    host_report:{status:"not_reported"}
  };
  delete adapterController.init;
  delete adapterController.destroy;
  adapterController.applyAdapterConfiguration(approvedAdapter);
  Alpine.data("adapterCspFixture", () => adapterController);
  const adapterDom = new JSDOM(template);
  const configPanel = adapterDom.window.document.getElementById("osw-mail-configuration");
  const statusPanel = adapterDom.window.document.getElementById("osw-mail-status");
  assert.ok(configPanel && statusPanel);
  const fixture = document.createElement("section");
  fixture.setAttribute("x-data", "adapterCspFixture");
  fixture.innerHTML = configPanel.outerHTML + statusPanel.outerHTML;
  document.body.appendChild(fixture);
  await tick();
  await tick();
  const field = fixture.querySelector("#osw-mailcow-root");
  const commandButton = fixture.querySelector('[data-action="install"]');
  assert.ok(commandButton);
  assert.equal(fixture.querySelectorAll("[data-action]").length,9);
  assert.equal(field.value,"/opt/mailcow");
  assert.equal(commandButton.disabled,false);
  assert.ok(fixture.querySelector('[aria-label="Masked Engine API key"]'));
  field.value = "/opt/another-mailcow";
  field.dispatchEvent(new window.Event("input",{bubbles:true}));
  await tick();
  assert.equal(commandButton.disabled,true);
  field.value = "/opt/mailcow";
  field.dispatchEvent(new window.Event("input",{bubbles:true}));
  await tick();
  assert.equal(commandButton.disabled,false);
  Alpine.$data(fixture).applyAdapterConfiguration({...approvedAdapter,
      target:{...approvedAdapter.target,installable:false},management:{available:{install:false},reason:"Not released"}});
  await tick();
  assert.equal(commandButton.disabled,true);
  Alpine.$data(fixture).managementTab="status";
  await tick();
  assert.equal(fixture.querySelectorAll("#osw-mail-status-table tbody tr").length,8);
  assert.equal(fixture.querySelector("#osw-mail-advanced-diagnostics").open,false);
  fixture.remove();
  adapterDom.window.close();

  const templateDom = new JSDOM(template);
  const directiveAttributes = [...templateDom.window.document.querySelectorAll("*")]
    .flatMap(element => [...element.attributes])
    .filter(attribute => attribute.name.startsWith("x-") || attribute.name.startsWith("@") || attribute.name.startsWith(":"));
  assert.ok(directiveAttributes.length >= 150, "Expected the complete Alpine template to be inspected");
  for (const attribute of directiveAttributes) {
    const expression = attribute.value;
    assert.doesNotMatch(expression, /=>/, "Arrow functions are not supported by the CSP evaluator");
    assert.equal(expression.includes(String.fromCharCode(96)), false, "Template literals are not supported by the CSP evaluator");
    assert.doesNotMatch(expression, /\?\./, "Optional chaining is not supported by the CSP evaluator");
    assert.doesNotMatch(expression, /\?\?/, "Nullish coalescing is not supported by the CSP evaluator");
    assert.doesNotMatch(expression, /\bnew\s+/, "Constructor expressions are not supported by the CSP evaluator");
    assert.doesNotMatch(expression, /;/, "Multi-statement directive expressions are not supported by the CSP evaluator");
  }
  assert.equal(templateDom.window.document.querySelectorAll("script:not([src])").length, 0, "The template must not introduce inline scripts");
  assert.equal([...templateDom.window.document.querySelectorAll("script[src^='https://']")].every(script => script.hasAttribute("integrity") && script.getAttribute("crossorigin") === "anonymous"), true, "External scripts must use SRI and anonymous CORS");
  templateDom.window.close();
  console.log("Alpine CSP evaluator smoke test passed");
  dom.window.close();
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
