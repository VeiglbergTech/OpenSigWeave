// Read-only browser baseline for a new disposable PostgreSQL stack.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const { chromium } = require("playwright");

const origin = process.env.PERF_BASE_URL || "http://localhost:8085";
const user = process.env.PERF_ADMIN_EMAIL;
const password = process.env.PERF_ADMIN_PASSWORD;
const output = process.env.PERF_OUTPUT || "benchmark-results/web-baseline.json";
const samples = Number(process.env.PERF_SAMPLES || 3);
const observeMs = 900;
const ckeditorVersion = fs.readFileSync("Dockerfile", "utf8")
  .match(/ckeditor5@([0-9]+[.][0-9]+[.][0-9]+) esbuild@/)?.[1];
assert.ok(ckeditorVersion, "Dockerfile must pin a concrete CKEditor version");
const EDITOR_ASSETS = [
  `/static/vendor/ckeditor5/${ckeditorVersion}/ckeditor5.js`,
  `/static/vendor/ckeditor5/${ckeditorVersion}/ckeditor5.css`,
  "/static/js/rich-editor.js"
];
const tabs = [
  ["Domains", "domains"], ["Signatures", "signatures"],
  ["Signature Groups", "signature-groups"], ["Rules", "rules"],
  ["Branding", "branding"], ["Backup", "backups"],
  ["Identity Providers", "identity-providers"], ["System", "system"]
];
const apiPaths = [
  "/api/admin/signatures",
  "/api/admin/signature-groups", "/api/admin/rules",
  "/api/admin/identity-providers", "/api/admin/branding",
  "/api/admin/system-status", "/api/admin/backups/history", "/domains/"
];

function percentile(values, proportion) {
  const a = values.filter(Number.isFinite).sort((x, y) => x - y);
  if (!a.length) return null;
  const i = proportion * (a.length - 1), lo = Math.floor(i);
  return Math.round((a[lo] + (a[Math.ceil(i)] - a[lo]) * (i - lo)) * 100) / 100;
}
function stats(values) {
  return { samples: values.length, p50: percentile(values, .5),
    p95: percentile(values, .95), p99: percentile(values, .99) };
}
function pathname(url) {
  try { return new URL(url).pathname.replace(/\/[a-f0-9]{64}\./gi, "/:asset."); }
  catch { return "[invalid]"; }
}
function capture(page) {
  let phase = "unassigned";
  const requestPhase = new WeakMap(), requests = [], sockets = [], pending = new Set();
  page.on("request", req => requestPhase.set(req, phase));
  page.on("websocket", ws => {
    sockets.push({ phase, event: "open", path: pathname(ws.url()) });
    ws.on("close", () => sockets.push({ phase, event: "close", path: pathname(ws.url()) }));
  });
  page.on("requestfailed", req => requests.push({
    phase: requestPhase.get(req), path: pathname(req.url()), method: req.method(),
    error: req.failure()?.errorText || "network error"
  }));
  page.on("requestfinished", req => {
    const task = (async () => {
      const response = await req.response();
      const headers = response ? await response.allHeaders() : {};
      const sizes = await req.sizes().catch(() => ({}));
      const timing = req.timing();
      requests.push({
        phase: requestPhase.get(req), path: pathname(req.url()),
        method: req.method(), type: req.resourceType(),
        external: !req.url().startsWith(origin + "/"),
        status: response ? response.status() : 0,
        duration_ms: timing.responseEnd >= 0 ? Math.round(timing.responseEnd * 100) / 100 : null,
        bytes: sizes.responseBodySize || 0,
        encoding: headers["content-encoding"] || null,
        cache_control: headers["cache-control"] || null,
        etag: Boolean(headers.etag)
      });
    })().catch(error => requests.push({
      phase: requestPhase.get(req), path: pathname(req.url()), error: String(error)
    }));
    pending.add(task);
    task.finally(() => pending.delete(task));
  });
  return { requests, sockets, setPhase: value => { phase = value; },
    flush: async () => { await Promise.all([...pending]); } };
}
function networkSummary(requests, phase) {
  const rows = requests.filter(r => r.phase === phase);
  const counts = {};
  for (const r of rows.filter(r => r.method === "GET"))
    counts[r.path] = (counts[r.path] || 0) + 1;
  return {
    requests: rows.length, failed: rows.filter(r => r.error || r.status >= 400).length,
    api_requests: rows.filter(r => r.path.startsWith("/api/") || r.path === "/domains/").length,
    external_requests: rows.filter(r => r.external).length,
    bytes: rows.reduce((sum, r) => sum + (r.bytes || 0), 0),
    compressed_responses: rows.filter(r => /gzip|br|zstd/i.test(r.encoding || "")).length,
    not_modified: rows.filter(r => r.status === 304).length,
    repeated_get_paths: Object.entries(counts).filter(([,n]) => n > 1)
      .map(([path,n]) => ({ path, count:n })).sort((a,b) => b.count-a.count),
    requests_by_path: counts
  };
}
async function authenticate(context) {
  const login = await context.request.get(origin + "/login");
  assert.equal(login.status(), 200);
  const token = (await login.text()).match(/name="csrf_token"\s+value="([^"]+)"/);
  assert.ok(token, "Login CSRF field not found");
  const response = await context.request.post(origin + "/login", {
    form: { email: user, password, csrf_token: token[1] }, maxRedirects: 0
  });
  assert.equal(response.status(), 303, "Disposable administrator login failed");
}
async function portalReady(page) {
  await page.waitForFunction(() => Boolean(window.Alpine && document.body?._x_dataStack?.length),
    null, {timeout: 30000});
}
async function pageMetrics(page) {
  return page.evaluate(() => {
    const entry = performance.getEntriesByType("navigation")[0];
    const fcp = performance.getEntriesByType("paint")
      .find(x => x.name === "first-contentful-paint");
    const components = [...document.querySelectorAll("[x-data]")];
    return {
      ttfb_ms: entry?.responseStart ?? null,
      dom_content_loaded_ms: entry?.domContentLoadedEventEnd ?? null,
      load_ms: entry?.loadEventEnd ?? null,
      fcp_ms: fcp?.startTime ?? null,
      dom_nodes: document.querySelectorAll("*").length,
      alpine_components: components.length,
      initialized_hidden_alpine_components: components.filter(el =>
        Boolean(el._x_dataStack?.length) && el.getClientRects().length === 0).length,
      ckeditor_editables: document.querySelectorAll(".ck-editor__editable").length
    };
  });
}
// Matched A/B runs against exactly the same disposable application build.
// Only the two script attributes change; both variants use a Playwright
// interception so the route-fulfillment overhead is present in both arms.
// Separate contexts and alternating order limit cache/order bias.
async function measureHeadScriptVariant(browser, sessionCookies, variant) {
  assert.ok(["blocking", "deferred"].includes(variant));
  const context = await browser.newContext({
    viewport: {width: 1440, height: 900}, serviceWorkers: "block"
  });
  try {
    await context.addCookies(sessionCookies);
    const page = await context.newPage();
    page.setDefaultTimeout(30000);
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.route("**/admin/system", async route => {
      const response = await route.fetch();
      assert.equal(response.status(), 200, "The benchmark must receive authorized HTML");
      let html = await response.text();
      for (const script of ["/static/js/email-zoom.js", "/static/js/editor-assets.js"]) {
        const deferred = '<script defer src="' + script + '?v=';
        assert.ok(html.includes(deferred), "Expected deployed deferred helper: " + script);
        if (variant === "blocking") {
          html = html.replace(deferred, '<script src="' + script + '?v=');
        }
      }
      await route.fulfill({ response, body: html });
    });
    const start = performance.now();
    const response = await page.goto(origin + "/admin/system",
      {waitUntil:"load", timeout:60000});
    assert.equal(response.status(), 200);
    await portalReady(page);
    const elapsed = Math.round((performance.now() - start) * 100) / 100;
    const timing = await pageMetrics(page);
    const scripts = await page.locator("head script[src]").evaluateAll(nodes =>
      nodes.filter(node => !node.defer && !node.async).map(node =>
        new URL(node.src).pathname));
    assert.deepEqual(scripts.sort(), (variant === "blocking"
      ? ["/static/js/email-zoom.js", "/static/js/editor-assets.js", "/static/js/theme.js"]
      : ["/static/js/theme.js"]).sort(),
      "Only the color-theme bootstrap may block parsing in the optimized variant");
    // Preview iframes deliberately use sandbox="" (without allow-same-origin).
    // Chromium reports an unavailable serviceWorker API in that isolated frame.
    // Count that one known limitation but reject all other JS exceptions; do
    // not weaken the preview sandbox to silence a performance harness.
    const expectedPreviewSandboxError =
      "Failed to read the 'serviceWorker' property from 'Navigator': Service worker is disabled because the context is sandboxed and lacks the 'allow-same-origin' flag.";
    const previewSandboxErrors = errors.filter(message => message === expectedPreviewSandboxError);
    const unexpectedErrors = errors.filter(message => message !== expectedPreviewSandboxError);
    assert.deepEqual(unexpectedErrors, [], "Unexpected startup JavaScript exceptions in " + variant);
    return {
      portal_ready_wall_ms: elapsed, first_contentful_paint_ms: timing.fcp_ms,
      dom_content_loaded_ms: timing.dom_content_loaded_ms,
      blocking_head_scripts: scripts.length,
      sandboxed_preview_service_worker_errors: previewSandboxErrors.length
    };
  } finally { await context.close(); }
}

async function oneSample(browser, number) {
  const context = await browser.newContext({
    viewport: {width: 1440, height: 900}, serviceWorkers: "block"
  });
  const result = {sample: number, loads: {}, tabs: {}, repeat_tabs: {}, api: {}};
  try {
    await authenticate(context);
    const page = await context.newPage();
    page.setDefaultTimeout(30000);
    const watcher = capture(page);
    for (const stage of ["first_load", "warm_load"]) {
      watcher.setPhase(stage);
      const start = performance.now();
      const response = stage === "first_load"
        ? await page.goto(origin + "/admin/system", {waitUntil:"load", timeout:60000})
        : await page.reload({waitUntil:"load", timeout:60000});
      assert.equal(response.status(), 200);
      await portalReady(page);
      const ready = performance.now() - start;
      const metrics = await pageMetrics(page);
      await page.waitForTimeout(observeMs);
      await watcher.flush();
      result.loads[stage] = {
        ...metrics, portal_ready_wall_ms: Math.round(ready * 100) / 100,
        network: networkSummary(watcher.requests, stage)
      };
    }
    const nav = page.getByRole("navigation", {name:"Administration sections"});
    for (const [label, section] of tabs) {
      watcher.setPhase("tab_" + section);
      const start = performance.now();
      await nav.getByRole("button", {name: label, exact:true}).click();
      await page.waitForFunction(value => location.pathname === "/admin/" + value,
        section, {timeout:15000});
      await page.locator("[x-show=\"adminTab === '" + section + "'\"]").first()
        .waitFor({state:"visible", timeout:15000});
      const visibleMs = performance.now() - start;
      await page.waitForTimeout(observeMs);
      await watcher.flush();
      result.tabs[section] = {
        route_visible_ms: Math.round(visibleMs * 100) / 100,
        network: networkSummary(watcher.requests, "tab_" + section)
      };
    }
    for (const [label, section] of tabs) {
      watcher.setPhase("repeat_" + section);
      const start = performance.now();
      await nav.getByRole("button", {name:label, exact:true}).click();
      await page.waitForFunction(value => location.pathname === "/admin/" + value,
        section, {timeout:15000});
      await page.locator("[x-show=\"adminTab === '" + section + "'\"]").first()
        .waitFor({state:"visible", timeout:15000});
      const visibleMs = performance.now() - start;
      await page.waitForTimeout(observeMs);
      await watcher.flush();
      result.repeat_tabs[section] = {
        route_visible_ms: Math.round(visibleMs * 100) / 100,
        network: networkSummary(watcher.requests, "repeat_" + section)
      };
    }
    // Full administrators deliberately have no personal User role. Measure
    // the real administrative signature editor rather than querying a
    // forbidden My Signature tab. Do not grant the benchmark user extra roles.
    const editorAssets = EDITOR_ASSETS;
    await nav.getByRole("button", {name:"Signatures", exact:true}).click();
    await page.waitForFunction(() => location.pathname === "/admin/signatures");
    const openEditor = async () => {
      await page.getByRole("button", {name:"+ Add Signature", exact:true}).click();
      await page.locator("#signature-template-editor .ck-editor__editable")
        .waitFor({state:"visible", timeout:60000});
    };
    watcher.setPhase("editor_first_open");
    let editorStart = performance.now();
    await openEditor();
    let editorVisibleMs = performance.now() - editorStart;
    await page.waitForTimeout(observeMs);
    await watcher.flush();
    result.editor_first_open = {
      visible_ms: Math.round(editorVisibleMs * 100) / 100,
      network: networkSummary(watcher.requests, "editor_first_open"),
      asset_requests: watcher.requests.filter(r => r.phase === "editor_first_open" && editorAssets.includes(r.path)).length,
      asset_bytes: watcher.requests.filter(r => r.phase === "editor_first_open" && editorAssets.includes(r.path))
        .reduce((sum, r) => sum + (r.bytes || 0), 0)
    };
    // Closing a draft with no user changes is safe, and does not create data.
    await page.getByRole("dialog", {name:"Signature editor"})
      .getByRole("button", {name:"Cancel"}).click();
    await page.getByRole("dialog", {name:"Signature editor"}).waitFor({state:"hidden"});
    watcher.setPhase("editor_repeat_open");
    editorStart = performance.now();
    await openEditor();
    editorVisibleMs = performance.now() - editorStart;
    await page.waitForTimeout(observeMs);
    await watcher.flush();
    result.editor_repeat_open = {
      visible_ms: Math.round(editorVisibleMs * 100) / 100,
      network: networkSummary(watcher.requests, "editor_repeat_open"),
      asset_requests: watcher.requests.filter(r => r.phase === "editor_repeat_open" && editorAssets.includes(r.path)).length
    };
    await page.getByRole("dialog", {name:"Signature editor"})
      .getByRole("button", {name:"Cancel"}).click();
    await page.getByRole("dialog", {name:"Signature editor"}).waitFor({state:"hidden"});
    for (const endpoint of apiPaths) {
      const times = [], status = [];
      for (let i=0; i<6; i++) {
        const start = performance.now();
        const response = await context.request.get(origin + endpoint,
          {timeout:20000, failOnStatusCode:false});
        times.push(performance.now()-start);
        status.push(response.status());
      }
      result.api[endpoint] = { latency_ms:stats(times), status,
        failures: status.filter(code => code >= 400).length };
    }
    result.websockets = watcher.sockets;
    result.static_resources = watcher.requests.filter(r =>
      ["script","stylesheet","image"].includes(r.type))
      .map(r => ({path:r.path, phase:r.phase, bytes:r.bytes, status:r.status,
        encoding:r.encoding, etag:r.etag, cache_control:r.cache_control}));
    const cookies = await context.cookies();
    result.head_script_variants = {};
    // Same exact SHA, server, credentials, fixture and browser in paired runs.
    for (const variant of number % 2
      ? ["blocking", "deferred"] : ["deferred", "blocking"]) {
      result.head_script_variants[variant] =
        await measureHeadScriptVariant(browser, cookies, variant);
    }
    return result;
  } finally { await context.close(); }
}
async function main() {
  assert.ok(user && password, "PERF_ADMIN_EMAIL and PERF_ADMIN_PASSWORD required");
  assert.equal(process.env.BENCHMARK_DISPOSABLE_DB, "1",
    "Only explicitly disposable benchmark databases are permitted");
  assert.ok(Number.isInteger(samples) && samples >= 1 && samples <= 10);
  assert.match(new URL(origin).hostname, /^(localhost|127\.0\.0\.1)$/);
  const browser = await chromium.launch({headless:true, args:["--no-sandbox"]});
  const runs = [];
  let error;
  try {
    for(let i=1;i<=samples;i++) runs.push(await oneSample(browser, i));
  } catch(e) { error = String(e.stack || e); }
  finally { await browser.close(); }
  const metrics = {
    first_load_ms:stats(runs.map(r => r.loads.first_load.portal_ready_wall_ms)),
    warm_load_ms:stats(runs.map(r => r.loads.warm_load.portal_ready_wall_ms)),
    first_fcp_ms:stats(runs.map(r => r.loads.first_load.fcp_ms)),
    first_api_requests:stats(runs.map(r => r.loads.first_load.network.api_requests)),
    cold_editor_asset_requests:stats(runs.map(r => EDITOR_ASSETS
      .reduce((n, p) => n + (r.loads.first_load.network.requests_by_path[p] || 0), 0))),
    first_editor_open_ms:stats(runs.map(r => r.editor_first_open.visible_ms)),
    first_editor_asset_requests:stats(runs.map(r => r.editor_first_open.asset_requests)),
    first_editor_asset_bytes:stats(runs.map(r => r.editor_first_open.asset_bytes)),
    repeated_editor_open_ms:stats(runs.map(r => r.editor_repeat_open.visible_ms)),
    repeated_editor_asset_requests:stats(runs.map(r => r.editor_repeat_open.asset_requests)),
    hidden_alpine_components:stats(runs.map(r => r.loads.first_load.initialized_hidden_alpine_components)),
    parser_blocking_head_scripts:stats(runs.map(r =>
      r.head_script_variants.blocking.blocking_head_scripts)),
    deferred_head_scripts:stats(runs.map(r =>
      r.head_script_variants.deferred.blocking_head_scripts)),
    paired_blocking_ready_ms:stats(runs.map(r =>
      r.head_script_variants.blocking.portal_ready_wall_ms)),
    paired_deferred_ready_ms:stats(runs.map(r =>
      r.head_script_variants.deferred.portal_ready_wall_ms)),
    paired_ready_delta_ms:stats(runs.map(r =>
      r.head_script_variants.blocking.portal_ready_wall_ms -
      r.head_script_variants.deferred.portal_ready_wall_ms)),
    paired_blocking_fcp_ms:stats(runs.map(r =>
      r.head_script_variants.blocking.first_contentful_paint_ms)),
    paired_deferred_fcp_ms:stats(runs.map(r =>
      r.head_script_variants.deferred.first_contentful_paint_ms)),
    tabs:Object.fromEntries(tabs.map(([,key]) =>
      [key,stats(runs.map(r => r.tabs[key].route_visible_ms))])),
    first_tab_api_requests:Object.fromEntries(tabs.map(([,key]) =>
      [key,stats(runs.map(r => r.tabs[key].network.api_requests))])),
    repeat_tab_api_requests:Object.fromEntries(tabs.map(([,key]) =>
      [key,stats(runs.map(r => r.repeat_tabs[key].network.api_requests))])),
    apis:Object.fromEntries(apiPaths.map(key =>
      [key,stats(runs.map(r => r.api[key].latency_ms.p50))]))
  };
  fs.mkdirSync(path.dirname(output), {recursive:true});
  fs.writeFileSync(output, JSON.stringify({
    measured_at_utc:new Date().toISOString(), sample_count:samples,
    completed:runs.length, origin_hostname:new URL(origin).hostname,
    methodology:"Isolated Chromium, fresh authenticated browser context per cold load; reload per warm load; 900ms post-ready request window; six sequential read-only API requests; paired fresh-context blocking/deferred head-script A/B on the same disposable build, alternating order and identical HTML interception",
    metrics, runs, error:error || null
  }, null, 2));
  console.log(JSON.stringify({output, metrics, error}, null, 2));
  if(error) process.exitCode = 1;
}
main().catch(e => { console.error(e); process.exitCode = 1; });
