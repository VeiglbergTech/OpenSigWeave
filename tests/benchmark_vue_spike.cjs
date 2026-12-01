// Isolated, read-only measurement of two *different-scope* admin views.
// These numbers are exploratory, not proof of a performance improvement.
// Run only against a fresh marked disposable database and loopback URLs.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const { chromium } = require("playwright");

const alpineUrl = process.env.PERF_BASE_URL || "http://127.0.0.1:8085";
const vueUrl = process.env.PERF_VUE_URL || "http://127.0.0.1:5173";
const email = process.env.PERF_ADMIN_EMAIL;
const password = process.env.PERF_ADMIN_PASSWORD;
const n = Number(process.env.PERF_SAMPLES || 5);
const output = process.env.PERF_OUTPUT || "benchmark-results/vue-spike.json";
if (process.env.BENCHMARK_DISPOSABLE_DB !== "1") throw new Error("Disposable DB marker required");
for (const value of [alpineUrl, vueUrl]) {
  const url = new URL(value);
  if (url.protocol !== "http:" || !["127.0.0.1", "localhost"].includes(url.hostname))
    throw new Error("Loopback HTTP URLs required");
}
if (new URL(alpineUrl).hostname !== new URL(vueUrl).hostname)
  throw new Error("Hosts must match to share the browser session cookie");
if (!email || !password || !Number.isInteger(n) || n < 3 || n > 30)
  throw new Error("Provide disposable credentials and 3-30 samples");

async function login(context) {
  const response = await context.request.get(alpineUrl + "/login");
  assert.equal(response.status(), 200);
  const match = (await response.text()).match(/name="csrf_token"\s+value="([^"]+)"/);
  assert.ok(match, "Missing CSRF input");
  const post = await context.request.post(alpineUrl + "/login", {
    form: { email, password, csrf_token: match[1] }, maxRedirects: 0
  });
  assert.equal(post.status(), 303);
}

async function measure(page, url, kind) {
  let api = 0, requests = 0, jsBytes = 0, cssBytes = 0, failures = 0;
  const completed = [];
  page.on("requestfinished", req => {
    completed.push((async () => {
      const res = await req.response();
      if (!res || !res.ok()) { failures++; return; }
      requests++;
      const route = new URL(req.url()).pathname;
      if (route.startsWith("/api/") || route === "/domains/") api++;
      const size = (await req.sizes()).responseBodySize || 0;
      if (req.resourceType() === "script") jsBytes += size;
      if (req.resourceType() === "stylesheet") cssBytes += size;
    })().catch(() => { failures++; }));
  });
  page.on("requestfailed", () => { failures++; });
  const start = performance.now();
  const response = await page.goto(url, { waitUntil: "load", timeout: 60000 });
  assert.equal(response?.status(), 200);
  if (kind === "vue") {
    await page.locator('[data-testid="signature-catalog-ready"][data-ready="true"]')
      .waitFor({ timeout: 30000 });
  } else {
    await page.locator('[x-data="signatureManager"]').waitFor({ state: "visible", timeout: 30000 });
    await page.waitForFunction(() => !!document.body?._x_dataStack?.length);
    // Wait for the first catalog response, not an empty-but-initialized Alpine getter.
    await page.waitForResponse(r => r.url().includes("/api/admin/signatures") && r.status() === 200,
      { timeout: 30000 }).catch(async () => {
      // The response can already have completed while Alpine was mounting.
      if (!(await page.locator('[x-data="signatureManager"] [role="status"]').textContent())
        .includes("Showing")) throw new Error("Alpine Signature Catalog was not initialized");
    });
  }
  const visibleMs = performance.now() - start;
  await page.waitForTimeout(300);
  await Promise.all(completed);
  const dom = await page.evaluate(() => ({
    nodes: document.querySelectorAll("*").length,
    fcp: performance.getEntriesByType("paint")
      .find(entry => entry.name === "first-contentful-paint")?.startTime ?? null
  }));
  return { visible_ms: Math.round(visibleMs * 100) / 100, requests, api, js_body_bytes: jsBytes,
    css_body_bytes: cssBytes, failures, dom_nodes: dom.nodes, fcp_ms: dom.fcp };
}
function percentile(list, p) {
  const sorted = [...list].sort((a,b) => a-b);
  const i = (sorted.length - 1) * p;
  return +(sorted[Math.floor(i)] + (sorted[Math.ceil(i)] - sorted[Math.floor(i)])*(i%1)).toFixed(2);
}
(async () => {
  const browser = await chromium.launch({ headless:true });
  const rows = [];
  try {
    for (let i=0;i<n;i++) {
      const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, serviceWorkers:"block" });
      try {
        await login(context);
        const first = await context.newPage();
        const second = await context.newPage();
        const row = i%2 ?
          { vue: await measure(first, vueUrl, "vue"), alpine: await measure(second, alpineUrl+"/admin/signatures", "alpine") } :
          { alpine: await measure(first, alpineUrl+"/admin/signatures", "alpine"), vue: await measure(second, vueUrl, "vue") };
        await first.close(); await second.close();
        assert.equal(row.vue.failures, 0); assert.equal(row.alpine.failures, 0);
        rows.push(row);
      } finally { await context.close(); }
    }
  } finally { await browser.close(); }
  const summary = Object.fromEntries(["alpine","vue"].map(k => [k,{
    visible_p50_ms: percentile(rows.map(r => r[k].visible_ms), .5),
    visible_p95_ms: percentile(rows.map(r => r[k].visible_ms), .95),
    js_body_bytes_p50: percentile(rows.map(r => r[k].js_body_bytes), .5),
    api_requests_p50: percentile(rows.map(r => r[k].api), .5)
  }]));
  const result = { method:"Cold full-page navigation, disparate feature scope, Vite dev server unless configured otherwise; not parity or production speedup evidence", samples:n, alpineUrl, vueUrl, summary, rows };
  fs.mkdirSync(path.dirname(output), { recursive:true });
  fs.writeFileSync(output, JSON.stringify(result,null,2)+"\n");
  console.log(JSON.stringify({ output, summary }, null, 2));
})().catch(err => { console.error(err); process.exitCode = 1; });
