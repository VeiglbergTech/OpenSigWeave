// Browser and authorization regression for nonblocking portal navigation.
// Invoked by browser_smoke.cjs in an isolated CI stack, never in production.
const assert = require("node:assert/strict");
const { performance } = require("node:perf_hooks");
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const statusUrl = "**/api/session/status";

module.exports = async function navigationSessionSmoke({
  browser, baseURL, adminCookies, normalSession, restrictedSession
}) {
  const checkpoint = message => process.stdout.write("[navigation-session] " + message + "\n");
  assert.ok(adminCookies.some(cookie => cookie.name === "opensigweave-session"),
    "authenticated source context must provide the CI portal session cookie");

  async function adminContext() {
    const context = await browser.newContext();
    // Clone the already signed CI test session into isolated browser contexts.
    // Repeated password logins would trip the application's real rate limiter.
    await context.addCookies(adminCookies);
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    await page.addInitScript(() => {
      const NativeWebSocket = window.WebSocket;
      window.__oswPortalSockets = [];
      window.__oswStatusFrameCount = 0;
      window.WebSocket = new Proxy(NativeWebSocket, {
        construct(target, args) {
          const instance = Reflect.construct(target, args);
          if (String(args[0]).endsWith("/ws/portal")) window.__oswPortalSockets.push(instance);
          return instance;
        },
      });
      window.addEventListener("osw-realtime-status", () => window.__oswStatusFrameCount++);
    });
    const socketPromise = page.waitForEvent("websocket", {
      predicate: socket => socket.url().endsWith("/ws/portal"), timeout: 15000
    });
    const first = await page.goto(baseURL + "/admin/system");
    assert.equal(first.status(), 200);
    await page.waitForFunction(() => Boolean(document.body._x_dataStack?.length));
    const socket = await socketPromise;
    let closes = 0;
    socket.on("close", () => { closes++; });
    return { context, page, socket, closes: () => closes };
  }

  // An artificial 800ms session response isolates the old blocking behavior
  // from real network jitter. All already-rendered panels must appear first.
  {
    const { context, page, closes } = await adminContext();
    try {
      let checks = 0;
      await page.route(statusUrl, async route => {
        checks++;
        await pause(800);
        await route.fulfill({ status: 204, headers: { "cache-control": "no-store, private" } });
      });
      const sections = page.getByRole("navigation", { name: "Administration sections" });
      const status = page.waitForResponse(response =>
        response.url().endsWith("/api/session/status") && response.status() === 204);
      const start = performance.now();
      await sections.getByRole("button", { name: "Domains", exact: true }).click();
      await page.waitForFunction(() => location.pathname === "/admin/domains");
      await page.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
      const visibleMs = performance.now() - start;
      assert.ok(visibleMs < 400,
        "an 800ms authentication request must not block an initialized tab: " + visibleMs + "ms");
      for (const [label, section] of [
        ["Signatures", "signatures"], ["Rules", "rules"], ["Branding", "branding"]
      ]) {
        await sections.getByRole("button", { name: label, exact: true }).click();
        await page.waitForFunction(value => location.pathname === "/admin/" + value, section);
      }
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      await status;
      assert.equal(checks, 1, "rapid navigation and focus must share one session request");
      await sections.getByRole("button", { name: "System", exact: true }).click();
      await page.goBack();
      await page.waitForFunction(() => location.pathname === "/admin/branding");
      await page.goForward();
      await page.waitForFunction(() => location.pathname === "/admin/system");
      assert.equal(checks, 1, "warm tab changes and history must respect the recheck interval");
      assert.equal(closes(), 0, "tab navigation must not close the portal WebSocket");
      checkpoint("slow check: tab visible in " + visibleMs.toFixed(1) + "ms despite 800ms session latency");
    } finally { await context.close(); }
  }

  // A dropped request is not session expiry. Navigation still works, while
  // the server continues to protect every data fetch or mutation.
  {
    const { context, page, closes } = await adminContext();
    try {
      let attempts = 0;
      await page.route(statusUrl, route => { attempts++; return route.abort("failed"); });
      const sections = page.getByRole("navigation", { name: "Administration sections" });
      await sections.getByRole("button", { name: "Domains", exact: true }).click();
      await page.waitForFunction(() => location.pathname === "/admin/domains");
      await sections.getByRole("button", { name: "Rules", exact: true }).click();
      await page.waitForFunction(() => location.pathname === "/admin/rules");
      await pause(150);
      assert.equal(attempts, 1, "offline navigation must not issue one check per tab");
      assert.equal(new URL(page.url()).pathname, "/admin/rules");
      assert.equal(closes(), 0, "temporary HTTP failures must not close the WebSocket");
      checkpoint("offline session status: no false logout or request storm");
    } finally { await context.close(); }
  }

  // An idle socket reconnects and re-subscribes, so its status snapshot is
  // resynchronized. If the cookie then expires, a rejected pre-accept
  // handshake must be classified by the normal session endpoint and redirect.
  {
    const { context, page } = await adminContext();
    try {
      await page.waitForFunction(() => window.__oswStatusFrameCount > 0);
      const initialFrames = await page.evaluate(() => window.__oswStatusFrameCount);
      await page.evaluate(() => window.__oswPortalSockets.at(-1).close(3000, "test reconnect"));
      await page.waitForFunction(() => window.__oswPortalSockets.length >= 2);
      await page.waitForFunction(initial =>
        window.__oswPortalSockets.at(-1)?.readyState === WebSocket.OPEN &&
        window.__oswStatusFrameCount > initial, initialFrames);
      assert.equal(await page.evaluate(() => window.__oswPortalSockets.length), 2,
        "one transient disconnect must create one replacement socket");
      checkpoint("WebSocket reconnect: authenticated status snapshot resynchronized");

      const expiredCheck = page.waitForResponse(response =>
        response.url().endsWith("/api/session/status") && response.status() === 401);
      await context.clearCookies();
      await page.evaluate(() => window.__oswPortalSockets.at(-1).close(3000, "test expired session"));
      await expiredCheck;
      await page.waitForURL(url => url.pathname === "/login");
      checkpoint("WebSocket handshake auth failure: session revalidated and redirected");
    } finally { await context.close(); }
  }

  // A real 401 after removal of session cookies must redirect exactly to
  // /login, even though the next panel is rendered immediately.
  {
    const { context, page } = await adminContext();
    try {
      let checks = 0;
      await page.route(statusUrl, async route => {
        checks++;
        await pause(500);
        await route.continue();
      });
      await context.clearCookies();
      const unauthorized = page.waitForResponse(response =>
        response.url().endsWith("/api/session/status") && response.status() === 401);
      const sections = page.getByRole("navigation", { name: "Administration sections" });
      await sections.getByRole("button", { name: "Domains", exact: true }).click();
      await page.waitForFunction(() => location.pathname === "/admin/domains");
      await unauthorized;
      await page.waitForURL(url => url.pathname === "/login");
      assert.equal(checks, 1, "a verified expiry must not trigger duplicate checks");
      checkpoint("real session expiry: one check and canonical login redirect");
    } finally { await context.close(); }
  }

  // A forbidden individual API operation is not an expired session.
  {
    const { context, page } = await adminContext();
    try {
      let checks = 0;
      await page.route(statusUrl, route => {
        checks++;
        return route.fulfill({ status: 204 });
      });
      await page.route("**/api/admin/signatures", route =>
        route.fulfill({ status: 403, contentType: "application/json",
          body: '{"detail":"Forbidden"}' }));
      const checked = page.waitForResponse(response =>
        response.url().endsWith("/api/session/status") && response.status() === 204);
      const status = await page.evaluate(async () => (await fetch("/api/admin/signatures")).status);
      assert.equal(status, 403);
      await checked;
      await pause(100);
      assert.ok(checks >= 1 && checks <= 2,
        "overlapping forced checks may trigger only one trailing revalidation");
      assert.equal(new URL(page.url()).pathname, "/admin/system",
        "a denied API action must not log out a valid administrator");
      checkpoint("API permission denial: no false redirect");
    } finally { await context.close(); }
  }

  // Server-side authorization is independent from visibility of admin tabs.
  for (const [label, session] of [
    ["normal", normalSession], ["restricted", restrictedSession]
  ]) {
    const context = await browser.newContext();
    try {
      await context.addCookies([{
        name: "opensigweave-session", value: session,
        url: baseURL, httpOnly: true, sameSite: "Lax"
      }]);
      const user = await context.request.get(baseURL + "/user");
      const admin = await context.request.get(baseURL + "/admin/signatures");
      const api = await context.request.get(baseURL + "/api/admin/signatures");
      assert.equal(user.status(), 200, label + " user must retain personal access");
      assert.equal(admin.status(), 403, label + " user must not open admin deep links");
      assert.equal(api.status(), 403, label + " user must not fetch admin data");
      const page = await context.newPage();
      await page.goto(baseURL + "/user");
      assert.equal(await page.getByRole("button", { name: "Admin", exact: true }).count(), 0,
        label + " user must not see the administrator navigation");
    } finally { await context.close(); }
  }
  checkpoint("server role enforcement: normal and restricted users cannot access admin resources");
};
