const { chromium, request } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const [key, report] = JSON.parse(fs.readFileSync(0, "utf8"));

async function test() {
  const port = process.argv[2];
  const base = "https://app.example.org:" + port;
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM,
    args:["--no-proxy-server", "--host-resolver-rules=MAP app.example.org 127.0.0.1"]});
  try {
    const page = await browser.newPage({ignoreHTTPSErrors:true, permissions:["clipboard-read","clipboard-write"]});
    page.setDefaultTimeout(9000);
    page.on("pageerror", e => console.error(e.message));
    await page.route("**/vendor/alpine/**", route => route.fulfill({
      path:require.resolve("@alpinejs/csp/dist/cdn.min.js"), contentType:"application/javascript"}));
    await page.goto(base+"/login");
    assert.equal(await page.locator("#remember-me").count(),0);
    assert.equal(await page.locator('[name="remember_me"]').count(),0);
    await page.fill("#email","newadmin@example.org");
    await page.fill("#password","another correct horse battery");
    await page.click("button[type=submit]");
    await page.waitForURL("**/login/stay-signed-in");
    await page.getByRole("heading",{name:"Stay signed in?"}).waitFor();
    await page.getByText("Only select Yes on a trusted device.").waitFor();
    await page.getByRole("button",{name:"No, continue normally — 1 hour"}).waitFor();
    const remembered = page.getByRole("button",{name:"Yes, stay signed in — 7 days"});
    // Real Chromium checks both themes, keyboard semantics and computed branding.
    const themeToggle = page.locator("#theme-toggle");
    const initialTheme = await page.locator("html").getAttribute("data-theme");
    const initialBackground = await page.locator("main").evaluate(el => getComputedStyle(el).backgroundColor);
    await themeToggle.click();
    assert.notEqual(await page.locator("html").getAttribute("data-theme"),initialTheme);
    assert.notEqual(await page.locator("main").evaluate(el => getComputedStyle(el).backgroundColor),initialBackground);
    assert.equal(await remembered.isVisible(),true);
    await themeToggle.click();
    assert.equal(await page.locator("html").getAttribute("data-theme"),initialTheme);
    assert.ok(await page.locator("html").evaluate(el => getComputedStyle(el).getPropertyValue("--osw-action-accent").trim()));
    await remembered.focus();
    await page.keyboard.press("Enter");
    await page.waitForURL("**/admin/system");
    const cookies = await page.context().cookies();
    assert.ok(cookies.some(cookie => cookie.httpOnly && cookie.expires > Date.now()/1000 + 86000),
      "Remembered login must have a persistent one-day cookie");
    await page.evaluate(() => window.dispatchEvent(new CustomEvent("notify",
      {detail:{msg:"Hover regression error",type:"error"}})));
    const toast = page.getByText("Hover regression error",{exact:true});
    await page.evaluate(() => window.dispatchEvent(new CustomEvent("notify",
      {detail:{msg:"Independent notification",type:"success"}})));
    const independentToast = page.getByText("Independent notification",{exact:true});
    await toast.waitFor({state:"visible"});
    await independentToast.waitFor({state:"visible"});
    await toast.hover();
    await independentToast.waitFor({state:"detached"});
    assert.equal(await toast.isVisible(),true);
    await page.mouse.move(0,0);
    await toast.waitFor({state:"detached"});
    const box = page.locator('[aria-labelledby="mail-adapter-config-title"]');
    assert.equal(await box.locator('nav[aria-label="Mailserver sections"] button').count(),2);
    await box.getByRole("button",{name:"Configuration",exact:true}).click();
    await box.locator('[x-model=mailServer]').selectOption("mailcow_rspamd");
    const root = box.locator("#osw-mailcow-root");
    await root.fill("/opt/../bad");
    const save = async () => {
      const response = page.waitForResponse(r => r.url().endsWith("/mail-adapter-setup") && r.request().method()==="PUT");
      await box.getByText("Save mail-server settings", {exact:true}).click();
      return response;
    };
    const bad = await save();
    assert.equal(bad.status(),422);
    assert.ok((await bad.json()).errors.some(e => e.field==="bootstrap.root"));
    await box.locator('#osw-mailcow-root[aria-invalid=true]').waitFor();
    assert.equal(await root.inputValue(),"/opt/../bad");
    await root.fill("/opt/mailcow/");
    const monitoring = box.locator('[x-model=monitoringEnabled]');
    const controller = box.locator('input[placeholder="http://10.0.0.10:11334"]');
    await monitoring.check();
    await controller.fill("http://rspamd:11334");
    const invalid = await save();
    assert.equal(invalid.status(),422);
    assert.ok((await invalid.json()).errors.some(e => e.field==="controller_url"));
    await monitoring.uncheck();
    await controller.waitFor({state:"hidden"});
    await box.getByLabel("Policy synchronization interval (seconds)").fill("45");
    await box.locator('[x-model="systemSenders"]').fill("service@example.test");
    const good = await save();
    assert.equal(good.status(),200);
    const settings = await good.json();
    assert.equal(good.request().postDataJSON().bootstrap.root,"/opt/mailcow/");
    assert.equal(settings.bootstrap.root,"/opt/mailcow");
    assert.equal(settings.bootstrap.policy_sync_interval_seconds,45);
    assert.equal(settings.bootstrap.adapter_settings.inline_images,"cid");
    assert.equal(settings.bootstrap.adapter_settings.max_message_size_mib,100);
    assert.equal(settings.bootstrap.adapter_settings.max_output_size_mib,125);
    assert.equal(settings.host_report.status,"not_reported");
    assert.ok(!JSON.stringify(settings).includes(key));
    const copy = box.locator('[data-action="install"]');
    await page.evaluate(() => navigator.clipboard.writeText(""));
    const commandResponse = page.waitForResponse(r => r.url().endsWith("/mail-adapter-command") && r.request().method()==="POST");
    await copy.click();
    const response = await commandResponse;
    assert.equal(response.status(),200,"install command endpoint must succeed");
    assert.ok((await response.allHeaders())["cache-control"].includes("no-store"));
    const expectedCommand = (await response.json()).command;
    assert.ok(typeof expectedCommand === "string" && expectedCommand.includes(key),
      "install API must return the complete fixture key");
    assert.ok(expectedCommand.includes("--key-stdin"));
    // Wait for this exact response, not an arbitrary previous clipboard value.
    await page.waitForFunction(async expected => (await navigator.clipboard.readText()) === expected, expectedCommand);
    const command = await page.evaluate(() => navigator.clipboard.readText());
    assert.ok(command === expectedCommand && command.includes(key), "clipboard must contain the complete returned command");
    // Parse the actual bootstrap URL, not a substring that also matches a
    // hostile origin. The test target is an exact immutable source commit.
    const urlMatch = command.match(/opener\.open\(['"](https:[^'"\r\n]+)['"], timeout=30\)/);
    assert.ok(urlMatch, "verified bootstrap download URL missing");
    const download = new URL(urlMatch[1]);
    assert.equal(download.origin, "https://raw.githubusercontent.com");
    assert.equal(download.pathname, "/VeiglbergTech/OpenSigWeave/" + "a".repeat(40) + "/scripts/osw-adapter.sh");
    assert.equal(download.username + download.password + download.search + download.hash, "");
    assert.ok(!(await box.textContent()).includes(key), "secret must not be rendered");
    assert.equal(await box.locator("[data-action]").count(),9);
    const repair = box.locator('[data-action="repair"]');
    assert.equal(await repair.isEnabled(),true);
    const repairResponse = page.waitForResponse(r => r.url().endsWith("/mail-adapter-command") && r.request().method()==="POST");
    await repair.click();
    const repaired = await repairResponse;
    assert.equal(repaired.status(),200);
    const repairCommand = (await repaired.json()).command;
    assert.ok(repairCommand.includes(key) && repairCommand.includes("--key-stdin"));
    assert.equal(repaired.request().postDataJSON().action,"repair");
    await page.waitForFunction(async expected => (await navigator.clipboard.readText()) === expected, repairCommand);
    await root.fill("/opt/unsaved");
    assert.equal(await copy.isDisabled(),true);
    await root.fill("/opt/mailcow");
    await box.locator('[data-action="sync"]').click();
    await page.waitForFunction(async () => (await navigator.clipboard.readText()) === "sudo -- /opt/mailcow/osw-adapter.sh sync");
    const host = await request.newContext({ignoreHTTPSErrors:true});
    const now = Date.now();
    const result = await host.post("https://127.0.0.1:"+port+"/api/v1/engine/adapter-status",
        {headers:{"Host":"app.example.org","X-Engine-Key":key},
         data:{...report, observed_at:now, integrity_checked_at:now, applied_config_revision:settings.desired_config_revision}});
    assert.equal(result.status(),200);
    await host.dispose();
    await box.getByRole("button",{name:"System Status",exact:true}).click();
    await box.getByRole("button",{name:"Refresh Status",exact:true}).click();
    const table = box.locator("#osw-mail-status-table");
    await table.getByRole("row",{name:"Configuration Synchronized"}).waitFor();
    await table.getByRole("row",{name:"Updates Available"}).waitFor();
    assert.equal(await table.locator("tbody tr").count(),8);
    const details = box.locator("#osw-mail-advanced-diagnostics");
    assert.equal(await details.getAttribute("open"),null);
    await details.locator("summary").click();
    await details.getByText(settings.desired_config_revision,{exact:true}).first().waitFor();
    console.log("Chromium HTTPS login, structured validation, masked copy, host evidence and two tabs PASS");
  } finally { await browser.close(); }
}
test().catch(error => { console.error(error); process.exitCode = 1; });
