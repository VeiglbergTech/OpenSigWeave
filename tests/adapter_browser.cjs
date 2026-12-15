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
    await page.fill("#email","newadmin@example.org");
    await page.fill("#password","another correct horse battery");
    await page.click("button[type=submit]");
    await page.waitForURL("**/admin/system");
    const box = page.locator('[aria-labelledby="mail-adapter-config-title"]');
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
    assert.equal((await bad.json()).errors[0].field,"bootstrap.root");
    await box.locator('#osw-mailcow-root[aria-invalid=true]').waitFor();
    assert.equal(await root.inputValue(),"/opt/../bad");
    await root.fill("/opt/mailcow/");
    const monitoring = box.locator('[x-model=monitoringEnabled]');
    const controller = box.locator('input[placeholder="http://10.0.0.10:11334"]');
    await monitoring.check();
    await controller.fill("http://rspamd:11334");
    await monitoring.uncheck();
    const hidden = await save();
    assert.equal(hidden.status(),422);
    assert.equal((await hidden.json()).errors[0].field,"controller_url");
    await controller.waitFor({state:"visible"});
    assert.equal(await controller.inputValue(),"http://rspamd:11334");
    await controller.fill("");
    const good = await save();
    assert.equal(good.status(),200);
    assert.equal(good.request().postDataJSON().bootstrap.root,"/opt/mailcow/");
    assert.equal((await good.json()).bootstrap.root,"/opt/mailcow");
    const copy = box.locator("#osw-copy-adapter-command");
    await copy.click();
    await page.waitForFunction(async () => (await navigator.clipboard.readText()).includes("0.2.0-beta.bootstrap.py"));
    const command = await page.evaluate(() => navigator.clipboard.readText());
    assert.equal(command,await box.locator("#osw-adapter-command").textContent());
    assert.ok(!command.includes(key));
    const host = await request.newContext({ignoreHTTPSErrors:true});
    const result = await host.post("https://127.0.0.1:"+port+"/api/v1/engine/adapter-status",
        {headers:{"Host":"app.example.org","X-Engine-Key":key},data:report});
    assert.equal(result.status(),200);
    await host.dispose();
    await box.getByText("Refresh compatible release").click();
    await box.getByText(/Adapter update is available/).waitFor();
    assert.equal(await box.locator("details").first().getAttribute("open"),null);
    console.log("Chromium HTTPS login, validation, save, copy and update passed");
  } finally { await browser.close(); }
}
test().catch(error => { console.error(error); process.exitCode = 1; });
