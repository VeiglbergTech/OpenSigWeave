// CI-only isolated authenticated browser regression for lazy admin tabs.
const assert = require("node:assert/strict");
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
module.exports = async function lazyTabLoadingSmoke({ browser, baseURL, adminCookies }) {
  const context = await browser.newContext();
  await context.addCookies(adminCookies);
  const page = await context.newPage();
  page.setDefaultTimeout(15000);
  const gets = [];
  page.on("request", r => { if (r.method() === "GET") gets.push(new URL(r.url()).pathname); });
  const count = path => gets.filter(x => x === path).length;
  const visit = async (label, section) => {
    await page.getByRole("navigation", {name:"Administration sections"})
      .getByRole("button", {name:label, exact:true}).click();
    await page.waitForFunction(s => location.pathname === "/admin/" + s, section);
    await pause(250);
  };
  try {
    assert.equal((await page.goto(baseURL + "/admin/system")).status(), 200);
    await page.waitForFunction(() => Boolean(document.body._x_dataStack?.length));
    const headScripts = await page.locator("head script[src]").evaluateAll(nodes => nodes.map(node =>
      ({path:new URL(node.src).pathname, defer:node.defer})));
    for (const path of ["/static/js/email-zoom.js", "/static/js/editor-assets.js",
      "/static/vendor/alpine/3.17.5/cdn.min.js"]) {
      assert.equal(headScripts.find(item => item.path === path)?.defer, true,
        "Expected an ordered nonblocking helper: " + path);
    }
    assert.equal(headScripts.find(item => item.path === "/static/js/theme.js")?.defer, false,
      "The initial theme must remain synchronous to prevent a flash");
    assert.equal(await page.evaluate(() => typeof window.OpenSigWeaveEditorAssets?.load),
      "function", "Deferred editor loader must be ready after Alpine startup");
    assert.equal(await page.evaluate(() => typeof window.OpenSigWeaveEmailZoom?.factor),
      "function", "Deferred email-zoom helper must be ready after Alpine startup");
    await pause(500);
    const editorAssets = ["/static/vendor/ckeditor5/49.1.0/ckeditor5.js",
      "/static/vendor/ckeditor5/49.1.0/ckeditor5.css", "/static/js/rich-editor.js"];
    for(const asset of editorAssets) assert.equal(count(asset), 0, "cold load fetched editor asset: " + asset);
    for(const url of ["/domains/", "/api/admin/signatures", "/api/admin/signature-groups",
      "/api/admin/rules", "/api/admin/branding", "/api/admin/identity-providers",
      "/api/admin/backups/locations", "/api/my-signature/effective"])
      assert.equal(count(url), 0, "inactive panel issued an API GET " + url);
    assert.equal(count("/api/admin/mail-adapter-setup"), 1);
    await visit("Domains", "domains");
    assert.equal(count("/domains/"), 1);
    assert.equal(count("/api/admin/identity-providers"), 1);
    await visit("Signatures", "signatures");
    for(const asset of editorAssets) assert.equal(count(asset), 0, "signature list fetched editor asset: " + asset);
    assert.equal(count("/api/admin/signatures"), 1);
    assert.equal(count("/domains/"), 2);
    await visit("Domains", "domains");
    await visit("Signatures", "signatures");
    assert.equal(count("/api/admin/signatures"), 1, "warm tab refetched");
    assert.equal(count("/domains/"), 2, "warm domains refetched");
    await visit("Domains", "domains");
    await page.evaluate(() => window.dispatchEvent(new Event("osw-live-signatures")));
    await pause(200);
    assert.equal(count("/api/admin/signatures"), 1, "inactive tab refreshed");
    await visit("Signatures", "signatures");
    assert.equal(count("/api/admin/signatures"), 2, "stale tab not refreshed");
    await page.evaluate(() => {
      for(let i=0;i<3;i++)window.dispatchEvent(new Event("osw-live-signatures"));
    });
    await pause(300);
    assert.equal(count("/api/admin/signatures"), 3, "concurrent invalidations duplicated requests");
    const filter = page.locator('[x-data="signatureManager"] input[x-model="searchQuery"]');
    await filter.fill("draft-not-saved");
    await visit("Domains", "domains");
    await visit("Signatures", "signatures");
    assert.equal(await filter.inputValue(), "draft-not-saved", "form state lost");
    assert.equal(count("/api/admin/signatures"), 3, "warm form-navigation refetched");
    await visit("Branding", "branding");
    const appName = page.locator('[x-data="brandingManager"] input[x-model="settings.app_name"]');
    await appName.fill("Unsubmitted branding draft");
    const brandingRequests = count("/api/admin/branding");
    await page.evaluate(() => window.dispatchEvent(new Event("osw-live-branding")));
    await visit("Domains", "domains");
    await visit("Branding", "branding");
    assert.equal(await appName.inputValue(), "Unsubmitted branding draft",
      "background invalidation overwrote unsaved inline branding");
    assert.equal(count("/api/admin/branding"), brandingRequests,
      "dirty branding form must not refetch until submitted");
    await page.evaluate(() => window.Alpine.$data(document.body).openPersonal());
    await page.waitForFunction(() => location.pathname === "/user");
    await page.locator("#user-rich-editor .ck-editor__editable").waitFor({state:"visible", timeout:60000});
    for(const asset of editorAssets) assert.equal(count(asset), 1, "editor resource not loaded once: " + asset);
    assert.equal(count("/api/my-signature/effective"), 1, "personal editor not lazy");
    await page.getByRole("button", {name:"Admin", exact:true}).click();
    await page.waitForFunction(() => location.pathname.startsWith("/admin/"));
    await page.getByRole("button", {name:"My Signature", exact:true}).click();
    await page.waitForFunction(() => location.pathname === "/user");
    assert.equal(count("/api/my-signature/effective"), 1, "personal editor reinitialized");
    for(const asset of editorAssets) assert.equal(count(asset), 1, "editor resource loaded twice: " + asset);
    // Admin sub-navigation is hidden while the personal section is active.
    await page.getByRole("button", {name:"Admin", exact:true}).click();
    await page.waitForFunction(() => location.pathname.startsWith("/admin/"));
    await visit("Signatures", "signatures");
    await page.getByRole("button", {name:"+ Add Signature", exact:true}).click();
    await page.locator("#signature-template-editor .ck-editor__editable")
      .waitFor({state:"visible", timeout:60000});
    for(const asset of editorAssets) assert.equal(count(asset), 1, "second CKEditor reloaded asset: " + asset);

    // A transient CKEditor network error must not destroy user-typed HTML,
    // and a manual retry must restore the full visual editor in the same host.
    const retryContext = await browser.newContext();
    try {
      await retryContext.addCookies(adminCookies);
      const retryPage = await retryContext.newPage();
      retryPage.setDefaultTimeout(60000);
      let failures = 0;
      await retryPage.route("**/static/vendor/ckeditor5/49.1.0/ckeditor5.js*", route => {
        if (failures++ === 0) return route.abort("failed");
        return route.continue();
      });
      assert.equal((await retryPage.goto(baseURL + "/user")).status(), 200);
      const fallback = retryPage.locator("#user-rich-editor .osw-editor-fallback");
      await fallback.waitFor({state:"visible"});
      const draft = "<p>Not yet saved: recovery test</p>";
      await fallback.fill(draft);
      // The retry control must stay accessible even at desktop widths; unlike
      // the mobile-only image URL import fallback it cannot be display:none.
      const retryButton = retryPage.getByRole("button", {name:"Retry visual editor", exact:true});
      await retryButton.waitFor({state:"visible", timeout:10000});
      assert.equal(await retryButton.isEnabled(), true, "visual editor recovery must be actionable");
      await retryButton.click();
      await retryPage.locator("#user-rich-editor .ck-editor__editable")
        .waitFor({state:"visible", timeout:60000});
      assert.equal(await retryPage.locator("#raw-html-editor").inputValue(), draft,
        "retry lost the raw HTML draft");
      assert.equal(await retryPage.evaluate(() =>
        document.getElementById("user-rich-editor").__openSigWeaveEditor.getData()), draft,
        "visual editor recovery lost the original HTML");
      assert.ok(failures >= 2, "failed CKEditor asset must be requested again");
    } finally { await retryContext.close(); }
    process.stdout.write("[lazy-tabs] cold, first, repeat, invalidation and editor checks passed\n");
  } finally { await context.close(); }
};
