const assert = require("node:assert/strict");

// Exercise the actual toolbar, including keyboard activation, on each host.
async function checkEditorModes(page, hostId, rawId, historical = false) {
  const host = page.locator("#" + hostId);
  const raw = page.locator("#" + rawId);
  const original = await raw.inputValue();
  const theme = host.getByRole("button", { name: /Editor theme/ });
  const toggle = host.getByRole("button", { name: historical ? "Raw HTML" : "Source", exact: true });
  const field = host.locator(".ck-source-editing-area textarea");
  const root = host.locator(".ck-editor[data-editor-theme]");
  const portal = await page.locator("html").getAttribute("data-theme");
  assert.equal(await root.getAttribute("data-editor-theme"), portal);
  await toggle.press("Enter");
  await field.waitFor();
  assert.equal(await field.inputValue(), original);
  assert.equal(await field.isEditable(), !historical);
  for (const [label, mode] of [["☀ Light", "light"], ["☾ Dark", "dark"], ["Follow portal", portal]]) {
    await theme.press("Enter");
    await host.getByText(label, { exact: true }).click();
    assert.equal(await root.getAttribute("data-editor-theme"), mode);
    assert.equal(await page.locator("html").getAttribute("data-theme"), portal);
    assert.equal(await field.inputValue(), original);
    assert.equal(await field.evaluate(el => getComputedStyle(el).backgroundColor),
      mode === "dark" ? "rgb(18, 18, 21)" : "rgb(255, 255, 255)");
  }
  if (!historical) {
    const draft = original + "<p>{{unknown_field}}</p><!--[if mso]><v:rect/><![endif]-->";
    await field.fill(draft);
    assert.equal(await raw.inputValue(), draft);
    assert.equal(await host.evaluate(el => el.__openSigWeaveEditor.getData()), draft);
    await field.fill(original);
  }
  await toggle.press("Enter");
  await field.waitFor({ state: "detached" });
  assert.equal(await raw.inputValue(), original);
  assert.equal(await host.evaluate(el => el.__openSigWeaveEditor.getData()), original);
}

// A disposable instance lets us test undo, source recovery and destructive
// version switches without touching the signed-in user's documents.
async function checkSourceFidelity(page) {
  const initial = "<p class='name'>A &amp; B</p>";
  const edited = "<p class='name'>{{ first_name }} &amp; B</p>";
  const outlook = '<!--[if mso]><v:rect/><![endif]--><p><img width="80" src="cid:logo"></p>';
  await page.evaluate(async html => {
    const host = document.createElement("section");
    host.id = "source-test";
    host.className = "osw-rich-editor";
    host.style.width = "340px";
    const target = document.createElement("div");
    host.append(target);
    document.body.append(host);
    host.changes = [];
    host.adapter = await window.OpenSigWeaveEditor.create(target, {
      initialData: html, onChange: value => host.changes.push(value)
    });
  }, initial);
  const host = page.locator("#source-test");
  const source = host.getByRole("button", { name: "Source", exact: true });
  const raw = host.getByRole("button", { name: "Raw HTML", exact: true });
  const field = host.locator(".ck-source-editing-area textarea");
  const data = () => host.evaluate(el => el.adapter.getData());
  try {
    await source.click();
    assert.equal(await field.inputValue(), initial);
    await source.click();
    assert.equal(await data(), initial);
    assert.deepEqual(await host.evaluate(el => el.changes), []);
    await source.click();
    await field.fill(edited);
    await source.click();
    assert.equal(await data(), edited);
    await host.locator(".ck-editor__editable").press("Control+z");
    assert.equal(await data(), initial);
    await host.locator(".ck-editor__editable").press("Control+y");
    assert.equal(await data(), edited);
    await source.click();
    await field.fill(outlook);
    await source.click();
    assert.equal(await data(), outlook);
    assert.equal(await host.locator(".ck-editor__editable").getAttribute("contenteditable"), "false");
    await raw.click();
    assert.equal(await field.inputValue(), outlook);
    await field.fill(outlook + "<p>Change</p>");
    await raw.click();
    assert.equal(await data(), outlook + "<p>Change</p>");
    await raw.click();
    await field.fill("<p>Safe again</p>");
    await raw.click();
    assert.equal(await data(), "<p>Safe again</p>");
    assert.equal(await host.locator(".ck-editor__editable").getAttribute("contenteditable"), "true");
    await source.click();
    await host.evaluate(el => el.adapter.setData("<p>Next version</p>"));
    assert.equal(await data(), "<p>Next version</p>");
    assert.equal(await field.count(), 0);
    assert.equal(await host.locator(".ck-editor__editable").getAttribute("contenteditable"), "true");
  } finally {
    await host.evaluate(async el => { await el.adapter.destroy(); el.remove(); });
  }
}

module.exports = { checkEditorModes, checkSourceFidelity };
