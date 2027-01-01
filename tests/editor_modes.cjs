const assert = require("node:assert/strict");

// Exercise the actual toolbar, including keyboard activation, on each host.
async function checkEditorModes(page, hostId, rawId, historical = false) {
  const host = page.locator("#" + hostId);
  const raw = page.locator("#" + rawId);
  const original = await raw.inputValue();
  const themeButton = host.locator(".ck-button.osw-editor-theme-cycle");
  const modeNames = { system: "Follow OSW theme", light: "Light mode", dark: "Dark mode" };
  const nextMode = { system: "light", light: "dark", dark: "system" };
  const iconForMode = { system: "contrast", light: "sun", dark: "moon" };
  const modeLabel = mode => `Theme: ${modeNames[mode]}. Activate for ${modeNames[nextMode[mode]]}.`;
  const toggle = host.getByRole("button", { name: historical ? "Raw HTML" : "Source", exact: true });
  const field = host.locator(".ck-source-editing-area textarea");
  const root = host.locator(".ck-editor[data-editor-theme]");
  const portal = await page.locator("html").getAttribute("data-theme");
  assert.equal(await themeButton.count(), 1, "each editor must have one theme cycle button");
  const toolbarLayout = await host.evaluate(el => {
    const toolbar = el.querySelector(".ck-toolbar__items");
    const source = [...(toolbar?.querySelectorAll(".ck-button") || [])]
      .find(button => button.querySelector(".ck-button__label")?.textContent.trim() === "Source");
    const spacer = toolbar?.querySelector(".ck-toolbar__spacer");
    const themeButton = toolbar?.querySelector(".ck-button.osw-editor-theme-cycle");
    return {
      sourceDivider: source?.previousElementSibling?.classList.contains("ck-toolbar__separator"),
      spacerBeforeTheme: !!spacer && !!themeButton
        && !!(spacer.compareDocumentPosition(themeButton) & Node.DOCUMENT_POSITION_FOLLOWING),
      themeLast: !!themeButton && themeButton === toolbar.lastElementChild
    };
  });
  assert.equal(toolbarLayout.sourceDivider, true, "SourceEditing must start after a standard toolbar divider");
  assert.equal(toolbarLayout.spacerBeforeTheme, true, "theme cycle must follow the flexible toolbar spacer");
  assert.equal(toolbarLayout.themeLast, true, "theme cycle must sit at the far-right end of the toolbar");
  await toggle.press("Enter");
  await field.waitFor();
  assert.equal(await field.inputValue(), original);
  assert.equal(await field.isEditable(), !historical);
  let mode = await page.evaluate(() => localStorage.getItem("opensigweave.signature-editor-theme.v1")) || "system";
  const inspectTheme = async expectedMode => {
    const label = modeLabel(expectedMode);
    assert.equal(await themeButton.innerText(), "", "theme cycle must render only its icon");
    assert.equal(await themeButton.getAttribute("aria-label"), label,
      "theme cycle must expose its current state and next state to screen readers");
    assert.equal(await themeButton.getAttribute("data-cke-tooltip-text"), null,
      "theme cycle must not show a CKEditor tooltip");
    assert.equal(await themeButton.getAttribute("title"), null,
      "theme cycle must not expose a native tooltip");
    assert.equal(await themeButton.evaluate((button, value) =>
      button.classList.contains("osw-editor-theme-cycle--" + value), expectedMode), true,
      "theme cycle must expose the current icon state");
    const iconStyle = await themeButton.evaluate(button => {
      const style = getComputedStyle(button, "::before");
      return { maskImage: style.maskImage || style.webkitMaskImage, width: style.width,
        height: style.height, color: style.backgroundColor };
    });
    assert.ok(iconStyle.maskImage.includes(iconForMode[expectedMode] + ".svg"),
      "theme cycle must use the matching locally hosted Tabler icon");
    assert.deepEqual([iconStyle.width, iconStyle.height], ["18px", "18px"]);
    assert.notEqual(iconStyle.color, "rgba(0, 0, 0, 0)");
    assert.equal(await themeButton.getAttribute("aria-pressed"), null,
      "a three-state control must not announce a binary pressed state");
    const effectiveTheme = expectedMode === "system" ? portal : expectedMode;
    assert.equal(await root.getAttribute("data-editor-theme"), effectiveTheme);
    assert.equal(await page.locator("html").getAttribute("data-theme"), portal);
    assert.equal(await field.inputValue(), original);
    assert.equal(await field.evaluate(el => getComputedStyle(el).backgroundColor),
      effectiveTheme === "dark" ? "rgb(18, 18, 21)" : "rgb(255, 255, 255)");
  };
  await inspectTheme(mode);
  for (let attempt = 0; mode !== "system" && attempt < 2; attempt++) {
    await themeButton.press("Enter");
    mode = nextMode[mode];
    assert.equal(await page.evaluate(() => localStorage.getItem("opensigweave.signature-editor-theme.v1")), mode,
      "each keyboard activation must persist immediately");
  }
  assert.equal(mode, "system", "theme cycle must return to the default before exercising the full cycle");
  await inspectTheme("system");
  for (const [activation, next] of [["Enter", "light"], ["Space", "dark"], ["click", "system"]]) {
    if (activation === "click") await themeButton.click();
    else await themeButton.press(activation);
    mode = next;
    assert.equal(await page.evaluate(() => localStorage.getItem("opensigweave.signature-editor-theme.v1")), mode,
      "editor theme cycle must persist immediately");
    await inspectTheme(mode);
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
    const attacks = [
      "<script>window.__oswCodeqlPwned = 'script'</script><p>Script probe</p>",
      '<img onerror="window.__oswCodeqlPwned = \'event\'">',
      "<svg onload=\"window.__oswCodeqlPwned='svg'\"><circle></circle></svg>",
      '<iframe srcdoc="&lt;script&gt;parent.__oswCodeqlPwned=\'srcdoc\'&lt;/script&gt;"></iframe>'
    ];
    for (const payload of attacks) {
      await host.evaluate((el, html) => el.adapter.setData(html), payload);
      assert.equal(await data(), payload);
      await host.locator(".ck-editor__editable[contenteditable=\"false\"]").waitFor({ timeout: 1500 }).catch(async () => {
        throw new Error("hostile markup was not locked: " + JSON.stringify({ payload, editable: await host.locator(".ck-editor__editable").getAttribute("contenteditable"), warning: await host.locator("[role=alert]").allTextContents() }));
      });
      await raw.click();
      assert.equal(await field.inputValue(), payload);
      await raw.click();
      assert.equal(await data(), payload);
    }
    assert.equal(await page.evaluate(() => window.__oswCodeqlPwned), undefined);
    assert.equal(await page.locator("#source-test").count(), 1,
      "parsed hostile markup must never be attached to the active document");
    const initialAttack = "<html><head><script>window.__oswCodeqlPwned='initial'</script></head><body><p>Initial probe</p></body></html>";
    await page.evaluate(async html => {
      const wrapper = document.createElement("section");
      wrapper.id = "source-initial-test";
      const target = document.createElement("div");
      wrapper.append(target);
      document.body.append(wrapper);
      wrapper.adapter = await window.OpenSigWeaveEditor.create(target, { initialData: html });
    }, initialAttack);
    const initialHost = page.locator("#source-initial-test");
    try {
      assert.equal(await initialHost.evaluate(el => el.adapter.getData()), initialAttack);
      assert.equal(await initialHost.locator(".ck-editor__editable").getAttribute("contenteditable"), "false");
      await initialHost.getByRole("button", { name: "Raw HTML", exact: true }).click();
      assert.equal(await initialHost.locator(".ck-source-editing-area textarea").inputValue(), initialAttack);
    } finally {
      await initialHost.evaluate(async el => { await el.adapter.destroy(); el.remove(); });
    }
    assert.equal(await page.evaluate(() => window.__oswCodeqlPwned), undefined);
    await raw.click();
    await host.evaluate(el => el.adapter.setData("<p>Next version</p>"));
    assert.equal(await data(), "<p>Next version</p>");
    assert.equal(await field.count(), 0);
    assert.equal(await host.locator(".ck-editor__editable").getAttribute("contenteditable"), "true");
  } finally {
    await host.evaluate(async el => { await el.adapter.destroy(); el.remove(); });
  }
}

module.exports = { checkEditorModes, checkSourceFidelity };
