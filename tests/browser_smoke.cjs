const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const fs = require("node:fs");
const { checkEditorModes, checkSourceFidelity } = require("./editor_modes.cjs");

const baseURL = "http://localhost:8085";
const email = process.env.BROWSER_TEST_EMAIL;
const password = process.env.BROWSER_TEST_PASSWORD;

async function main() {
  assert.ok(email, "BROWSER_TEST_EMAIL must be set");
  assert.ok(password, "BROWSER_TEST_PASSWORD must be set");
  assert.ok(process.env.BROWSER_TEST_NORMAL_USER_SESSION, "BROWSER_TEST_NORMAL_USER_SESSION must be set");
  assert.ok(process.env.BROWSER_TEST_RESTRICTED_USER_SESSION, "BROWSER_TEST_RESTRICTED_USER_SESSION must be set");

  const browser = await chromium.launch({
    headless: true,
    args: ["--no-sandbox"],
  });
  let page = await browser.newPage();
  // Bound browser operations so CI reports the stalled action before its outer timeout.
  page.setDefaultTimeout(15000);
  page.setDefaultNavigationTimeout(30000);
  page.on("pageerror", error => process.stderr.write("[browser-smoke] pageerror: " + error.message + "\\n"));
  page.on("console", message => {
    if (message.type() === "error" || message.type() === "warning")
      process.stderr.write("[browser-smoke] console " + message.type() + ": " + message.text() + "\\n");
  });
  page.on("requestfailed", request => {
    const failure = request.failure();
    // Navigation intentionally aborts in-flight Alpine refresh requests.
    // Keep genuine network failures in CI logs without reporting these as faults.
    if (failure && failure.errorText === "net::ERR_ABORTED") return;
    process.stderr.write("[browser-smoke] request failed: " + request.method() + " " + request.url()
      + (failure ? " (" + failure.errorText + ")" : "") + "\n");
  });
  const checkpoint = name => process.stdout.write("[browser-smoke] " + name + "\n");
  async function assertAttribution(label) {
    const footer = page.locator("footer.osw-site-footer");
    assert.equal(await footer.count(), 1, label + " must have one attribution footer");
    const link = footer.getByRole("link", { name: "Powered by OpenSigWeave" });
    assert.equal(await link.getAttribute("href"), "https://github.com/VeiglbergTech/OpenSigWeave");
    const metrics = await footer.evaluate(element => ({
      position: getComputedStyle(element).position,
      height: element.getBoundingClientRect().height,
      width: element.getBoundingClientRect().width,
      viewport: window.innerWidth,
      documentWidth: document.documentElement.scrollWidth
    }));
    assert.notEqual(metrics.position, "fixed", label + " footer cannot overlap content");
    assert.notEqual(metrics.position, "sticky", label + " footer cannot obscure content");
    assert.ok(metrics.height > 0 && metrics.width > 0, label + " footer must occupy flow space");
    assert.ok(metrics.documentWidth <= metrics.viewport + 2, label + " cannot force horizontal page scrolling");
  }
  // Assert computed surface hierarchy rather than duplicating CSS tokens in a test.
  // Screenshots are uploaded for review; these assertions protect contrast and theme structure.
  async function assertThemePalette(label) {
    // The legacy .transition utilities animate colors for ~150ms after
    // switching themes. Verify settled colors, not intermediate frames.
    await page.waitForTimeout(300);
    const state = await page.evaluate(() => {
      const root = document.documentElement;
      const tokens = getComputedStyle(root);
      const style = selector => {
        const element = [...document.querySelectorAll(selector)].find(node => node.getClientRects().length > 0);
        if (!element) return null;
        const s = getComputedStyle(element);
        return { background: s.backgroundColor, color: s.color, border: s.borderTopColor };
      };
      const rgb = value => (value.match(/[\d.]+/g) || []).slice(0, 3).map(Number);
      const luminance = value => rgb(value).reduce((total, channel, index) => {
        const value = channel / 255;
        const linear = value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4;
        return total + linear * [.2126, .7152, .0722][index];
      }, 0);
      const contrast = (foreground, background) => {
        const a = luminance(foreground), b = luminance(background);
        return (Math.max(a, b) + .05) / (Math.min(a, b) + .05);
      };
      return {
        mode: root.dataset.theme,
        hasDarkClass: root.classList.contains("dark"),
        body: style("body"),
        navigation: style("nav"),
        card: style(".bg-gray-800.rounded-lg, .bg-gray-800.rounded-xl"),
        field: style("input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=file]):not([type=color]), select, textarea"),
        primary: style("button.bg-blue-600"),
        tableHead: style(".osw-table-scroll thead"),
        editor: style("#user-rich-editor .ck-editor__editable"),
        toolbar: style("#user-rich-editor .ck-toolbar"),
        panelToken: tokens.getPropertyValue("--osw-panel").trim(),
        modeScheme: tokens.colorScheme,
        bodyRatio: contrast(getComputedStyle(document.body).color, getComputedStyle(document.body).backgroundColor),
        fieldRatio: (() => {
          const field = [...document.querySelectorAll("input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=file]):not([type=color]), select, textarea")]
            .find(node => node.getClientRects().length && getComputedStyle(node).visibility === "visible"
              && Number(getComputedStyle(node).opacity) > .5);
          return field ? contrast(getComputedStyle(field).color, getComputedStyle(field).backgroundColor) : null;
        })(),
        primaryRatio: (() => {
          const button = [...document.querySelectorAll("button.bg-blue-600")].find(node =>
            node.getClientRects().length && !node.disabled);
          return button ? contrast(getComputedStyle(button).color, getComputedStyle(button).backgroundColor) : null;
        })(),
      };
    });
    assert.equal(state.hasDarkClass, state.mode === "dark", label + " dark class must match appearance");
    assert.ok(state.bodyRatio >= 4.5, label + " body contrast: " + JSON.stringify(state));
    if (state.fieldRatio !== null) assert.ok(state.fieldRatio >= 4.5, label + " input contrast: " + JSON.stringify(state));
    if (state.primaryRatio !== null) assert.ok(state.primaryRatio >= 4.5, label + " primary button contrast: " + JSON.stringify(state));
    if (state.navigation) assert.notEqual(state.body.background, state.navigation.background,
      label + " navigation must be distinct from canvas");
    if (state.card) assert.notEqual(state.card.background, state.body.background, label + " cards must be distinct from canvas");
    if (state.mode === "light") {
      assert.match(state.modeScheme, /light/, label + " should use light native controls");
      assert.equal(state.body.background, "rgb(242, 245, 249)", label + " must use the light canvas token");
      if (state.navigation) assert.equal(state.navigation.background, "rgb(255, 255, 255)",
        label + " navigation is a light surface");
      if (state.tableHead) assert.notEqual(state.tableHead.background, state.card?.background || state.body.background,
        label + " table header should be distinguished from the card");
    }
    return state;
  }
  async function captureTheme(name) {
    fs.mkdirSync("test-artifacts/themes", { recursive: true });
    await page.screenshot({ path: "test-artifacts/themes/" + name + ".png", fullPage: false });
  }

  async function assertFloatingDialog(dialog, label) {
    await dialog.waitFor({ state: "visible" });
    const layout = await dialog.evaluate(element => {
      const rect = element.getBoundingClientRect();
      return {
        position: window.getComputedStyle(element.closest(".osw-modal-root")).position,
        width: rect.width,
        height: rect.height,
        left: rect.left,
        right: rect.right,
        top: rect.top,
        bottom: rect.bottom,
        viewportWidth: window.innerWidth,
        viewportHeight: window.innerHeight,
      };
    });
    assert.equal(layout.position, "fixed", label + " must be hosted in the same fixed overlay as Domain Management");
    assert.ok(layout.width > 0 && layout.height > 0, label + " must have visible dimensions");
    assert.ok(layout.left >= -1 && layout.right <= layout.viewportWidth + 1,
      label + " must fit horizontally inside the viewport: " + JSON.stringify(layout));
    assert.ok(layout.top >= -1 && layout.bottom <= layout.viewportHeight + 1,
      label + " must fit vertically inside the viewport: " + JSON.stringify(layout));
  }


  async function assertAdminSectionLayout(section, label) {
    await assertAttribution(label);
    await section.waitFor({ state: "visible" });
    const badButtons = await section.evaluate(root => {
      const rect = root.getBoundingClientRect();
      return [...root.querySelectorAll("button")]
        .filter(button => button.getClientRects().length && !button.closest(".osw-modal-root")
          && !button.closest(".osw-table-scroll"))
        .filter(button => {
          const box = button.getBoundingClientRect();
          return box.left < rect.left - 2 || box.right > rect.right + 2
            || button.scrollWidth > button.clientWidth + 3
            || button.scrollHeight > button.clientHeight + 3;
        }).map(button => button.textContent.trim().slice(0, 80));
    });
    assert.deepEqual(badButtons, [], label + " action labels must fit their buttons");
    // All list tables must render exactly like the Domain Management reference,
    // regardless of the old text-xs/text-sm and px-* utility classes in markup.
    const parity = await section.evaluate(root => {
      const domain = document.querySelector('[x-data="domainManager"] .osw-table-scroll > table');
      const style = table => {
        const thead = table.querySelector("thead th");
        const td = table.querySelector("tbody td");
        const prop = node => {
          // A newly configured provisioning table may have no body rows yet.
          // Preserve header/table comparisons without dereferencing a missing
          // sample cell; populated tables must still match every cell metric.
          if (!node) return null;
          const s = getComputedStyle(node);
          return [s.fontFamily, s.fontSize, s.fontWeight, s.lineHeight,
            s.textTransform, s.letterSpacing, s.paddingTop, s.paddingLeft];
        };
        return { table: prop(table), head: prop(thead), cell: prop(td) };
      };
      return {
        reference: style(domain),
        tables: [...root.querySelectorAll(".osw-table-scroll > table")].map(table => ({
          className: table.className, data: style(table)
        })),
      };
    });
    for (const candidate of parity.tables) {
      assert.ok(candidate.className.includes("osw-data-table"), label + " table requires shared style class");
      // In compact cards padding is intentionally smaller to fit the phone:
      // table typography still matches Domains, while table-cell paddings only
      // need to be identical when both render as conventional tables.
      const fontMetrics = data => ({
        table: data.table.slice(0, 6),
        head: data.head?.slice(0, 6) ?? null,
        cell: data.cell?.slice(0, 6) ?? null,
      });
      const candidateMetrics = fontMetrics(candidate.data);
      const referenceMetrics = fontMetrics(parity.reference);
      assert.deepEqual(candidateMetrics.table, referenceMetrics.table,
        label + " table typography must match Domain Management: " + JSON.stringify(candidate));
      assert.deepEqual(candidateMetrics.head, referenceMetrics.head,
        label + " header typography must match Domain Management: " + JSON.stringify(candidate));
      if (candidateMetrics.cell) {
        assert.deepEqual(candidateMetrics.cell, referenceMetrics.cell,
          label + " cell typography must match Domain Management: " + JSON.stringify(candidate));
      }
    }
    const tables = section.locator(".osw-table-scroll");
    for (let i = 0; i < await tables.count(); i++) {
      const layout = await tables.nth(i).evaluate(container => {
        const table = container.querySelector("table");
        const outside = container.getBoundingClientRect();
        const cells = [...container.querySelectorAll("tbody td")]
          .filter(cell => cell.getClientRects().length && getComputedStyle(cell).visibility !== "hidden");
        const offscreen = cells.filter(cell => {
          const rect = cell.getBoundingClientRect();
          return rect.left < outside.left - 2 || rect.right > outside.right + 2;
        }).map(cell => (cell.dataset.label || cell.textContent).trim().slice(0, 55));
        const clippedControls = cells.flatMap(cell => [...cell.querySelectorAll("button, a[href], input, select")])
          .filter(control => control.getClientRects().length > 0)
          .filter(control => {
            const rect = control.getBoundingClientRect();
            return rect.left < outside.left - 2 || rect.right > outside.right + 2;
          }).map(control => (control.getAttribute("aria-label") || control.textContent || control.tagName).trim().slice(0, 55));
        return {
          containerWidth: container.clientWidth,
          scrollWidth: container.scrollWidth,
          tableWidth: table?.getBoundingClientRect().width,
          overflowX: getComputedStyle(container).overflowX,
          offscreen,
          clippedControls,
        };
      });
      assert.ok(layout.scrollWidth <= layout.containerWidth + 2,
        label + " table must never require horizontal scrolling: " + JSON.stringify(layout));
      assert.ok(layout.tableWidth <= layout.containerWidth + 2,
        label + " table must fit the viewport: " + JSON.stringify(layout));
      assert.deepEqual(layout.offscreen, [],
        label + " all table cells must remain visible: " + JSON.stringify(layout));
      assert.deepEqual(layout.clippedControls, [],
        label + " table actions and form controls must remain reachable without horizontal scrolling: " + JSON.stringify(layout));
    }
  }

  async function assertCompactBrandingPreviews(panel, label) {
    const previews = await panel.evaluate(root => ["Brand logo preview", "Dark mode logo preview"].map(alt => {
      const image = root.querySelector('img[alt="' + alt + '"]');
      const container = image.parentElement;
      const img = image.getBoundingClientRect();
      const frame = container.getBoundingClientRect();
      return { alt, imageWidth: img.width, imageHeight: img.height, frameWidth: frame.width,
        frameHeight: frame.height, left: img.left, right: img.right,
        frameLeft: frame.left, frameRight: frame.right,
        naturalWidth: image.naturalWidth, naturalHeight: image.naturalHeight };
    }));
    assert.ok(Math.abs(previews[0].frameHeight - previews[1].frameHeight) <= 1,
      label + " preview containers must have equal heights");
    for (const item of previews) {
      assert.ok(item.frameHeight >= 70 && item.frameHeight <= 90,
        label + " frame must be compact: " + JSON.stringify(item));
      assert.ok(item.imageWidth <= Math.min(item.frameWidth, 208) + 2 && item.imageHeight <= 62,
        label + " preview logo must fit the intended size: " + JSON.stringify(item));
      assert.ok(item.left >= item.frameLeft - 2 && item.right <= item.frameRight + 2,
        label + " logo must stay inside preview: " + JSON.stringify(item));
      if (item.naturalWidth && item.naturalHeight && item.imageHeight) {
        assert.ok(Math.abs(item.imageWidth / item.imageHeight
          - item.naturalWidth / item.naturalHeight) < .05,
          label + " logo must retain intrinsic aspect ratio: " + JSON.stringify(item));
      }
    }
  }

  const artifactsDir = "test-artifacts/dialogs";
  async function assertModalLayout(testPage, dialog, label, capture = false) {
    await dialog.waitFor({ state: "visible" });
    await testPage.waitForFunction(() => document.body.classList.contains("osw-overlay-open"));
    const metrics = await dialog.evaluate(shell => {
      const rect = node => {
        const r = node.getBoundingClientRect();
        return { left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height };
      };
      const header = shell.querySelector(":scope > .osw-modal-header");
      const body = shell.querySelector(":scope > .osw-modal-body");
      const footers = [...shell.querySelectorAll(":scope > .osw-modal-footer")];
      const footer = footers.find(el => el.getClientRects().length > 0);
      const root = shell.closest(".osw-modal-root");
      const reference = document.querySelector('[x-data="addDomainModal"] .osw-modal-shell');
      const design = dialog => {
        const style = node => {
          const css = getComputedStyle(node);
          return { padding: css.padding, background: css.backgroundColor,
            borderTop: css.borderTopColor, borderBottom: css.borderBottomColor,
            radius: css.borderRadius, overflowY: css.overflowY };
        };
        return { shell: style(dialog), header: style(dialog.querySelector(":scope > .osw-modal-header")),
          body: style(dialog.querySelector(":scope > .osw-modal-body")),
          footer: style(dialog.querySelector(":scope > .osw-modal-footer")) };
      };
      const inputs = [...shell.querySelectorAll("input, select, textarea")]
        .filter(el => el.getClientRects().length > 0);
      return {
        viewport: [window.innerWidth, window.innerHeight],
        rootPosition: root && getComputedStyle(root).position,
        design: design(shell), referenceDesign: design(reference),
        shell: rect(shell),
        header: header && rect(header),
        body: body && rect(body),
        footer: footer && rect(footer),
        badInputs: inputs.filter(el => {
          const r = el.getBoundingClientRect(), parent = body.getBoundingClientRect();
          return r.left < parent.left - 2 || r.right > parent.right + 2;
        }).map(el => el.outerHTML.slice(0, 160)),
        badButtons: [...shell.querySelectorAll(":scope > .osw-modal-footer button")]
          .filter(el => el.getClientRects().length > 0)
          .filter(el => {
            const r = el.getBoundingClientRect();
            return r.left < -2 || r.right > innerWidth + 2 || r.top < -2 || r.bottom > innerHeight + 2
              || el.scrollWidth > el.clientWidth + 3 || el.scrollHeight > el.clientHeight + 3;
          }).map(el => el.textContent.trim()),
        backdropCount: document.querySelectorAll("#osw-modal-backdrop").length,
        backdropVisible: document.querySelector("#osw-modal-backdrop").getClientRects().length > 0,
        bodyScrollHeight: body && body.scrollHeight,
        bodyClientHeight: body && body.clientHeight,
      };
    });
    assert.equal(metrics.rootPosition, "fixed", label + " must use the domain modal fixed root");
    assert.deepEqual(metrics.design, metrics.referenceDesign,
      label + " must use the same shell/header/body/footer styling as the Add Domain reference");
    assert.deepEqual(metrics.badButtons, [], label + " actions must remain visible in the viewport");
    assert.equal(metrics.backdropCount, 1, label + " must use one backdrop");
    assert.equal(metrics.backdropVisible, true, label + " backdrop must be visible");
    assert.ok(metrics.header && metrics.body && metrics.footer, label + " requires header/body/footer: " + JSON.stringify(metrics));
    assert.ok(metrics.shell.left >= -1 && metrics.shell.right <= metrics.viewport[0] + 1 &&
      metrics.shell.top >= -1 && metrics.shell.bottom <= metrics.viewport[1] + 1,
      label + " must fit the viewport: " + JSON.stringify(metrics));
    assert.deepEqual(metrics.badInputs, [], label + " fields must fit within the modal body");
    assert.ok(Math.abs((metrics.shell.left + metrics.shell.right) / 2 - metrics.viewport[0] / 2) <= 2,
      label + " must be centered horizontally like the reference");
    assert.ok(metrics.footer.bottom <= metrics.shell.bottom + 1, label + " footer must fit");
    if (metrics.bodyScrollHeight > metrics.bodyClientHeight + 5) {
      const before = metrics.footer.top;
      await dialog.locator(":scope > .osw-modal-body").evaluate(el => { el.scrollTop = el.scrollHeight; });
      const after = await dialog.locator(":scope > .osw-modal-footer:visible").first()
        .evaluate(el => el.getBoundingClientRect().top);
      assert.ok(Math.abs(before - after) <= 2, label + " footer must stay fixed during body scroll");
    }
    if (capture) {
      fs.mkdirSync(artifactsDir, { recursive: true });
      await testPage.screenshot({ path: artifactsDir + "/" + label + ".png", fullPage: false });
    }
  }

  async function dismissAndDiscard(dialog) {
    await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
    const confirmation = page.locator('[x-data="confirmModal"]');
    if (await confirmation.isVisible()) {
      await confirmation.getByRole("button", { name: "Confirm", exact: true }).click();
    }
    await dialog.waitFor({ state: "hidden" });
  }

  await page.addInitScript(() => {
    window.__cspViolations = [];
    window.__oswPortalSockets = [];
    const NativeWebSocket = window.WebSocket;
    window.WebSocket = new Proxy(NativeWebSocket, {
      construct(target, args) {
        const instance = Reflect.construct(target, args);
        if (String(args[0]).endsWith("/ws/portal")) window.__oswPortalSockets.push(instance);
        return instance;
      },
    });
    window.addEventListener("securitypolicyviolation", event => {
      window.__cspViolations.push({
        directive: event.violatedDirective,
        blockedURI: event.blockedURI,
        sourceFile: event.sourceFile,
        lineNumber: event.lineNumber,
        disposition: event.disposition,
        targetTag: event.target && event.target.tagName,
        targetClass: event.target && event.target.className,
        inlineStyle: event.target && event.target.getAttribute && event.target.getAttribute("style"),
      });
    });
  });
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push({ message: error.message, stack: error.stack }));
  const liveFrames = [];
  let statusHttpReads = 0;
  page.on("request", request => {
    if (request.method() === "GET" && request.url().includes("/api/admin/system-status")) statusHttpReads++;
  });
  page.on("websocket", socket => {
    if (!socket.url().endsWith("/ws/portal")) return;
    socket.on("framereceived", frame => {
      try { liveFrames.push(JSON.parse(frame.payload)); } catch (_error) {}
    });
  });

  try {
    checkpoint("login: open");
    const loginResponse = await page.goto(baseURL + "/login");
    assert.equal(loginResponse.status(), 200, "login page must load");
    await assertAttribution("login");
    await page.locator("#theme-toggle").click();
    await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
    await assertThemePalette("login light");
    await captureTheme("login-light");
    await page.locator("#theme-toggle").click();
    await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
    await captureTheme("login-dark");
    await page.getByLabel("Email address").fill(email);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.waitForURL(url => url.origin === new URL(baseURL).origin && url.pathname === "/admin/system");
    await page.locator("#logout-button").waitFor();
    await assertAttribution("administrator");
    await page.getByRole("button", { name: "Admin", exact: true }).waitFor();
    assert.equal(await page.getByRole("button", { name: "My Signature", exact: true }).count(), 0,
      "the local recovery administrator does not receive personal User permissions");
    assert.equal((await page.request.get(baseURL + "/api/my-signature")).status(), 403,
      "the administrator role must not implicitly grant personal signature access");

    checkpoint("login: complete");
    // Separate authenticated contexts exercise slow/expired sessions without
    // invalidating the administrator session used by the remaining UI tests.
    await require("./navigation_session_smoke.cjs")({
      browser, baseURL, adminCookies: await page.context().cookies(baseURL),
      normalSession: process.env.BROWSER_TEST_NORMAL_USER_SESSION,
      restrictedSession: process.env.BROWSER_TEST_RESTRICTED_USER_SESSION
    });
    await require("./lazy_tab_loading_smoke.cjs")({
      browser, baseURL, adminCookies: await page.context().cookies(baseURL),
      normalUserSession: process.env.BROWSER_TEST_NORMAL_USER_SESSION
    });
    // The local administrator has no User role. Run personal-editor coverage
    // in a separate explicitly mapped, signed OIDC User browser context.
    const administratorPage = page;
    const personalContext = await browser.newContext();
    await personalContext.addCookies([{
      name: "opensigweave-session",
      value: process.env.BROWSER_TEST_NORMAL_USER_SESSION,
      domain: "localhost", path: "/", httpOnly: true, secure: false, sameSite: "Lax",
    }]);
    page = await personalContext.newPage();
    await page.goto(baseURL + "/user");
    await page.getByRole("heading", { name: "Personal Signature Override" }).waitFor({ state: "visible" });
    await assertAttribution("personal");
    // Exercise the self-hosted CKEditor 5 surface and verify synchronization to the source textarea.
    const personalEditor = page.locator("#user-rich-editor .ck-editor__editable");
    await personalEditor.waitFor({ state: "visible" });
    // Normal tables are supported by CKEditor; only Outlook-specific markup
    // should trigger the conservative source-only protection.
    const visualLocks = await page.evaluate(() => {
      const raw = document.getElementById("raw-html-editor");
      const lock = document.getElementById("user-rich-editor-lock");
      const original = raw.value;
      const load = html => {
        raw.value = html;
        raw.dispatchEvent(new Event("input", { bubbles: true }));
        return !lock.classList.contains("hidden");
      };
      try {
        return {
          tableLocked: load('<table><tbody><tr><td>Supported table</td></tr></tbody></table>'),
          outlookLocked: load('<!-- [if mso]><v:shape></v:shape><![endif]-->')
        };
      } finally {
        load(original);
      }
    });
    assert.deepEqual(visualLocks, { tableLocked: false, outlookLocked: true },
      "standard tables must remain editable without weakening Outlook source protection");
    // Appearance is stored in this browser, not with any signature.
    checkpoint("appearance: light/dark and CKEditor dropdown contrast");
    const themeToggle = page.locator("#theme-toggle");
    assert.equal(await themeToggle.textContent().then(text => text.trim()), "");
    assert.equal(await themeToggle.getAttribute("title"), "Switch to light mode");
    assert.equal(await themeToggle.locator('[data-theme-icon="light"]').isVisible(), true);
    assert.equal(await themeToggle.locator('[data-theme-icon="dark"]').isVisible(), false);
    await themeToggle.press("Enter");
    await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
    assert.equal(await themeToggle.getAttribute("aria-label"), "Switch to dark mode");
    assert.equal(await themeToggle.getAttribute("title"), "Switch to dark mode");
    assert.equal(await themeToggle.locator('[data-theme-icon="dark"]').isVisible(), true);
    assert.equal(await themeToggle.locator('[data-theme-icon="light"]').isVisible(), false);
    assert.equal(await page.evaluate(() => localStorage.getItem("opensigweave.theme.v1")), "light");
    await assertThemePalette("personal light");
    await captureTheme("personal-light");
    const lightContrast = await page.evaluate(() => {
      const channels = value => (value.match(/[\d.]+/g) || []).slice(0, 3).map(Number);
      const lum = value => channels(value).reduce((sum, v, i) => {
        const s = v / 255, linear = s <= .04045 ? s / 12.92 : ((s + .055) / 1.055) ** 2.4;
        return sum + linear * [.2126, .7152, .0722][i];
      }, 0);
      const ratio = (a, b) => (Math.max(lum(a), lum(b)) + .05) / (Math.min(lum(a), lum(b)) + .05);
      return ratio(getComputedStyle(document.body).color, getComputedStyle(document.body).backgroundColor);
    });
    assert.ok(lightContrast >= 4.5, "light theme body text must meet WCAG AA contrast");
    const personalFontFamily = page.locator("#user-rich-editor .osw-signature-family-input input");
    assert.equal(await personalFontFamily.getAttribute("placeholder"), "Font",
      "shared CKEditor font control must use the concise visible Font label");
    const personalFontSize = page.locator("#user-rich-editor .osw-signature-size-input input");
    try {
      await personalFontFamily.waitFor({ state: "visible" });
    } catch (error) {
      const diagnostics = await page.evaluate(() => ({
        CKEDITOR: !!window.CKEDITOR,
        editorApi: !!window.OpenSigWeaveEditor,
        editorHost: document.querySelector("#user-rich-editor")?.outerHTML.slice(0, 6500),
        headings: [...document.querySelectorAll("#user-rich-editor .ck-toolbar button")].map(x => x.getAttribute("aria-label")),
        fallback: document.querySelector("#user-rich-editor .osw-editor-fallback-warning")?.textContent
      }));
      process.stderr.write("[browser-smoke] font widget diagnostics " + JSON.stringify(diagnostics) + "\\n");
      throw error;
    }
    await personalFontSize.waitFor({ state: "visible" });
    const personalFontList = page.locator("#" + await personalFontFamily.getAttribute("aria-controls"));
    assert.equal(await page.locator("#user-rich-editor .osw-ckeditor-font-input .ck-label").count(), 0,
      "font fields must not add a floating label over the placeholder");
    assert.equal(await personalFontFamily.getAttribute("aria-label"), "Font family");
    assert.equal(await personalFontSize.getAttribute("aria-label"), "Font size (pt)");
    // Plain input styling prevents CKEditor's labeled-field decoration from
    // painting a second placeholder or a light strip above our own field.
    for (const field of [personalFontFamily, personalFontSize]) {
      assert.equal(await field.evaluate(node => node.classList.contains("ck-input") || node.classList.contains("ck-input-text")), false,
        "custom font fields must not inherit CKEditor native input decoration");
      assert.equal(await field.evaluate(node => getComputedStyle(node, "::before").content), "none",
        "custom font fields must have no decorative pseudo-label");
    }
    const originalPersonalFont = await personalFontFamily.inputValue();
    await personalFontFamily.click();
    await personalFontList.waitFor({ state: "visible" });
    const fontScroll = await personalFontList.evaluate(element => ({
      height: element.clientHeight, content: element.scrollHeight,
      overflow: getComputedStyle(element).overflowY,
    }));
    assert.ok(fontScroll.content > fontScroll.height && fontScroll.overflow === "auto",
      "font family popup must be scrollable: " + JSON.stringify(fontScroll));
    await personalFontList.evaluate(element => { element.scrollTop = element.scrollHeight; });
    assert.ok(await personalFontList.evaluate(element => element.scrollTop) > 0,
      "font list must support scrolling independently of the search input");
    assert.equal(await personalFontFamily.getAttribute("aria-expanded"), "true",
      "scrolling the font choices must not dismiss the searchable dropdown");
    await personalFontFamily.fill("geo");
    assert.deepEqual(await personalFontList.locator('[role="option"]').allTextContents(), ["Georgia"],
      "typing must filter font family choices");
    await personalFontFamily.press("ArrowDown");
    assert.ok(await personalFontFamily.getAttribute("aria-activedescendant"),
      "ArrowDown must set an accessible active option");
    await personalFontFamily.press("Escape");
    assert.equal(await personalFontList.isVisible(), false);
    assert.equal(await personalFontFamily.inputValue(), originalPersonalFont,
      "Escape must restore the current formatting rather than committing a search");
    assert.equal(await page.locator("#user-rich-editor .osw-editor-font-toolbar").count(), 0,
      "font controls must not render above CKEditor");
    assert.equal(await personalFontList.locator('[role="option"]').filter({ hasText: "Georgia" }).count(), 1,
      "Font family input must expose its predefined listbox choices");
    const menuContrast = await personalFontFamily.evaluate(button => {
      const channels = value => (value.match(/[\d.]+/g) || []).slice(0, 3).map(Number);
      const lum = value => channels(value).reduce((sum, v, i) => {
        const s = v / 255, linear = s <= .04045 ? s / 12.92 : ((s + .055) / 1.055) ** 2.4;
        return sum + linear * [.2126, .7152, .0722][i];
      }, 0);
      const ratio = (a, b) => (Math.max(lum(a), lum(b)) + .05) / (Math.min(lum(a), lum(b)) + .05);
      return ratio(getComputedStyle(button).color, getComputedStyle(button).backgroundColor);
    });
    assert.ok(menuContrast >= 4.5, "CKEditor font controls must meet WCAG AA contrast");
    assert.equal(await personalEditor.evaluate(el => getComputedStyle(el).backgroundColor),
      "rgb(255, 255, 255)", "email composition canvas stays white in light mode");
    await page.reload();
    await personalEditor.waitFor({ state: "visible" });
    assert.equal(await page.locator("#theme-toggle").getAttribute("aria-pressed"), "true",
      "appearance must be retained across reloads");
    await page.locator("#theme-toggle").click();
    await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
    await assertThemePalette("personal dark");
    await captureTheme("personal-dark");

    await checkEditorModes(page, "user-rich-editor", "raw-html-editor");
    const personalHtmlImport = page.locator('input[data-osw-html-import-input="personal"]');
    assert.equal(await personalHtmlImport.getAttribute("accept"), ".html,.htm,text/html");
    await personalHtmlImport.setInputFiles({
      name: "personal-signature.htm", mimeType: "text/html", buffer: Buffer.from("<p>Personal file import</p>")
    });
    await page.waitForFunction(() => document.querySelector("#raw-html-editor")?.value === "<p>Personal file import</p>");
    await personalEditor.fill("CSP editor smoke");
    await personalEditor.press("Control+A");
    // Use CKEditor's keyboard shortcut instead of a localized toolbar label.
    // Toolbar aria-labels may differ across CKEditor builds and translations.
    await personalEditor.press("Control+B");
    await personalEditor.press("B");
    await page.waitForFunction(() =>
      document.querySelector("#raw-html-editor").value.includes("<strong>B</strong>")
    );
    assert.match(await personalEditor.innerHTML(), /<strong>B<\/strong>/,
      "CKEditor formatting must remain functional with the current report-only CSP");

    // Verify that the rich editor round-trips common email-signature markup
    // independently of the personal editor's current contents.
    const richMarkupRoundTrip = await page.evaluate(async () => {
      const host = document.createElement("div");
      document.body.appendChild(host);
      let instance;
      try {
        instance = await window.OpenSigWeaveEditor.create(host, {
          initialData:
            '<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">' +
            '<tbody><tr><td valign="top" style="padding:8px;">' +
            '<center><font face="Arial" color="#333333" size="2">' +
            '<small>Small</small> <sub>subscript</sub> <sup>superscript</sup> ' +
            '<code>code</code><pre>preformatted</pre>' +
            '</font></center></td></tr></tbody></table>'
        });
        const peer = document.querySelector("#user-rich-editor .ck-editor");
        const own = [...document.querySelectorAll(".ck-editor")].find(candidate => candidate !== peer);
        const themeCycle = own?.querySelector(".ck-button.osw-editor-theme-cycle");
        if (!peer || !own || !themeCycle) throw new Error("Both shared editor surfaces must mount their theme control.");
        themeCycle.click();
        return {
          html: instance.getData(),
          peerTheme: peer?.dataset.editorTheme,
          ownTheme: own.dataset.editorTheme,
          storedTheme: localStorage.getItem("opensigweave.signature-editor-theme.v1")
        };
      } finally {
        if (instance) await instance.destroy();
        host.remove();
      }
    });
    for (const markup of ["<table", "<tbody", "<td", "<center", "<small", "<sub", "<sup", "<code", "<pre"]) {
      assert.ok(richMarkupRoundTrip.html.includes(markup),
        "rich editor must retain supported email markup: " + markup + "; output=" + richMarkupRoundTrip.html);
    }
    assert.ok(/<font\b|font-family\s*:/.test(richMarkupRoundTrip.html),
      "legacy font face must survive as a font tag or equivalent inline style");
    assert.match(richMarkupRoundTrip.html, /width="600"/,
      "rich editor must retain supported table dimensions");
    assert.match(richMarkupRoundTrip.html, /valign="top"/,
      "rich editor must retain supported table-cell alignment");
    assert.equal(richMarkupRoundTrip.peerTheme, "light",
      "editor theme choices must synchronize across all mounted editor surfaces");
    assert.equal(richMarkupRoundTrip.ownTheme, "light");
    assert.equal(richMarkupRoundTrip.storedTheme, "light");

    // Opening or reloading raw HTML must not emit changes or discard VML/comments.
    const editorSourceProbe = await page.evaluate(async () => {
      const host = document.createElement("div");
      document.body.appendChild(host);
      const initial = '<p style="font-size:17px">Source</p><!--[if mso]><v:roundrect>VML</v:roundrect><![endif]-->';
      const replacement = '<table role="presentation"><tr><td>Layout</td></tr></table><!--preserve-comment-->';
      let changes = 0;
      let instance;
      try {
        instance = await window.OpenSigWeaveEditor.create(host, {
          initialData: initial, onChange: () => { changes++; }
        });
        const untouched = instance.getData() === initial;
        instance.setData(replacement);
        const reset = instance.getData() === replacement;
        const silentLoad = changes === 0;
        instance.insertText("changed");
        return {
          untouched, reset, silentLoad,
          edited: changes > 0 && instance.getData() !== replacement
            && instance.getData().includes("changed")
        };
      } finally {
        if (instance) await instance.destroy();
        host.remove();
      }
    });
    assert.deepEqual(editorSourceProbe, {
      untouched: true, reset: true, silentLoad: true, edited: true
    }, "source-preserving adapter must distinguish reloads from real CKEditor edits");

    await checkSourceFidelity(page);
    checkpoint("personal editor: complete");
    const personal = await page.request.get(baseURL + "/api/my-signature", { timeout: 15000 });
    assert.equal(personal.status(), 200, "mapped User role can load personal signature");
    await personalContext.close();
    page = administratorPage;

    await page.getByRole("button", { name: "Admin", exact: true }).click();
    await page.getByRole("button", { name: "Identity Providers", exact: true }).click();
    assert.equal(await page.locator('div[x-show="tab === \'admin\'"] > div').first().locator('button').first().textContent(), "System",
      "System must be the first administrator navigation item");
    await page.getByRole("heading", { name: "Identity Providers" }).waitFor({ state: "visible" });
    assert.equal(new URL(page.url()).pathname, "/admin/identity-providers",
      "administrator navigation must use a deep-linkable path");
    await page.reload();
    await page.getByRole("heading", { name: "Identity Providers" }).waitFor({ state: "visible" });
    await page.getByRole("button", { name: "Domains", exact: true }).click();
    await page.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    await page.reload();
    await page.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    assert.equal(new URL(page.url()).pathname, "/admin/domains", "admin path must survive reload");
    assert.equal(await page.getByRole("button", { name: "My Signature", exact: true }).count(), 0);
    assert.equal((await page.request.get(baseURL + "/user")).status(), 403,
      "administrator navigation must not reach personal editor without User role");
    await page.goBack();
    await page.getByRole("heading", { name: "Identity Providers" }).waitFor({ state: "visible" });
    await page.goForward();
    await page.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    await page.goto(baseURL + "/admin/system");
    await page.getByRole("button", { name: "System Status", exact: true }).click();
    await page.getByRole("heading", { name: "System Status" }).waitFor({ state: "visible" });
    await page.locator("#osw-mail-status-table").getByRole("row", { name: "Engine Online", exact: true }).waitFor();
    assert.ok(liveFrames.some(frame => frame.type === "system-status"),
      "the system status must be delivered over an authenticated WebSocket");
    await page.locator("#osw-system-status-freshness").getByText("Current", { exact: true }).waitFor();
    assert.equal(statusHttpReads, 0,
      "the browser must not poll the system-status REST endpoint");
    assert.equal(new URL(page.url()).pathname, "/admin/system");
    const directAdmin = await page.request.get(baseURL + "/admin");
    assert.equal(directAdmin.status(), 200, "bare /admin must load the administrator portal");
    assert.equal((await page.request.get(baseURL + "/admin/does-not-exist")).status(), 404,
      "unknown administrator sections must not resolve to the portal");
    await page.getByRole("button", { name: "Domains", exact: true }).click();
    await page.getByRole("button", { name: "System", exact: true }).click();
    await page.waitForURL(url => url.pathname === "/admin/system");
    assert.equal(new URL(page.url()).pathname, "/admin/system",
      "returning to System must use its canonical path");
    await page.getByRole("button", { name: "Domains", exact: true }).click();

    checkpoint("admin: open");
    const sections = [
      { tab: "Identity Providers", heading: "Identity Providers" },
      { tab: "Domains", heading: "Managed Domains" },
      { tab: "Signatures", heading: "Signature Catalog" },
      { tab: "Signature Groups", heading: "Signature Groups" },
      { tab: "Rules", heading: "Signature Rules" },
      { tab: "Branding", heading: "Branding" },
      { tab: "Backup", heading: "Backup Management" },
      { tab: "Import / Export", heading: "Import / Export" },
      { tab: "System", heading: "System Status" },
    ];
    // The other tabs keep their relative positions, with Backup immediately before Import / Export.
    const adminNavigation = await page.evaluate(() => [...document.querySelectorAll("button")]
      .filter(button => button.getAttribute("@click")?.startsWith("setAdminTab("))
      .map(button => button.textContent.trim()));
    assert.deepEqual(adminNavigation, [
      "System", "Identity Providers", "Domains", "Signatures", "Signature Groups",
      "Rules", "Branding", "Backup", "Import / Export",
    ]);
    assert.equal(await page.getByRole("button", { name: "Imports", exact: true }).count(), 0);
    assert.equal(await page.getByRole("button", { name: "Exports", exact: true }).count(), 0);
    // Test every administrator tab in each appearance. Capture comparable
    // reference images; CI stores them alongside the dialog snapshots.
    for (const appearance of ["light", "dark"]) {
      await page.locator("#theme-toggle").click();
      await page.waitForFunction(mode => document.documentElement.dataset.theme === mode, appearance);
      for (const section of sections) {
        await page.getByRole("button", { name: section.tab, exact: true }).click();
        if (section.tab === "System") {
          await page.getByRole("button", { name: "System Status", exact: true }).click();
        }
        await page.getByRole("heading", { name: section.heading }).waitFor();
        await assertThemePalette(appearance + " / " + section.tab);
        await captureTheme(appearance + "-" + section.tab.toLowerCase().replaceAll(" ", "-"));
      }
    }

    // Old bookmarks and browser history must land on the one canonical section.
    for (const legacySection of ["imports", "exports"]) {
      await page.goto(baseURL + "/?view=admin&section=" + legacySection);
      await page.getByRole("heading", { name: "Import / Export", exact: true }).waitFor();
      assert.equal(new URL(page.url()).pathname, "/admin/import-export",
        "old " + legacySection + " link must redirect to the canonical path");
      await page.getByRole("heading", { name: "Import", exact: true }).waitFor();
      await page.getByRole("heading", { name: "Export", exact: true }).waitFor();
    }
    // Container-native backups must not require a root-side host operator.
    await page.getByRole("button", { name: "Backup", exact: true }).click();
    const backupPanel = page.locator('[x-data="backupManager"]');
    await backupPanel.getByRole("heading", { name: "Backup Locations" }).waitFor();
    await backupPanel.getByRole("heading", { name: "Backup Rules" }).waitFor();
    await backupPanel.getByRole("heading", { name: "Backup History" }).waitFor();
    assert.equal(await backupPanel.getByRole("heading", { name: "Backup Settings" }).count(), 0);
    assert.equal(await backupPanel.getByRole("heading", { name: "Encrypted Backups" }).count(), 0);
    assert.equal(await backupPanel.getByText(/host backup operator is unavailable/i).count(), 0);

    // Create a real local Backup Location and save a disabled rule through
    // the entire dialog, including a footer reachable below the scroll area.
    await backupPanel.getByRole("button", { name: "+ Add Backup Location" }).click();
    const backupLocationDialog = page.getByRole("dialog", { name: "Add Backup Location" });
    await backupLocationDialog.locator('input[x-model="locationForm.name"]').fill("Browser Smoke Backup Location");
    const locationCreated = page.waitForResponse(response =>
      response.url().endsWith("/api/admin/backups/locations") && response.request().method() === "POST");
    await backupLocationDialog.getByRole("button", { name: "Save Location" }).click();
    assert.equal((await locationCreated).status(), 201, "local backup location must save");
    const backupLocationRow = backupPanel.locator("table.osw-backup-locations-table tbody tr")
      .filter({ hasText: "Browser Smoke Backup Location" });
    await backupLocationRow.waitFor({ state: "visible" });

    await backupPanel.getByRole("button", { name: "+ Add Backup Rule" }).click();
    const backupRuleDialog = page.getByRole("dialog", { name: "Add Backup Rule" });
    await backupRuleDialog.locator('input[x-model="ruleForm.name"]').fill("Browser Smoke Backup Rule");
    await backupRuleDialog.locator('input[x-model="ruleForm.enabled"]').uncheck();
    const backupRuleLayout = await backupRuleDialog.evaluate(dialog => {
      const body = dialog.querySelector(".osw-modal-body");
      const footer = dialog.querySelector(".osw-modal-footer");
      const shell = dialog.getBoundingClientRect();
      const actions = footer.getBoundingClientRect();
      return { scrollable: getComputedStyle(body).overflowY === "auto",
        scrollHeight: body.scrollHeight, clientHeight: body.clientHeight,
        footerVisible: actions.bottom <= shell.bottom + 1 && actions.top >= shell.top };
    });
    assert.ok(backupRuleLayout.scrollable && backupRuleLayout.footerVisible,
      "backup rule body must scroll independently of the visible Save Rule footer: " + JSON.stringify(backupRuleLayout));
    const backupRuleCreated = page.waitForResponse(response =>
      response.url().endsWith("/api/admin/backups/rules") && response.request().method() === "POST");
    await backupRuleDialog.getByRole("button", { name: "Save Rule" }).click();
    assert.equal((await backupRuleCreated).status(), 201, "Backup Rule must persist");
    const backupRuleRow = backupPanel.locator("table.osw-backup-rules-table tbody tr")
      .filter({ hasText: "Browser Smoke Backup Rule" });
    await backupRuleRow.waitFor({ state: "visible" });
    const initialBackupViewport = page.viewportSize();
    const initialBackupTheme = await page.evaluate(() => document.documentElement.dataset.theme);
    try {
      for (const width of [1440, 1280, 768, 390]) {
        await page.setViewportSize({ width, height: 900 });
        for (const mode of ["dark", "light"]) {
          await page.evaluate(theme => {
            document.documentElement.dataset.theme = theme;
            document.documentElement.classList.toggle("dark", theme === "dark");
          }, mode);
          const layout = await backupRuleRow.evaluate(row => {
            const cell = row.querySelector('td[data-label="Actions"]');
            const actions = [...cell.querySelectorAll(".osw-backup-rule-actions > button")];
            const boxes = actions.map(button => {
              const r = button.getBoundingClientRect();
              return { name: button.textContent.trim(), left: r.left, right: r.right, top: r.top, bottom: r.bottom };
            });
            const container = row.closest(".osw-table-scroll");
            return {
              mode: document.documentElement.dataset.theme,
              viewport: innerWidth, documentWidth: document.documentElement.scrollWidth,
              tableOverflow: container.scrollWidth - container.clientWidth,
              wrap: getComputedStyle(cell.querySelector(".osw-backup-rule-actions")).flexWrap,
              actions: boxes,
            };
          });
          const locationLayout = await backupLocationRow.evaluate(row => {
            const cell = row.querySelector('td[data-label="Actions"]');
            const actions = [...cell.querySelectorAll(".osw-backup-location-actions > button")];
            const boxes = actions.map(button => {
              const r = button.getBoundingClientRect();
              return { name: button.textContent.trim(), left: r.left, right: r.right, top: r.top, bottom: r.bottom };
            });
            const container = row.closest(".osw-table-scroll");
            return {
              viewport: innerWidth, documentWidth: document.documentElement.scrollWidth,
              tableOverflow: container.scrollWidth - container.clientWidth,
              wrap: getComputedStyle(cell.querySelector(".osw-backup-location-actions")).flexWrap,
              actions: boxes,
            };
          });
          assert.equal(locationLayout.wrap, "nowrap",
            "backup location actions must not wrap: " + JSON.stringify(locationLayout));
          assert.deepEqual(locationLayout.actions.map(action => action.name),
            ["Edit", "Test Connection", "Delete"]);
          assert.ok(locationLayout.documentWidth <= locationLayout.viewport + 2 && locationLayout.tableOverflow <= 2,
            "backup locations must not cause horizontal scrolling: " + JSON.stringify(locationLayout));
          for (let i = 1; i < locationLayout.actions.length; i++) {
            assert.ok(Math.abs(locationLayout.actions[i].top - locationLayout.actions[0].top) <= 2
              && locationLayout.actions[i].left >= locationLayout.actions[i - 1].right + 1,
              "backup location actions must remain on one horizontal row: " + JSON.stringify(locationLayout));
          }
          assert.equal(layout.wrap, "nowrap", "backup action flex row must not wrap: " + JSON.stringify(layout));
          assert.deepEqual(layout.actions.map(action => action.name), ["Run Backup", "Edit", "Delete"]);
          assert.ok(layout.documentWidth <= layout.viewport + 2 && layout.tableOverflow <= 2,
            "backup rules may not cause horizontal scrolling: " + JSON.stringify(layout));
          for (let i = 1; i < layout.actions.length; i++) {
            assert.ok(Math.abs(layout.actions[i].top - layout.actions[0].top) <= 2
              && layout.actions[i].left >= layout.actions[i - 1].right + 1,
              "backup actions must remain spaced on one horizontal row: " + JSON.stringify(layout));
          }
        }
      }
    } finally {
      await page.setViewportSize(initialBackupViewport);
      await page.evaluate(theme => {
        document.documentElement.dataset.theme = theme;
        document.documentElement.classList.toggle("dark", theme === "dark");
      }, initialBackupTheme);
    }
    await backupRuleRow.getByRole("button", { name: "Delete", exact: true }).click();
    await page.locator('[x-data="confirmModal"]').getByRole("button", { name: "Confirm", exact: true }).click();
    await backupRuleRow.waitFor({ state: "detached" });
    await backupLocationRow.getByRole("button", { name: "Delete", exact: true }).click();
    await page.locator('[x-data="confirmModal"]').getByRole("button", { name: "Confirm", exact: true }).click();
    await backupLocationRow.waitFor({ state: "detached" });
    checkpoint("backup rule save and dialog scrolling: complete");

    // Confirm outdated implementation notes stay absent across all administration tabs and dialogs.
    const uiCopy = await page.locator("body").textContent();
    for (const obsolete of [
      /Your managed signature is selected by rules/i,
      /Domain master templates are no longer used/i,
      /Manage signature assets, immutable versions and domain assignments/i,
      /Settings and uploaded assets are stored in PostgreSQL/i,
      /Encrypted backups, disaster-recovery restore, secret rotation/i,
      /The accent color is applied to the product name/i,
    ]) {
      assert.doesNotMatch(uiCopy, obsolete, "obsolete UI explanation: " + obsolete);
    }
    // Retain required warnings, import limits, version status and priority guidance.
    assert.match(uiCopy, /Historical versions are read-only/);
    assert.match(uiCopy, /HTTPS images only/);
    assert.match(uiCopy, /Imports never overwrite existing records/);
    assert.match(uiCopy, /Outlook-specific conditional comments/);
    assert.match(uiCopy, /External identity providers and mail servers are not checked/);
    const schedulingHelp = page.locator('[x-data="ruleManager"] details').filter({ hasText: "Scheduling priority" });
    assert.equal(await schedulingHelp.count(), 1, "schedule precedence must remain available on demand");
    assert.equal(await schedulingHelp.getAttribute("open"), null, "scheduling help should start collapsed");

    // The backup tab is checked separately; restore System before status assertions.
    await page.getByRole("button", { name: "System", exact: true }).click();
    const systemPanel = page.locator('[x-data="systemStatusManager"]');
    await systemPanel.getByRole("button", { name: "System Status", exact: true }).click();
    const statusTable = systemPanel.locator("#osw-mail-status-table");
    await statusTable.getByRole("row", { name: "Engine Online", exact: true }).waitFor();
    assert.equal(await statusTable.locator("tbody tr").count(), 8, "compact status contains exactly eight evidence rows");
    const diagnostics = systemPanel.locator("#osw-mail-advanced-diagnostics");
    assert.equal(await diagnostics.getAttribute("open"), null, "advanced diagnostics must start collapsed");
    await diagnostics.locator("summary").click();
    await systemPanel.locator("#osw-system-status-state").getByText("Healthy", { exact: true }).waitFor();
    await Promise.all([
      page.waitForResponse(response => response.url().endsWith("/api/admin/system-status") && response.ok()),
      systemPanel.getByRole("button", { name: "Refresh Status" }).click(),
    ]);
    await systemPanel.getByRole("button", { name: "Refresh Status" }).waitFor();
    await systemPanel.locator("#osw-system-status-state").getByText("Healthy", { exact: true }).waitFor();
    // Verify that live updates still display safe diagnostics after the
    // explicit HTTP request has settled.
    const errorState = await page.evaluate(() => {
      window.dispatchEvent(new CustomEvent("osw-realtime-status-error", {
        detail: "Synthetic dependency outage"
      }));
      const manager = window.Alpine.$data(document.querySelector('[x-data="systemStatusManager"]'));
      return { error: manager.error, state: manager.state };
    });
    assert.match(errorState.error, /^Error: OSW-SYS-001$/,
      "unstructured WebSocket failure must receive a safe fallback code immediately");
    assert.doesNotMatch(errorState.error, /Synthetic dependency outage/,
      "untrusted realtime errors must never be shown in the portal");
    const structuredState = await page.evaluate(() => {
      window.dispatchEvent(new CustomEvent("osw-realtime-status-error", {
        detail: {error_code: "OSW-WS-001", correlation_id: "a".repeat(32),
                 message: "Secret backend exception"}
      }));
      return window.Alpine.$data(document.querySelector('[x-data="systemStatusManager"]')).error;
    });
    assert.equal(structuredState, "Error: OSW-WS-001 · Ref: " + "a".repeat(32));
    assert.doesNotMatch(structuredState, /Secret backend exception/);
    assert.equal(errorState.state, "Unavailable");
    await page.evaluate(() => {
      const manager = window.Alpine.$data(document.querySelector('[x-data="systemStatusManager"]'));
      manager.statusConfirmedAt = Date.now() - 61000;
      manager.statusClock = Date.now();
    });
    await page.locator("#osw-system-status-freshness").getByText("Stale", { exact: true }).waitFor();
    await page.evaluate(() => window.__oswPortalSockets.at(-1).close(3000, "manual refresh while disconnected"));
    await systemPanel.getByText("Reconnecting", { exact: true }).waitFor();
    await page.evaluate(() => {
      const manager = window.Alpine.$data(document.querySelector('[x-data="systemStatusManager"]'));
      manager.statusConfirmedAt = Date.now() - 61000;
      manager.statusClock = Date.now();
    });
    await page.locator("#osw-system-status-freshness").getByText("Stale", { exact: true }).waitFor();
    await Promise.all([
      page.waitForResponse(response => response.url().endsWith("/api/admin/system-status") && response.ok()),
      systemPanel.getByRole("button", { name: "Refresh Status" }).click(),
    ]);
    await systemPanel.getByText("Healthy", { exact: true }).waitFor();
    await page.locator("#osw-system-status-freshness").getByText("Current", { exact: true }).waitFor();
    await systemPanel.getByText("Connected", { exact: true }).waitFor();
    assert.equal(statusHttpReads, 2, "only the two explicit refresh actions should read status over HTTP");

    await page.getByRole("button", { name: "Import / Export", exact: true }).click();
    await page.getByRole("button", { name: "Choose ZIP File", exact: true }).waitFor({ state: "visible" });
    await page.locator('[x-data="adminImportManager"]').getByText("No file selected", { exact: true }).waitFor({ state: "visible" });
    await page.getByRole("button", { name: "Rules", exact: true }).click();
    // Return to the shared Import / Export view after visiting other sections.
    await page.getByRole("button", { name: "Import / Export", exact: true }).click();

    checkpoint("admin sections: complete");
    // Every create/edit workspace must float above the overview instead of
    // expanding the current page. Also verify the provider dialog can be cancelled.
    await page.getByRole("button", { name: "Identity Providers", exact: true }).click();
    const providerPanel = page.locator('[x-data="identityProviderManager"]');
    await providerPanel.getByRole("button", { name: "+ Add Login Provider" }).click();
    const providerDialog = providerPanel.locator('[aria-label="Web Interface provider editor"]');
    await assertFloatingDialog(providerDialog, "identity provider editor");
    await page.evaluate(() => document.getElementById("theme-toggle").click());
    await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
    await assertThemePalette("identity provider modal light");
    await captureTheme("modal-provider-light");
    await page.evaluate(() => document.getElementById("theme-toggle").click());
    await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
    await captureTheme("modal-provider-dark");
    // All admin create/edit dialogs use the same Domains-style header, scrollable body and footer.
    const unifiedDialogs = await page.evaluate(() => [...document.querySelectorAll(".form-dialog")].map(dialog => ({
      header: !!dialog.querySelector(":scope > .osw-modal-header"),
      body: !!dialog.querySelector(":scope > .osw-modal-body"),
      footer: !!dialog.querySelector(":scope > .osw-modal-footer"),
      shell: dialog.classList.contains("osw-modal-shell"),
      root: !!dialog.closest(".osw-modal-root"),
      placement: !!dialog.closest(".osw-modal-placement"),
    })));
    assert.equal(unifiedDialogs.length, 6, "six administrator create/edit dialogs should share one layout after merging schedules into rules");
    for (const item of unifiedDialogs) assert.deepEqual(item, {
      header: true, body: true, footer: true, shell: true, root: true, placement: true,
    }, "each administrator dialog must have the shared Domains-style shell");
    assert.equal(await page.locator('[x-data="addDomainModal"] input[x-model="domainName"]').getAttribute("placeholder"), "example.com",
      "domain placeholder must use the neutral example.com address");
    assert.equal(await providerDialog.locator(".osw-modal-footer").isVisible(), true,
      "identity provider dialog must show a fixed action footer");
    await providerDialog.press("Escape");
    await providerDialog.waitFor({ state: "hidden" });
    await page.getByRole("button", { name: "Import / Export", exact: true }).click();

    // Exercise the actual administrator export UI and verify a ZIP download is produced.
    const exportPanel = page.locator('[x-data="adminExportManager"]');
    const exportButton = exportPanel.getByRole("button", { name: "Download selected components" });
    // Import/export selections use the same accessible switches as all settings.
    const exportGroupSelection = exportPanel.getByRole("switch", { name: "Signature groups and memberships" });
    assert.equal(await exportGroupSelection.getAttribute("role"), "switch");
    assert.equal(await exportGroupSelection.isChecked(), true);
    await exportGroupSelection.uncheck();
    assert.equal(await exportGroupSelection.isChecked(), false);
    await exportGroupSelection.check();
    assert.equal(await exportGroupSelection.isChecked(), true);
    assert.equal(await exportButton.isDisabled(), false, "export button must be enabled");
    const exportResponse = page.waitForResponse(response =>
      response.url().includes("/api/admin/exports?")
    );
    const exportDownload = page.waitForEvent("download");
    await exportButton.click();
    const exportResponseResult = await exportResponse;
    if (exportResponseResult.status() !== 200) {
      const failureBody = await exportResponseResult.text();
      throw new Error("Administrator export returned HTTP " + exportResponseResult.status() + ": " + failureBody);
    }
    const exportDownloadResult = await exportDownload;
    assert.match(exportResponseResult.headers()["content-type"], /application\/zip/);
    assert.equal(exportDownloadResult.suggestedFilename(), "opensigweave-component-export.zip");
    const exportPath = await exportDownloadResult.path();
    assert.ok(exportPath, "administrator export must produce a downloadable file");
    const exportBytes = fs.readFileSync(exportPath);
    assert.equal(exportBytes.subarray(0, 4).toString("hex"), "504b0304", "download must be a ZIP archive");

    checkpoint("export: complete");
    // Validate the downloaded archive through the real import UI. Existing matching
    // domains/providers should be reusable and the preview must not write anything.
    await page.getByRole("button", { name: "Import / Export", exact: true }).click();
    const importPanel = page.locator('[x-data="adminImportManager"]');
    assert.equal(await page.locator('[x-show="adminTab === \'import-export\'"] > section').count(), 2,
      "combined tab must contain exactly the Import and Export sections");
    assert.equal(await exportPanel.getByRole("button", { name: "Download selected components" }).isVisible(), true,
      "export must remain available when Import is active");
    await importPanel.locator("#admin-import-file").setInputFiles(exportPath);
    const importPreviewButton = importPanel.getByRole("button", { name: "Validate and preview" });
    assert.equal(await importPreviewButton.isDisabled(), false, "import preview button must be enabled after selecting a file");
    const importResponsePromise = page.waitForResponse(response =>
      response.url().includes("/api/admin/imports/preview")
    );
    await importPreviewButton.click();
    const importResponse = await importResponsePromise;
    const importResponseBody = await importResponse.text();
    assert.equal(importResponse.status(), 200, "import preview API failed: " + importResponseBody);
    const importPreviewData = JSON.parse(importResponseBody);
    assert.equal(importPreviewData.can_apply, true, JSON.stringify(importPreviewData));
    await importPanel.getByText("Archive validated. No conflicts detected.", { exact: true }).waitFor();
    assert.equal(importPreviewData.reusable.domains, 2,
      "preview should identify both matching domains as reusable");
    assert.equal(importPreviewData.reusable.identity_providers, 2,
      "preview should identify both matching identity-provider metadata records as reusable");
    assert.equal(importPreviewData.additions.domains || 0, 0,
      "component import preview must not invent new domains");
    assert.equal(importPreviewData.additions.identity_providers || 0, 0,
      "component import preview must not invent new providers");

    // Replacing the selection must invalidate the previous preview.
    await importPanel.locator("#admin-import-file").setInputFiles({
      name: "invalid.zip", mimeType: "application/zip", buffer: Buffer.from("not a ZIP archive"),
    });
    assert.equal(await importPanel.getByText("Archive validated. No conflicts detected.").isVisible(), false);
    const invalidResponsePromise = page.waitForResponse(response =>
      response.url().includes("/api/admin/imports/preview")
    );
    await importPreviewButton.click();
    const invalidResponse = await invalidResponsePromise;
    assert.ok(invalidResponse.status() >= 400 && invalidResponse.status() < 500,
      "invalid archive should produce a client error, received " + invalidResponse.status());
    await importPanel.getByRole("alert").waitFor({ state: "visible" });

    await importPanel.locator("#admin-import-file").setInputFiles({
      name: "incomplete.zip", mimeType: "application/zip", buffer: Buffer.from([0x50, 0x4b, 0x03, 0x04]),
    });
    const incompleteResponsePromise = page.waitForResponse(response =>
      response.url().includes("/api/admin/imports/preview")
    );
    await importPreviewButton.click();
    const incompleteResponse = await incompleteResponsePromise;
    assert.ok(incompleteResponse.status() >= 400 && incompleteResponse.status() < 500,
      "incomplete archive should produce a client error, received " + incompleteResponse.status());
    await importPanel.getByRole("alert").waitFor({ state: "visible" });

    await importPanel.locator("#admin-import-file").setInputFiles([]);
    assert.equal(await importPreviewButton.isDisabled(), true, "no archive selected must disable validation");
    await importPanel.getByText("No file selected", { exact: true }).waitFor({ state: "visible" });
    checkpoint("import preview: complete");
    const formattingSample = await page.evaluate(async () => {
      // The portal may have navigated to a fresh admin document since the
      // earlier editor checks; the adapter is now intentionally lazy-loaded.
      await window.OpenSigWeaveEditorAssets.load();
      const host = document.createElement("div");
      document.body.appendChild(host);
      let instance;
      try {
        instance = await window.OpenSigWeaveEditor.create(host, {
          initialData: '<p><span style="font-size: 14px; font-family: Arial, Helvetica, sans-serif;">' +
            'Pixel font</span> <span style="font-size: 17px; font-family: Georgia, serif;">Custom</span></p>'
        });
        return instance.getData();
      } finally {
        if (instance) await instance.destroy();
        host.remove();
      }
    });
    assert.match(formattingSample, /font-size:\s*14px/i,
      "font size must be serialized as an inline px style");
    assert.match(formattingSample, /font-size:\s*17px/i,
      "custom px sizes from existing signatures must survive editor loading");
    assert.match(formattingSample, /font-family:\s*Arial/i,
      "email-safe font family must survive editor loading");
    const signaturePanel = page.locator('[x-data="signatureManager"]');
    await page.getByRole("button", { name: "Signatures", exact: true }).click();
    await signaturePanel.getByRole("button", { name: "+ Add Signature" }).click();
    const signatureDialog = signaturePanel.locator('[x-show="editing"][role="dialog"]');
    await assertFloatingDialog(signatureDialog, "signature editor");
    // Editor and preview share real email typography, but the canvas itself
    // uses every available dialog pixel rather than a fixed 720px column.
    await page.waitForFunction(() =>
      Boolean(document.getElementById("signature-template-editor")?.__openSigWeaveEditor));
    const catalogHtmlImport = page.locator('input[data-osw-html-import-input="catalog"]');
    assert.equal(await catalogHtmlImport.getAttribute("accept"), ".html,.htm,text/html",
      "HTML import must be restricted to .html and .htm file selection");
    const adversarialHtmlImport = "<!doctype html><html><head><script>window.__oswHtmlImportPwned=true</script></head>"
      + '<body><p>Imported file markup</p><img src=x onerror="window.__oswHtmlImportPwned=true">'
      + "<script>window.__oswHtmlImportPwned=true</script></body></html>";
    await catalogHtmlImport.setInputFiles({
      name: "signature-import.html", mimeType: "text/html",
      buffer: Buffer.from(adversarialHtmlImport)
    });
    await page.waitForFunction(() => document.querySelector("#signature-html-source")?.value.includes("onerror="));
    assert.equal(await page.evaluate(() => window.__oswHtmlImportPwned), undefined,
      "scripts and inline event handlers in uploaded source text must not execute during import");
    const importedHtml = await page.locator("#signature-html-source").inputValue();
    assert.equal(importedHtml, adversarialHtmlImport,
      "uploaded HTML must remain exact source text for lossless SourceEditing review");
    await signatureDialog.getByRole("button", { name: "Raw HTML", exact: true }).click();
    assert.equal(await signatureDialog.locator(".ck-source-editing-area textarea").inputValue(), adversarialHtmlImport,
      "SourceEditing must expose adversarial uploads as inert, exact text");
    await catalogHtmlImport.setInputFiles({
      name: "signature-import.txt", mimeType: "text/plain", buffer: Buffer.from("<p>Not HTML</p>")
    });
    await page.getByText("Choose an .html or .htm file.", { exact: true }).waitFor();
    assert.equal(await page.locator("#signature-html-source").inputValue(), importedHtml,
      "an unsupported file extension must not replace the signature");
    await catalogHtmlImport.setInputFiles({
      name: "signature-import-too-large.htm", mimeType: "text/html", buffer: Buffer.alloc(65537, "x")
    });
    await page.getByText("HTML files must be 64 KiB or smaller.", { exact: true }).waitFor();
    assert.equal(await page.locator("#signature-html-source").inputValue(), importedHtml,
      "oversized HTML files must not replace the signature");
    await catalogHtmlImport.setInputFiles({
      name: "signature-import.htm", mimeType: "text/html", buffer: Buffer.from("<p>Browser smoke version 1</p>")
    });
    await page.waitForFunction(() => document.querySelector("#signature-html-source")?.value === "<p>Browser smoke version 1</p>");
    const importSourceButton = signatureDialog.getByRole("button", { name: "Source", exact: true });
    await importSourceButton.click();
    assert.equal(await signatureDialog.locator(".ck-source-editing-area textarea").inputValue(),
      "<p>Browser smoke version 1</p>", "uploaded HTML must open in the integrated SourceEditing surface");
    await importSourceButton.click();
    const emailProbe = '<p><span style="font-family:Arial;font-size:18px;line-height:24px">'
      + 'OpenSigWeave reference size</span></p>';
    const previousSignatureHtml = await page.evaluate(() =>
      document.getElementById("signature-template-editor").__openSigWeaveEditor.getData());
    await page.evaluate(html => {
      document.getElementById("signature-template-editor").__openSigWeaveEditor.setData(html);
      window.dispatchEvent(new CustomEvent("open-preview", {
        detail: { html, rendered: true }
      }));
    }, emailProbe);
    const emailPreview = page.frameLocator("#signature-preview-frame");
    await emailPreview.locator("body.osw-email-canvas p span").waitFor();
    const previewDialog = page.getByRole("dialog", { name: "Live signature preview" });
    const readEmailMetrics = async () => {
      const editable = signatureDialog.locator("#signature-template-editor .osw-email-canvas");
      const editorSample = editable.locator("p span").last();
      const previewSample = emailPreview.locator("body.osw-email-canvas p span").last();
      const measure = el => {
        const style = getComputedStyle(el);
        return {fontSize:style.fontSize, family:style.fontFamily,
          lineHeight:style.lineHeight, letterSpacing:style.letterSpacing};
      };
      return {
        editorWidth: await editable.evaluate(el => el.getBoundingClientRect().width),
        previewWidth: await emailPreview.locator("body.osw-email-canvas")
          .evaluate(el => el.getBoundingClientRect().width),
        frameWidth: await page.locator("#signature-preview-frame")
          .evaluate(el => el.getBoundingClientRect().width),
        editor: await editorSample.evaluate(measure),
        preview: await previewSample.evaluate(measure)
      };
    };
    const fullSizeMetrics = await readEmailMetrics();
    assert.ok(fullSizeMetrics.editorWidth > 720,
      "editor canvas must expand to use available desktop width");
    assert.ok(Math.abs(fullSizeMetrics.editorWidth - fullSizeMetrics.previewWidth) < 8,
      "editor and preview must use nearly identical content widths");
    assert.ok(Math.abs(fullSizeMetrics.frameWidth - fullSizeMetrics.previewWidth) < 2,
      "iframe and its white canvas should fill the preview");
    assert.equal(fullSizeMetrics.editor.fontSize, "18px");
    assert.deepEqual(fullSizeMetrics.editor, fullSizeMetrics.preview,
      "editor and preview must use exactly the same computed font metrics");

    // A one-time 100%-reference makes page zoom compensation unambiguous in
    // browsers that mix OS DPI scaling and browser zoom in devicePixelRatio.
    await previewDialog.getByRole("button", { name: "Set 100% size reference" }).click();
    const zoomReference = await page.evaluate(() => ({
      dpr: window.devicePixelRatio,
      stored: Number(localStorage.getItem("opensigweave.email-canvas-reference-dpr.v1")),
      factor: window.OpenSigWeaveEmailZoom.factor(),
    }));
    assert.equal(zoomReference.stored, zoomReference.dpr);
    assert.ok(Math.abs(zoomReference.factor - 1) < 0.001);
    const zoomProbe = await page.evaluate(() => {
      const original = Object.getOwnPropertyDescriptor(window, "devicePixelRatio");
      const spans = document.querySelectorAll("#signature-template-editor .osw-email-canvas p span");
      const span = spans[spans.length - 1];
      const start = span.getBoundingClientRect().width;
      try {
        Object.defineProperty(window, "devicePixelRatio", {
          configurable: true, value: window.devicePixelRatio * 2
        });
        window.dispatchEvent(new Event("resize"));
        return {
          factor: window.OpenSigWeaveEmailZoom.factor(),
          cssZoom: getComputedStyle(document.querySelector("#signature-template-editor .osw-email-canvas")).zoom,
          twiceZoomedPhysicalWidth: span.getBoundingClientRect().width * 2,
          originalPhysicalWidth: start
        };
      } finally {
        if (original) Object.defineProperty(window, "devicePixelRatio", original);
        else delete window.devicePixelRatio;
        window.dispatchEvent(new Event("resize"));
      }
    });
    assert.ok(Math.abs(zoomProbe.factor - 0.5) < 0.001,
      "the signature must compensate for an increased browser DPR");
    assert.ok(Math.abs(Number(zoomProbe.cssZoom) - 0.5) < 0.001);
    assert.ok(Math.abs(zoomProbe.twiceZoomedPhysicalWidth - zoomProbe.originalPhysicalWidth) < 2,
      "a zoom compensation should preserve the screen-size of email text");

    const emailViewportBeforeResize = page.viewportSize();
    try {
      await page.setViewportSize({ width: 620, height: 820 });
      const narrowMetrics = await readEmailMetrics();
      assert.ok(narrowMetrics.editorWidth < fullSizeMetrics.editorWidth,
        "fluid email canvas must expand and contract with the dialog");
      assert.ok(Math.abs(narrowMetrics.editorWidth - narrowMetrics.previewWidth) < 8,
        "editor and preview must stay width-aligned on a smaller browser");
      assert.deepEqual(narrowMetrics.editor, fullSizeMetrics.editor,
        "resizing the browser must not alter signature text formatting");
      assert.deepEqual(narrowMetrics.preview, fullSizeMetrics.preview,
        "resizing the browser must not alter preview text formatting");
      await assertFloatingDialog(signatureDialog, "signature editor resized");
      await assertFloatingDialog(previewDialog, "signature preview resized");

      // Browser zoom below 50% can expose 3,840+ CSS-pixel viewports.
      // No fixed rem cap may strand the dialog in a small center island.
      await page.setViewportSize({ width: 3840, height: 2160 });
      const expandedSignature = await signatureDialog.boundingBox();
      const expandedPreview = await previewDialog.boundingBox();
      const expandedEditorCanvas = await signatureDialog.locator(
        "#signature-template-editor .osw-email-canvas").boundingBox();
      const expandedFooter = await signatureDialog.locator(".osw-modal-footer").boundingBox();
      assert.ok(expandedSignature && expandedPreview && expandedEditorCanvas && expandedFooter,
        "expanded dialogs, editor canvas and footer must have visible bounds");
      assert.ok(expandedSignature.width >= 3840 * 0.94,
        "signature dialog must use the wide viewport instead of a fixed rem width cap");
      assert.ok(expandedSignature.height >= 2160 * 0.91,
        "signature dialog must use the tall viewport instead of a fixed rem height cap");
      assert.ok(expandedPreview.width >= 3840 * 0.94,
        "signature preview must match the wide editor dialog instead of a rem cap");
      assert.ok(expandedEditorCanvas.width >= expandedSignature.width * 0.85,
        "editable white canvas must expand with its outer dialog");
      assert.ok(expandedFooter.y + expandedFooter.height <= 2160 + 1,
        "save and cancel controls must remain visible in an expanded viewport");
      await assertFloatingDialog(signatureDialog, "signature editor at 50% zoom-equivalent viewport");
      await assertFloatingDialog(previewDialog, "signature preview at 50% zoom-equivalent viewport");
    } finally {
      await page.setViewportSize(emailViewportBeforeResize);
      await previewDialog.getByRole("button", { name: "Close", exact: true }).click();
      await previewDialog.waitFor({ state: "hidden" });
      await page.evaluate(html =>
        document.getElementById("signature-template-editor").__openSigWeaveEditor.setData(html),
        previousSignatureHtml);
    }

    // Signature editing should fill most of the available screen on desktop
    // without clipping the dialog or sending Save below the viewport.
    const signatureViewport = page.viewportSize();
    const signatureBounds = await signatureDialog.boundingBox();
    const signatureFooter = await signatureDialog.locator(".osw-modal-footer").boundingBox();
    assert.ok(signatureBounds && signatureFooter, "signature dialog and footer must be visible");
    if (signatureViewport.height >= 720) {
      assert.ok(signatureBounds.height >= signatureViewport.height * 0.88,
        "signature dialog should use most of desktop viewport height");
    }
    assert.ok(signatureBounds.y >= -1
      && signatureBounds.y + signatureBounds.height <= signatureViewport.height + 1,
      "signature dialog must fit vertically in the viewport");
    assert.ok(signatureFooter.y >= signatureBounds.y
      && signatureFooter.y + signatureFooter.height <= signatureViewport.height + 1,
      "signature editor Save actions must remain inside the screen");
    assert.equal(await signatureDialog.getByLabel("Mode", { exact: true }).count(), 0,
      "signature editor must not expose the retired mode selector");
    assert.equal(await signatureDialog.getByRole("option", {
      name: new RegExp("^(" + ["AU" + "TO", "INTER" + "NAL", "PROF" + "ESSIONAL"].join("|") + ")$", "i"),
    }).count(), 0, "signature editor must not list retired mode values");
    assert.equal(await signatureDialog.locator('[name="mode"], [name="pool_name"], [name="variants"]').count(), 0,
      "signature editor must not submit retired selector fields");
    const fontToolbar = signatureDialog.locator("#signature-template-editor .ck-toolbar");
    const fontFamilyControl = fontToolbar.locator(".osw-signature-family-input input");
    const fontSizeControl = fontToolbar.locator(".osw-signature-size-input input");
    await fontFamilyControl.waitFor({ state: "visible" });
    await fontSizeControl.waitFor({ state: "visible" });
    const fontMenu = page.locator("#" + await fontFamilyControl.getAttribute("aria-controls"));
    assert.equal(await fontToolbar.getByRole("button", { name: /Paragraph|Heading/ }).count(), 0,
      "heading presets must not appear in the signature toolbar");
    assert.equal(await signatureDialog.locator(".osw-editor-font-toolbar").count(), 0,
      "no external font toolbar may remain");
    await page.evaluate(() => document.getElementById("theme-toggle").click());
    await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
    await fontFamilyControl.click();
    const lightFontMenuBg = await fontMenu.evaluate(element => getComputedStyle(element).backgroundColor);
    await fontFamilyControl.press("Escape");
    assert.equal(await signatureDialog.isVisible(), true, "Escape in the font popup must not close the editor dialog");
    await captureTheme("signature-editor-light");
    await page.evaluate(() => document.getElementById("theme-toggle").click());
    await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
    await fontFamilyControl.click();
    const darkFontMenuBg = await fontMenu.evaluate(element => getComputedStyle(element).backgroundColor);
    await fontFamilyControl.press("Escape");
    assert.equal(await signatureDialog.isVisible(), true, "Escape must dismiss only the font list, not the dialog");
    await fontFamilyControl.click();
    assert.equal(await fontMenu.isVisible(), true,
      "clicking a focused font input must reopen the menu after Escape");
    await fontFamilyControl.press("Escape");
    assert.notEqual(lightFontMenuBg, darkFontMenuBg,
      "font list must use different theme surfaces in light and dark appearance");
    await captureTheme("signature-editor-dark");
    assert.equal(await fontFamilyControl.isEnabled(), true);
    assert.equal(await fontSizeControl.isEnabled(), true);
    for (const input of [fontFamilyControl, fontSizeControl]) {
      assert.equal(await input.locator("xpath=..").locator(".ck-label").count(), 0,
        "neither font control may render overlapping labels");
      assert.equal(await input.evaluate(element => getComputedStyle(element).backgroundColor === "rgba(0, 0, 0, 0)"), false,
        "font inputs must have a themed background");
    }
    for (const name of [
      "Arial", "Arial Black", "Calibri", "Cambria", "Courier New",
      "Garamond", "Georgia", "Helvetica", "Lucida Sans Unicode",
      "Palatino Linotype", "Segoe UI", "Tahoma", "Times New Roman",
      "Trebuchet MS", "Verdana"
    ]) {
      assert.ok((await fontMenu.locator("[role='option']").allTextContents()).includes(name),
        "CKEditor must offer email-safe font " + name);
    }
    for (const theme of ["dark", "light"]) {
      const contrast = await fontSizeControl.evaluate((button, themeName) => {
        const root = document.documentElement;
        const previous = root.dataset.theme;
        root.dataset.theme = themeName;
        try {
          const style = getComputedStyle(button);
          const lum = color => (color.match(/[\d.]+/g) || []).slice(0, 3).map(Number)
            .reduce((sum, channel, i) => {
              const s = channel / 255;
              return sum + (s <= .04045 ? s / 12.92 : ((s + .055) / 1.055) ** 2.4)
                * [.2126, .7152, .0722][i];
            }, 0);
          return (Math.max(lum(style.color), lum(style.backgroundColor)) + .05)
            / (Math.min(lum(style.color), lum(style.backgroundColor)) + .05);
        } finally {
          root.dataset.theme = previous;
        }
      }, theme);
      assert.ok(contrast >= 4.5, "font size toolbar contrast in " + theme);
    }
    assert.equal(await signatureDialog.isVisible(), true, "signature dialog must remain open throughout font interactions");
    await signaturePanel.getByLabel("Name").fill("Browser Smoke Signature");
    const signatureCreateEditor = signaturePanel.locator("#signature-template-editor .ck-editor__editable");
    const validationAlert = signatureDialog.locator("#signature-template-validation");
    await signatureCreateEditor.fill("{{ first_name )) }}");
    await validationAlert.getByText("Invalid placeholder syntax", { exact: true }).waitFor({ state: "visible" });
    assert.equal(await validationAlert.locator("code").textContent(), "{{ first_name }}");
    assert.match(await validationAlert.innerText(), /OSW-SIG-011/);
    assert.match(await validationAlert.innerText(), /Reference: [a-f0-9]{32}/);
    assert.doesNotMatch(await validationAlert.innerText(), /html_content/);
    await signatureCreateEditor.fill("{% if %}Example{% endif %}");
    await validationAlert.getByText("Invalid template block", { exact: true }).waitFor({ state: "visible" });
    await signatureCreateEditor.fill("{{ first_name }}");
    await validationAlert.waitFor({ state: "hidden" });
    const createSource = signatureDialog.getByRole("button", { name: "Source", exact: true });
    await createSource.click();
    const createSourceField = signatureDialog.locator(".ck-source-editing-area textarea");
    await createSourceField.fill("<p>{{ first_name )) }}</p>");
    await validationAlert.getByText("Invalid placeholder syntax", { exact: true }).waitFor();
    await createSourceField.fill("<p>{{ first_name }}</p>");
    await validationAlert.waitFor({ state: "hidden" });
    await createSource.click();
    await signatureCreateEditor.fill("Browser smoke version 1");
    await signatureCreateEditor.press("Control+A");
    await fontFamilyControl.fill("Camb");
    assert.deepEqual(await fontMenu.locator("[role='option']").allTextContents(), ["Cambria"]);
    await fontMenu.getByRole("option", { name: "Cambria" }).click();
    await fontFamilyControl.click();
    assert.equal(await fontMenu.locator("[role='option']").count(), 15,
      "opening a field with an existing family must show all choices");
    await fontFamilyControl.press("Escape");
    // Focusing via .press() alone can race with CKEditor's selection sync.
    // Focus the actual editable before selecting, as a user would do.
    await signatureCreateEditor.click();
    await signatureCreateEditor.press("Control+A");
    const preSizeSelection = await page.evaluate(() => ({
      selectedText: window.getSelection()?.toString() || "",
      focused: document.activeElement?.getAttribute("role"),
      sourceHtml: document.querySelector("#signature-html-source")?.value
    }));
    assert.match(preSizeSelection.selectedText, /Browser smoke version 1/,
      "Ctrl+A must select the signature text before applying font size: "
      + JSON.stringify(preSizeSelection));
    checkpoint("signature editor: applying 18pt to selected text");
    // Match real user input: pointerdown saves the editor selection before
    // focus moves from CKEditor to the font size field.
    await fontSizeControl.click();
    await fontSizeControl.fill("18");
    await fontSizeControl.press("Enter");
    try {
      await page.waitForFunction(() => /font-size:\s*18pt/i.test(
        document.querySelector("#signature-html-source")?.value || ""
      ), null, { timeout: 5000 });
    } catch (error) {
      const diagnostics = await page.evaluate(() => ({
        sourceHtml: document.querySelector("#signature-html-source")?.value,
        editorHtml: document.querySelector("#signature-template-editor .ck-editor__editable")?.innerHTML,
        fontSizeInput: document.querySelector("#signature-template-editor .osw-signature-size-input input")?.value,
        selectedText: window.getSelection()?.toString(),
        focusedElement: document.activeElement?.outerHTML.slice(0, 240)
      }));
      throw new Error("CKEditor font size did not apply to selected signature text: "
        + JSON.stringify(diagnostics) + " — " + error.message);
    }
    await signatureCreateEditor.press("Control+A");
    const customFontInput = fontSizeControl;
    await customFontInput.fill("0");
    await customFontInput.press("Enter");
    assert.notEqual(await customFontInput.evaluate(input => input.validationMessage), "",
      "invalid custom size must be rejected");
    await customFontInput.fill("17,5");
    await customFontInput.press("Enter");
    const completedFontFormatting = await signaturePanel.locator("#signature-html-source").inputValue();
    assert.match(completedFontFormatting, /font-family:\s*Cambria/i,
      "font family must appear in synchronized HTML");
    assert.match(completedFontFormatting, /font-size:\s*17\.5pt/i,
      "custom decimal point sizes must become email-compatible inline styles");
    assert.match(await fontFamilyControl.inputValue(), /Cambria/i,
      "font family input must reflect the selected formatting");
    assert.match(await fontSizeControl.inputValue(), /17\.5/i,
      "plain size input must reflect the selected custom decimal value");
    await checkEditorModes(page, "signature-template-editor", "signature-html-source");
    const catalogEditor = page.locator("#signature-template-editor");
    const sourceButton = catalogEditor.getByRole("button", { name: "Source", exact: true });
    await sourceButton.click();
    const exactDraft = completedFontFormatting.replace("Browser smoke version 1", "Browser smoke version 1 &amp; source");
    assert.notEqual(exactDraft, completedFontFormatting);
    await catalogEditor.locator(".ck-source-editing-area textarea").fill(exactDraft);
    await signaturePanel.getByRole("button", { name: "Save Signature", exact: true }).click();

    const signatureRow = signaturePanel.locator("tbody tr").filter({ hasText: "Browser Smoke Signature" });
    await signatureRow.waitFor();
    // Filter by search, state and scope without changing the persisted catalog.
    const signatureSearch = signaturePanel.getByRole("searchbox", { name: "Search signatures" });
    const signatureStatusFilter = signaturePanel.getByRole("combobox", { name: "Signature status" });
    assert.equal(await signaturePanel.getByRole("combobox", { name: "Domain scope" }).count(), 0,
      "the signature scope filter must stay hidden");
    await signatureSearch.fill("not-present-in-catalog");
    await signaturePanel.getByText("No signatures match the selected filters.").waitFor({ state: "visible" });
    await signatureSearch.fill("Browser Smoke Signature");
    await signatureRow.waitFor({ state: "visible" });
    await signatureStatusFilter.selectOption("inactive");
    await signatureRow.waitFor({ state: "hidden" });
    await signatureStatusFilter.selectOption("active");
    await signatureRow.waitFor({ state: "visible" });
    await signatureStatusFilter.selectOption("all");
    await signatureSearch.fill("");
    // Preview must retrieve the saved current version without changing it.
    await signatureRow.getByRole("button", { name: "Preview", exact: true }).click();
    const catalogPreview = page.locator('[x-data="previewModal"]');
    await catalogPreview.waitFor({ state: "visible" });
    assert.match(await page.locator("#signature-preview-frame").getAttribute("srcdoc"), /Browser smoke version 1/,
      "catalog preview must show the persisted current signature version");
    await page.keyboard.press("Escape");
    await catalogPreview.waitFor({ state: "hidden" });
    // Status change uses the same confirmation pattern as other administrator actions.
    const signatureBadge = signatureRow.getByRole("button", { name: "Disable signature Browser Smoke Signature" });
    await signatureBadge.click();
    const statusConfirm = page.locator('[x-data="confirmModal"]');
    await statusConfirm.getByRole("button", { name: "Confirm", exact: true }).click();
    await signatureRow.getByRole("button", { name: "Enable signature Browser Smoke Signature" }).waitFor();
    await signatureRow.getByRole("button", { name: "Enable signature Browser Smoke Signature" }).click();
    await statusConfirm.getByRole("button", { name: "Confirm", exact: true }).click();
    await signatureBadge.waitFor({ state: "visible" });
    await signatureRow.getByRole("button", { name: "Edit", exact: true }).click();
    const signatureEditEditor = signaturePanel.locator("#signature-template-editor .ck-editor__editable");
    await signatureEditEditor.waitFor({ state: "visible" });
    // The editor instance stays mounted between dialogs. Do not mistake the
    // previous instance's HTML for the asynchronously retrieved saved version.
    await page.waitForFunction(() => {
      const html = document.querySelector("#signature-html-source")?.value || "";
      return /font-family:\s*Cambria/i.test(html) && /font-size:\s*17\.5pt/i.test(html);
    });
    assert.match(await signatureEditEditor.innerHTML(), /Browser smoke version 1/,
      "editing an existing signature must load the latest stored HTML version");
    const reloadedHtml = await signaturePanel.locator("#signature-html-source").inputValue();
    assert.equal(reloadedHtml, exactDraft, "saving in source mode must preserve exact spelling");
    assert.equal(await catalogEditor.locator(".ck-source-editing-area").count(), 0);
    assert.match(reloadedHtml, /font-family:\s*Cambria/i,
      "the stored font family must survive closing and reopening the signature editor");
    assert.match(reloadedHtml, /font-size:\s*17\.5pt/i,
      "stored decimal pt size must survive closing and reopening");
    await signatureEditEditor.click();
    await signatureEditEditor.press("Control+A");
    assert.match(await fontFamilyControl.inputValue(), /Cambria/i,
      "font family input must reflect a previously stored selection");
    assert.match(await fontSizeControl.inputValue(), /17\.5/i,
      "font size input must reflect a previously stored custom value");
    const versionSelector = signaturePanel.locator('select[x-model="selectedVersionId"]');
    // Versions load from a separate asynchronous API request. The editor
    // could still display data from its previous instance; wait for the
    // actual history response before asserting the exact version count.
    await versionSelector.locator("option").first().waitFor({ state: "attached" });
    assert.equal(await versionSelector.locator("option").count(), 1,
      "newly created signature must expose its first version in version history");
    const storedVersion = await page.evaluate(async () => {
      const state = Alpine.$data(document.querySelector('[x-data="signatureManager"]'));
      const response = await fetch("/api/admin/signatures/" + encodeURIComponent(state.form.id)
        + "/versions/" + encodeURIComponent(state.selectedVersionId));
      return { status: response.status, version: await response.json() };
    });
    assert.equal(storedVersion.status, 200, "saved signature HTML must be retrievable from the backend");
    assert.match(storedVersion.version.html_content, /font-family:\s*Cambria/i);
    assert.match(storedVersion.version.html_content, /font-size:\s*17\.5pt/i);

    // Clicking the editor must focus the editable surface. A surrounding label used
    // to redirect clicks to the version selector, making typing possible only after tabbing.
    const selectedVersionBeforeEditorClick = await versionSelector.inputValue();
    await signatureEditEditor.click();
    assert.equal(await signatureEditEditor.evaluate(element =>
      element === document.activeElement || element.contains(document.activeElement)
    ), true, "clicking the signature editor must focus the editor instead of version history");
    assert.equal(await versionSelector.inputValue(), selectedVersionBeforeEditorClick,
      "clicking the signature editor must not activate or change version history");

    // The global preview overlay must be above the floating signature editor. A
    // lower stacking layer previously exposed editor/version controls underneath.
    const signaturePreviewModal = page.locator('[x-data="previewModal"]');
    await page.evaluate(() => {
      window.dispatchEvent(new CustomEvent("open-preview", {
        detail: { html: '<p>Browser smoke preview overlay</p><span style="color:#123456;background:#fedcba">Authored</span>' + document.querySelector("#signature-html-source").value, rendered: true }
      }));
    });
    await signaturePreviewModal.waitFor({ state: "visible" });
    const frame = page.locator("#signature-preview-frame");
    const previewTheme = page.locator("#preview-theme-controls");
    const previewThemeButton = page.locator("#preview-theme-cycle");
    const editorTheme = await catalogEditor.locator(".ck-editor").getAttribute("data-editor-theme");
    assert.equal(await previewTheme.innerText(), "", "preview theme controls must show icons without text");
    assert.equal(await previewTheme.getByRole("button").count(), 1,
      "preview must have one three-state theme button");
    assert.equal(await signaturePreviewModal.getByRole("button", { name: /save/i }).count(), 0,
      "preview appearance must persist without an explicit Save button");
    const modeNames = { system: "Follow OSW theme", light: "Light mode", dark: "Dark mode" };
    const nextMode = { system: "light", light: "dark", dark: "system" };
    const iconForMode = { system: "contrast", light: "sun", dark: "moon" };
    const modeLabel = mode => `Theme: ${modeNames[mode]}. Activate for ${modeNames[nextMode[mode]]}.`;
    const inspectPreviewTheme = async (mode, persisted = true) => {
      const label = modeLabel(mode);
      assert.equal(await previewThemeButton.innerText(), "", "preview theme cycle must render only its icon");
      assert.equal(await previewThemeButton.getAttribute("aria-label"), label);
      assert.equal(await previewThemeButton.getAttribute("title"), null,
        "preview theme cycle must not expose a native tooltip");
      assert.equal(await previewThemeButton.getAttribute("aria-pressed"), null,
        "a three-state control must not announce a binary pressed state");
      await previewThemeButton.locator(`.osw-preview-theme-glyph[data-theme-icon="${mode}"]`)
        .waitFor({ state: "visible" });
      assert.equal(await previewThemeButton.locator(".osw-preview-theme-glyph:visible").count(), 1,
        "preview theme cycle must display only one icon");
      assert.equal(await previewThemeButton.locator(".osw-preview-theme-glyph:visible")
        .getAttribute("data-theme-icon"), mode);
      const iconStyle = await previewThemeButton.locator(".osw-preview-theme-glyph").evaluate(glyph => {
        const style = getComputedStyle(glyph);
        return { maskImage: style.maskImage || style.webkitMaskImage, width: style.width,
          height: style.height, color: style.backgroundColor };
      });
      assert.ok(iconStyle.maskImage.includes(iconForMode[mode] + ".svg"),
        "preview theme cycle must use the matching locally hosted Tabler icon");
      assert.deepEqual([iconStyle.width, iconStyle.height], ["18px", "18px"]);
      assert.notEqual(iconStyle.color, "rgba(0, 0, 0, 0)");
      const effectiveTheme = mode === "system"
        ? await page.locator("html").getAttribute("data-theme") : mode;
      await page.waitForFunction(value => document.querySelector("#signature-preview-frame")
        .srcdoc.includes('data-preview-theme="' + value + '"'), effectiveTheme);
      assert.equal(await page.locator("#preview-simulation").isVisible(), effectiveTheme === "dark");
      const storedTheme = await page.evaluate(() => localStorage.getItem("opensigweave.preview-theme.v1"));
      if (persisted) assert.equal(storedTheme, mode, "preview theme cycle must persist immediately");
      else assert.ok(storedTheme === null || storedTheme === "system", "Follow OSW theme must be the default");
      assert.equal(await catalogEditor.locator(".ck-editor").getAttribute("data-editor-theme"), editorTheme,
        "preview theme changes must not affect the independent editor theme");
      assert.equal(await page.locator("#signature-html-source").inputValue(), reloadedHtml,
        "preview appearance changes must not modify signature HTML");
    };
    await inspectPreviewTheme("system", false);
    for (const [activation, mode] of [["Enter", "light"], ["Space", "dark"], ["click", "system"]]) {
      if (activation === "click") await previewThemeButton.click();
      else await previewThemeButton.press(activation);
      await inspectPreviewTheme(mode);
    }
    for (const [mode, clicks] of [["dark", 2], ["light", 2]]) {
      for (let click = 0; click < clicks; click++) await previewThemeButton.click();
      await inspectPreviewTheme(mode);
      await page.waitForFunction(value => document.querySelector("#signature-preview-frame")
        .srcdoc.includes('data-preview-theme="' + value + '"'), mode);
      const canvas = page.frameLocator("#signature-preview-frame").locator('html[data-preview-theme="' + mode + '"] body');
      assert.equal(await canvas.evaluate(el => getComputedStyle(el).backgroundColor),
        mode === "dark" ? "rgb(23, 23, 25)" : "rgb(255, 255, 255)");
      assert.deepEqual(await canvas.getByText("Authored", { exact: true }).evaluate(el => {
        const style = getComputedStyle(el);
        return [style.color, style.backgroundColor];
      }), ["rgb(18, 52, 86)", "rgb(254, 220, 186)"]);
      assert.equal(await frame.getAttribute("sandbox"), "");
      assert.equal(await frame.evaluate(el => el.contentDocument), null);
      assert.equal(await page.locator("#preview-simulation").isVisible(), mode === "dark");
      assert.equal(await catalogEditor.locator(".ck-editor").getAttribute("data-editor-theme"), editorTheme);
      assert.equal(await page.locator("#signature-html-source").inputValue(), reloadedHtml);
    }
    await previewThemeButton.click();
    const restoredAppearanceContext = await browser.newContext({
      storageState: await page.context().storageState()
    });
    const restoredAppearancePage = await restoredAppearanceContext.newPage();
    try {
      await restoredAppearancePage.goto(baseURL + "/admin/signatures");
      await restoredAppearancePage.waitForFunction(() => {
        const preview = document.querySelector('[x-data="previewModal"]');
        return typeof window.Alpine?.$data(preview)?.open === "function";
      });
      await restoredAppearancePage.evaluate(() => window.dispatchEvent(new CustomEvent("open-preview", {
        detail: { html: "<p>Restored appearance</p>", rendered: true }
      })));
      const restoredPreview = restoredAppearancePage.locator('[x-data="previewModal"]');
      await restoredPreview.waitFor({ state: "visible" });
      await restoredAppearancePage.waitForFunction(() => document.querySelector("#signature-preview-frame")
        .srcdoc.includes('data-preview-theme="dark"')
        && document.querySelector("#preview-theme-cycle")?.getAttribute("aria-label")
          === "Theme: Dark mode. Activate for Follow OSW theme.");
      const restoredPreferences = await restoredAppearancePage.evaluate(() => ({
        theme: localStorage.getItem("opensigweave.preview-theme.v1"),
        zoomReference: Number(localStorage.getItem("opensigweave.email-canvas-reference-dpr.v1")),
        dpr: window.devicePixelRatio,
        factor: window.OpenSigWeaveEmailZoom.factor(),
        srcdoc: document.querySelector("#signature-preview-frame").srcdoc
      }));
      assert.equal(restoredPreferences.theme, "dark", "preview theme must restore on a fresh page");
      assert.equal(restoredPreferences.zoomReference, restoredPreferences.dpr,
        "preview zoom calibration must restore on a fresh page");
      assert.ok(Math.abs(restoredPreferences.factor - 1) < 0.001);
      assert.match(restoredPreferences.srcdoc, /--osw-email-content-zoom:\s*1/);
    } finally {
      await restoredAppearanceContext.close();
    }
    await previewThemeButton.click();
    const previewLayering = await page.evaluate(() => {
      const preview = document.querySelector('[x-data="previewModal"]');
      const editor = document.querySelector('[x-data="signatureManager"] [x-show="editing"][role="dialog"]');
      // All dialogs now use a shared fixed overlay root, so stacking belongs
      // to that root rather than the inner editor shell.
      const editorRoot = editor.closest(".osw-modal-root");
      const topmost = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
      return {
        preview: Number.parseInt(getComputedStyle(preview).zIndex, 10),
        editor: Number.parseInt(getComputedStyle(editorRoot).zIndex, 10),
        previewOnTop: !!topmost && preview.contains(topmost),
        srcdoc: document.querySelector("#signature-preview-frame")?.getAttribute("srcdoc") || ""
      };
    });
    assert.ok(previewLayering.preview > previewLayering.editor,
      "signature preview must be layered above the floating signature editor: " + JSON.stringify(previewLayering));
    assert.equal(previewLayering.previewOnTop, true,
      "preview must be the topmost rendered dialog at the viewport center");
    assert.match(previewLayering.srcdoc, /Browser smoke preview overlay/,
      "signature preview iframe must receive the requested HTML");
    assert.match(previewLayering.srcdoc, /font-family:\s*Cambria/i,
      "signature preview must retain the configured font family");
    assert.match(previewLayering.srcdoc, /font-size:\s*17\.5pt/i,
      "signature preview must retain the custom point size");
    await page.keyboard.press("Escape");
    await signaturePreviewModal.waitFor({ state: "hidden" });
    await signatureEditEditor.click();
    assert.equal(await signatureEditEditor.evaluate(element =>
      element === document.activeElement || element.contains(document.activeElement)
    ), true, "editor must regain focus directly after closing the preview");

    // Exercise the real CKEditor upload paths, not only the backend endpoint.
    // These fixtures are valid 1x1 images so Chromium and CKEditor both process them as images.
    const imageFixtures = {
      png: {
        name: "browser-smoke-drag.png",
        type: "image/png",
        base64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC",
      },
      jpeg: {
        name: "browser-smoke-paste.jpg",
        type: "image/jpeg",
        base64: "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAABAAEDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDi6KKK+ZP3E//Z",
      },
      webp: {
        name: "browser-smoke-toolbar.webp",
        type: "image/webp",
        base64: "UklGRjwAAABXRUJQVlA4IDAAAADQAQCdASoBAAEAAUAmJaACdLoB+AADsAD+8ut//NgVzXPv9//S4P0uD9Lg/9KQAAA=",
      },
    };
    const waitForImageUpload = () => page.waitForResponse(response =>
      response.request().method() === "POST"
      && response.url().endsWith("/api/admin/signature-assets")
      && response.status() === 201
    );

    // 1) Emulate an external file-manager drop through Chromium's drag protocol.
    // Browsers deliberately strip script-injected Files from a DOM-source drag,
    // so dragTo() cannot test a real external file drop. CDP dispatches trusted
    // OS-style drag events containing the on-disk PNG file instead.
    const dragFixtureDirectory = fs.mkdtempSync("/tmp/opensigweave-file-drop-");
    const dragFixturePath = dragFixtureDirectory + "/" + imageFixtures.png.name;
    fs.writeFileSync(dragFixturePath, Buffer.from(imageFixtures.png.base64, "base64"));
    await signatureEditEditor.evaluate(element => {
      element.addEventListener("drop", event => {
        window.__signatureNativeFileDrop = {
          isTrusted: event.isTrusted,
          fileNames: Array.from(event.dataTransfer.files, file => file.name),
        };
      }, { capture: true, once: true });
    });
    const dropBounds = await signatureEditEditor.boundingBox();
    assert.ok(dropBounds, "signature editor must have a visible drop surface");
    const dragPoint = {
      x: Math.round(dropBounds.x + Math.min(80, dropBounds.width / 2)),
      y: Math.round(dropBounds.y + Math.min(40, dropBounds.height / 2)),
    };
    const dragData = {
      items: [],
      files: [dragFixturePath],
      dragOperationsMask: 1, // copy
    };
    const dragClient = await page.context().newCDPSession(page);
    let dragAssetPath;
    try {
      const dragUpload = waitForImageUpload();
      // Retain the response waiter without masking a native-drop assertion.
      void dragUpload.catch(() => {});
      await dragClient.send("Input.dispatchDragEvent", {
        type: "dragEnter", ...dragPoint, data: dragData,
      });
      await dragClient.send("Input.dispatchDragEvent", {
        type: "dragOver", ...dragPoint, data: dragData,
      });
      await dragClient.send("Input.dispatchDragEvent", {
        type: "drop", ...dragPoint, data: dragData,
      });
      const nativeDrop = await page.evaluate(() => window.__signatureNativeFileDrop);
      assert.equal(nativeDrop?.isTrusted, true,
        "OS-style file drop must reach CKEditor as a browser-trusted drop");
      assert.deepEqual(nativeDrop.fileNames, [imageFixtures.png.name],
        "OS-style file drop must deliver the real PNG file to CKEditor");
      await dragUpload;
      // CDP's external-file dispatch can evict the response body from the
      // inspector cache. Check the persisted URL in CKEditor's rendered DOM
      // instead of depending on Playwright's Network.getResponseBody().
      const insertedImage = signatureEditEditor.locator('img[src*="/signature-assets/"]').first();
      await insertedImage.waitFor({ state: "visible" });
      dragAssetPath = new URL(await insertedImage.getAttribute("src"), baseURL).pathname;
    } finally {
      await dragClient.detach();
      fs.rmSync(dragFixtureDirectory, { recursive: true, force: true });
    }
    await page.waitForFunction(path =>
      document.querySelector("#signature-html-source").value.includes(path), dragAssetPath);
    await signatureEditEditor.click();
    await page.keyboard.press("Control+End");
    await page.keyboard.type(" ");

    // 2) Clipboard image paste. CKEditor routes clipboard image files through the same upload adapter.
    const pasteUpload = waitForImageUpload();
    await signatureEditEditor.evaluate((element, fixture) => {
      const binary = atob(fixture.base64);
      const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
      const transfer = new DataTransfer();
      transfer.items.add(new File([bytes], fixture.name, { type: fixture.type }));
      element.dispatchEvent(new ClipboardEvent("paste", {
        bubbles: true,
        cancelable: true,
        clipboardData: transfer,
      }));
    }, imageFixtures.jpeg);
    const pasteUploadResponse = await pasteUpload;
    const pasteAssetPath = (await pasteUploadResponse.json()).url;
    await page.waitForFunction(path =>
      document.querySelector("#signature-html-source").value.includes(path), pasteAssetPath);
    await signatureEditEditor.click();
    await page.keyboard.press("Control+End");
    await page.keyboard.type(" ");

    // 3) The normal CKEditor upload-image control. Exercise the actual browser file
    // chooser instead of depending on CKEditor's private DOM classes for its hidden input.
    const signatureToolbar = signaturePanel.locator("#signature-template-editor .ck-toolbar");
    const toolbarUploadButton = signatureToolbar.getByRole("button", { name: /image/i }).first();
    await toolbarUploadButton.waitFor({ state: "visible" });
    // Put the caret after the previously pasted image. Otherwise CKEditor can keep
    // the image object selected and a subsequent image action may operate on that
    // selection instead of inserting at a fresh text position.
    await signatureEditEditor.click();
    await page.keyboard.press("Control+End");
    const fileChooserPromise = page.waitForEvent("filechooser");
    const toolbarUpload = waitForImageUpload();
    await toolbarUploadButton.click();
    const fileChooser = await fileChooserPromise;
    await fileChooser.setFiles({
      name: imageFixtures.webp.name,
      mimeType: imageFixtures.webp.type,
      buffer: Buffer.from(imageFixtures.webp.base64, "base64"),
    });
    const toolbarUploadResponse = await toolbarUpload;
    const toolbarAssetPath = (await toolbarUploadResponse.json()).url;
    await page.waitForFunction(path =>
      document.querySelector("#signature-html-source").value.includes(path)
    , toolbarAssetPath);

    const assetPaths = [dragAssetPath, pasteAssetPath, toolbarAssetPath];
    assert.equal(new Set(assetPaths).size, 3, "three distinct images must produce three asset URLs");
    await signatureEditEditor.locator('img[src*="/signature-assets/"]').nth(2).waitFor();
    // A 1×1-pixel fixture is already selected after insertion; its resize handles
    // cover the entire image and intercept simulated pointer clicks.
    const imageResizeControl = page.getByRole("button", { name: /resize image/i }).first();
    await imageResizeControl.waitFor({ state: "visible" });
    await imageResizeControl.click();
    await page.getByText("120 px", { exact: true }).first().click();
    await page.waitForFunction(() => /120(?:px)?/.test(document.querySelector("#signature-html-source").value));
    assert.equal(await signatureEditEditor.locator('img[src*="/signature-assets/"]').count(), 3,
      "drag, paste and toolbar upload must all insert images into the signature");

    await page.waitForFunction(paths => {
      const value = document.querySelector("#signature-html-source").value;
      return paths.every(path => value.includes(path));
    }, assetPaths);
    const uploadedSourceHtml = await signaturePanel.locator("#signature-html-source").inputValue();
    for (const assetPath of assetPaths) {
      assert.match(assetPath, /^\/signature-assets\/[0-9a-f]{64}\.(?:png|jpg|webp)$/);
      assert.ok(uploadedSourceHtml.includes(baseURL + assetPath),
        "saved editor HTML must use an absolute OpenSigWeave asset URL: " + assetPath);
    }
    assert.doesNotMatch(uploadedSourceHtml, /src=["'](?:data:|blob:)/i,
      "signature HTML must not persist data: or blob: image URLs");

    // Import a managed image through the new CKEditor toolbar action, without
    // relying on public internet access in CI. Backend SSRF checks have unit tests.
    checkpoint("image URL toolbar import: validation, insertion, preview and persistence");
    const urlImportToolbarButton = signatureToolbar.getByRole("button", {
      name: "Import Image from URL", exact: true
    });
    await urlImportToolbarButton.waitFor({ state: "visible" });
    assert.equal(await urlImportToolbarButton.isEnabled(), true);
    const previousViewport = page.viewportSize();
    await page.setViewportSize({ width: 390, height: 780 });
    await urlImportToolbarButton.waitFor({ state: "hidden" });
    const mobileUrlImportButton = signatureDialog.getByRole("button", {
      name: "Import Image from URL", exact: true
    });
    await mobileUrlImportButton.waitFor({ state: "visible" });
    assert.equal(await mobileUrlImportButton.isEnabled(), true,
      "mobile image URL import action must remain enabled");
    await mobileUrlImportButton.scrollIntoViewIfNeeded();
    const buttonFits = await mobileUrlImportButton.evaluate(button => {
      const rect = button.getBoundingClientRect();
      return rect.left >= 0 && rect.right <= window.innerWidth;
    });
    assert.equal(buttonFits, true, "mobile image URL import action must fit narrow screens");
    await page.setViewportSize(previousViewport);
    await urlImportToolbarButton.waitFor({ state: "visible" });

    let remoteImportRequests = 0;
    await page.route("**/api/admin/signature-assets/import-url", async route => {
      remoteImportRequests += 1;
      const { url } = route.request().postDataJSON();
      if (url === "https://example.org/logo.png") {
        await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ url: dragAssetPath }) });
      } else {
        await route.fulfill({ status: 422, contentType: "application/json", body: JSON.stringify({ detail: "Unsupported remote image type" }) });
      }
    });
    // The 720px canvas can end in an image widget. Ctrl+End may keep the
    // image selected rather than placing an insertion caret after it.
    // Use CKEditor's model range, not a pointer click, for this test setup.
    await page.evaluate(() => document.getElementById("signature-template-editor")
      .__openSigWeaveEditor.moveCaretToEnd());
    await page.keyboard.type("BEFOREAFTER");
    assert.equal(await signatureEditEditor.locator('img[src*="/signature-assets/"]').count(), 3,
      "placing the URL-import caret must preserve the three existing images");
    for (let index = 0; index < 5; index++) await page.keyboard.press("ArrowLeft");
    await urlImportToolbarButton.click();
    const imageImportDialog = signaturePanel.getByRole("dialog", { name: "Import Image from URL" });
    await assertFloatingDialog(imageImportDialog, "image URL importer");
    await assertModalLayout(page, imageImportDialog, "image-url-import");
    assert.equal(await signatureDialog.locator('input[placeholder="https://example.com/logo.png"]').count(), 0,
      "obsolete URL input must not remain below the editor");
    const imageImportInput = imageImportDialog.getByRole("textbox", { name: "Image URL" });
    await imageImportInput.fill("http://127.0.0.1/internal.png");
    await imageImportDialog.getByRole("button", { name: "Import image" }).click();
    assert.equal(remoteImportRequests, 0, "non-HTTPS images must be rejected before the fetch");
    await imageImportInput.fill("https://example.org/not-an-image.png");
    await imageImportDialog.getByRole("button", { name: "Import image" }).click();
    await page.waitForFunction(() => document.querySelector("#signature-image-import-url")?.disabled === false);
    assert.equal(remoteImportRequests, 1, "invalid image response must reach the importer");
    assert.equal(await signatureEditEditor.locator('img[src*="/signature-assets/"]').count(), 3,
      "failed imports must not add an image");
    await imageImportInput.fill("https://example.org/logo.png");
    await imageImportDialog.getByRole("button", { name: "Import image" }).click();
    await imageImportDialog.waitFor({ state: "hidden" });
    await page.unroute("**/api/admin/signature-assets/import-url");
    assert.equal(remoteImportRequests, 2, "successful URL import must reuse the server endpoint");
    await signatureEditEditor.locator('img[src*="/signature-assets/"]').nth(3).waitFor();
    const urlImportedHtml = await signatureEditEditor.innerHTML();
    assert.ok(urlImportedHtml.lastIndexOf("BEFORE") < urlImportedHtml.lastIndexOf(dragAssetPath)
      && urlImportedHtml.lastIndexOf(dragAssetPath) < urlImportedHtml.lastIndexOf("AFTER"),
      "URL image must be inserted at the previously saved cursor position");
    assert.equal(await signatureEditEditor.locator('img[src*="/signature-assets/"]').count(), 4);
    const urlImportedSource = await signaturePanel.locator("#signature-html-source").inputValue();
    assert.ok(urlImportedSource.includes(baseURL + dragAssetPath),
      "URL-imported image must be persisted as a managed absolute URL");
    await page.evaluate(() => {
      window.dispatchEvent(new CustomEvent("open-preview", {
        detail: { html: document.querySelector("#signature-html-source").value, rendered: true }
      }));
    });
    const importedPreview = page.locator('[x-data="previewModal"]');
    await importedPreview.waitFor({ state: "visible" });
    assert.ok((await page.locator("#signature-preview-frame").getAttribute("srcdoc")).includes(dragAssetPath),
      "URL-imported image must appear in signature preview HTML");
    await page.keyboard.press("Escape");
    await importedPreview.waitFor({ state: "hidden" });

    // Save the image-bearing HTML as version 2 and then reopen it from storage.
    await signaturePanel.getByRole("button", { name: "Save Signature", exact: true }).click();
    await page.waitForFunction(() => {
      const row = [...document.querySelectorAll('[x-data="signatureManager"] tbody tr')]
        .find(item => item.textContent.includes("Browser Smoke Signature"));
      return row && row.querySelector('td[data-label="Versions"]')?.textContent.trim() === "2";
    });
    await signatureRow.getByRole("button", { name: "Edit", exact: true }).click();
    const persistedImageEditor = signaturePanel.locator("#signature-template-editor .ck-editor__editable");
    await persistedImageEditor.locator('img[src*="/signature-assets/"]').nth(2).waitFor();
    const persistedImageSrcs = await persistedImageEditor.locator('img[src*="/signature-assets/"]').evaluateAll(
      images => images.map(image => image.getAttribute("src"))
    );
    assert.equal(persistedImageSrcs.length, 4, "uploaded and URL-imported images must survive save and reopen");
    for (const src of persistedImageSrcs) {
      assert.ok(src.startsWith(baseURL + "/signature-assets/"), "persisted image URL must remain absolute");
      assert.doesNotMatch(src, /^(?:data:|blob:)/i);
    }

    // Mail clients do not have an administrator session, so every persisted asset must
    // remain fetchable from an anonymous browser context.
    const anonymousContext = await browser.newContext();
    try {
      const anonymousPage = await anonymousContext.newPage();
      for (const src of persistedImageSrcs) {
        const response = await anonymousPage.request.get(src);
        assert.equal(response.status(), 200, "signature asset must be public without an admin session");
        assert.match(response.headers()["content-type"] || "", /^image\/(?:png|jpeg|webp)$/);
        assert.match(response.headers()["cache-control"] || "", /public/);
      }
    } finally {
      await anonymousContext.close();
    }

    const csrfToken = await page.locator("body").getAttribute("data-csrf-token");
    assert.ok(csrfToken, "administrator page must expose a CSRF token");
    const signatureCatalog = await (await page.request.get(baseURL + "/api/admin/signatures")).json();
    const imageSignature = signatureCatalog.find(item => item.name === "Browser Smoke Signature");
    assert.ok(imageSignature, "image-bearing signature must exist in the catalog");

    // A second signature may reuse an immutable asset. Removing image references from
    // the first signature must never delete that shared file.
    const sharedCreateResponse = await page.request.post(baseURL + "/api/admin/signatures", {
      headers: { "X-CSRF-Token": csrfToken },
      data: {
        name: "Browser Smoke Shared Asset",
        domain_ids: [],
        is_active: true,
        html_content: '<p>Shared asset <img src="' + persistedImageSrcs[0] + '" alt="Shared asset"></p>',
      },
    });
    assert.equal(sharedCreateResponse.status(), 201, await sharedCreateResponse.text());
    const sharedSignature = await sharedCreateResponse.json();

    await persistedImageEditor.fill("Browser smoke version 3 without image references");
    await signaturePanel.getByRole("button", { name: "Save Signature", exact: true }).click();
    await page.waitForFunction(() => {
      const row = [...document.querySelectorAll('[x-data="signatureManager"] tbody tr')]
        .find(item => item.textContent.includes("Browser Smoke Signature"));
      return row && row.querySelector('td[data-label="Versions"]')?.textContent.trim() === "3";
    });

    const stillPublic = await page.request.get(persistedImageSrcs[0]);
    assert.equal(stillPublic.status(), 200,
      "removing an image reference must not delete an immutable shared asset");
    const sharedVersionResponse = await page.request.get(
      baseURL + "/api/admin/signatures/" + encodeURIComponent(sharedSignature.id)
      + "/versions/" + encodeURIComponent(sharedSignature.version_id)
    );
    assert.equal(sharedVersionResponse.status(), 200);
    assert.ok((await sharedVersionResponse.json()).html_content.includes(persistedImageSrcs[0]),
      "another signature must keep its shared image reference intact");

    // Older versions must still render their images after a newer version removes them.
    await signatureRow.getByRole("button", { name: "Edit", exact: true }).click();
    const historicalEditor = signaturePanel.locator("#signature-template-editor .ck-editor__editable");
    const historicalVersionSelector = signaturePanel.locator('select[x-model="selectedVersionId"]');
    await page.waitForFunction(() =>
      document.querySelectorAll('[x-data="signatureManager"] select[x-model="selectedVersionId"] option').length === 3
    );
    assert.equal(await historicalVersionSelector.locator("option").count(), 3,
      "signature must expose all three stored versions");
    const versionTwoId = await historicalVersionSelector.locator("option").evaluateAll(options => {
      const option = options.find(item => (item.textContent || "").trim().startsWith("v2"));
      return option ? option.value : "";
    });
    assert.ok(versionTwoId, "image-bearing version 2 must remain available");
    await historicalVersionSelector.selectOption(versionTwoId);
    await historicalEditor.locator('img[src*="/signature-assets/"]').nth(3).waitFor();
    assert.equal(await historicalEditor.locator('img[src*="/signature-assets/"]').count(), 4,
      "historical version must retain both uploaded and URL-imported images");
    assert.equal(await urlImportToolbarButton.isDisabled(), true,
      "image URL import must be disabled when browsing a read-only historical version");

    checkpoint("signature image upload/persistence: complete");
    checkpoint("signature create/update: complete");

    // The image test leaves version 2 in history and creates version 3 without image
    // references. Close its editor before starting the independent history/restore flow.
    await dismissAndDiscard(signatureDialog);
    await signatureDialog.waitFor({ state: "hidden" });

    // Re-open the signature and exercise immutable history, historical preview and restore.
    await signatureRow.getByRole("button", { name: "Edit", exact: true }).click();
    await page.waitForFunction(() =>
      document.querySelectorAll('[x-data="signatureManager"] select[x-model="selectedVersionId"] option').length === 3
    );
    assert.equal(await versionSelector.locator("option").count(), 3,
      "image persistence workflow must retain versions 1, 2 and current version 3");
    await signatureDialog.getByText("Current version:", { exact: false }).waitFor();
    assert.match(await signatureDialog.getByText("Current version:", { exact: false }).innerText(), /v3/,
      "the current signature version must be clearly identified");

    const versionOneOption = versionSelector.locator("option").filter({ hasText: /^v1(?:\s|·|$)/ }).first();
    const versionOneId = await versionOneOption.getAttribute("value");
    assert.ok(versionOneId, "version 1 must remain selectable after creating version 2");
    await versionSelector.selectOption(versionOneId);
    await page.waitForFunction(() =>
      document.querySelector("#signature-template-editor .ck-editor__editable")?.innerHTML.includes("Browser smoke version 1")
    );
    assert.match(await signatureEditEditor.innerHTML(), /Browser smoke version 1/,
      "selecting an old version must load its immutable HTML snapshot");
    assert.equal(await signatureEditEditor.getAttribute("contenteditable"), "false",
      "previewing an old version must lock the editor against accidental edits");
    assert.equal(await signatureDialog.locator("#signature-html-source").isDisabled(), true,
      "historical source HTML must also be locked");
    await checkEditorModes(page, "signature-template-editor", "signature-html-source", true);
    const historicalStatus = signatureDialog.getByText("Previewing", { exact: false });
    await historicalStatus.waitFor();
    assert.match(await historicalStatus.innerText(), /v1\s*\(current:\s*v3\)/i,
      "previewing an old version must identify the selected and current versions");

    let versionHistory = await (await page.request.get(
      baseURL + "/api/admin/signatures/" + encodeURIComponent((await (await page.request.get(baseURL + "/api/admin/signatures")).json())
        .find(item => item.name === "Browser Smoke Signature").id) + "/versions"
    )).json();
    assert.deepEqual(versionHistory.map(item => item.version_number), [3, 2, 1]);
    assert.deepEqual(versionHistory.map(item => item.is_current), [true, false, false],
      "previewing version 1 must not change the current version");

    // Saving metadata while previewing old HTML may not implicitly restore it.
    await signatureDialog.getByRole("button", { name: "Save Signature", exact: true }).click();
    await signatureDialog.waitFor({ state: "hidden" });
    await signatureRow.getByRole("button", { name: "Edit", exact: true }).click();
    await page.waitForFunction(() =>
      document.querySelectorAll('[x-data="signatureManager"] select[x-model="selectedVersionId"] option').length === 3
    );
    versionHistory = await (await page.request.get(
      baseURL + "/api/admin/signatures/" + encodeURIComponent((await (await page.request.get(baseURL + "/api/admin/signatures")).json())
        .find(item => item.name === "Browser Smoke Signature").id) + "/versions"
    )).json();
    assert.deepEqual(versionHistory.map(item => item.version_number), [3, 2, 1],
      "saving after historical preview must not create or activate another version");
    assert.deepEqual(versionHistory.map(item => item.is_current), [true, false, false]);
    await versionSelector.selectOption(versionOneId);

    const restoreResponse = page.waitForResponse(response =>
      response.request().method() === "POST"
      && response.url().endsWith("/versions/" + versionOneId + "/restore")
      && response.status() === 201
    );
    await signatureDialog.getByRole("button", { name: "Restore selected version", exact: true }).click();
    await restoreResponse;
    await page.waitForFunction(() =>
      document.querySelectorAll('[x-data="signatureManager"] select[x-model="selectedVersionId"] option').length === 4
    );
    assert.equal(await versionSelector.locator("option").count(), 4,
      "restoring version 1 must create version 4 and retain versions 1 through 3");
    assert.match(await signatureDialog.getByText("Current version:", { exact: false }).innerText(), /v4/,
      "restored snapshot must become a new current version");
    assert.match(await signatureEditEditor.innerHTML(), /Browser smoke version 1/,
      "restored version 3 must contain the selected historical snapshot");

    const restoredSignatureRecord = (await (await page.request.get(baseURL + "/api/admin/signatures")).json())
      .find(item => item.name === "Browser Smoke Signature");
    versionHistory = await (await page.request.get(
      baseURL + "/api/admin/signatures/" + encodeURIComponent(restoredSignatureRecord.id) + "/versions"
    )).json();
    assert.deepEqual(versionHistory.map(item => item.version_number), [4, 3, 2, 1]);
    assert.deepEqual(versionHistory.map(item => item.is_current), [true, false, false, false]);

    await dismissAndDiscard(signatureDialog);
    await page.reload();
    await page.getByRole("button", { name: "Admin", exact: true }).click();
    await page.getByRole("button", { name: "Signatures", exact: true }).click();
    const reloadedSignatureRow = signaturePanel.locator("tbody tr").filter({ hasText: "Browser Smoke Signature" });
    await reloadedSignatureRow.waitFor();
    await reloadedSignatureRow.getByRole("button", { name: "Edit", exact: true }).click();
    await page.waitForFunction(() =>
      document.querySelectorAll('[x-data="signatureManager"] select[x-model="selectedVersionId"] option').length === 4
    );
    assert.equal(await versionSelector.locator("option").count(), 4,
      "signature version history must survive a full page reload");
    assert.match(await signatureDialog.getByText("Current version:", { exact: false }).innerText(), /v4/,
      "the current version marker must survive a full page reload");
    assert.match(await signatureEditEditor.innerHTML(), /Browser smoke version 1/,
      "re-opening after reload must load the restored current snapshot");
    await dismissAndDiscard(signatureDialog);

    // HTML comments and other source-only markup must not create phantom
    // revisions when CKEditor normalizes them during opening.
    const sourceOnly = await page.evaluate(async () => {
      const response = await fetch("/api/admin/signatures", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Browser Source Only",
          html_content: "<p>Source-only markup</p><!--historical-raw-comment-->"
        })
      });
      return { status: response.status, data: await response.json() };
    });
    assert.equal(sourceOnly.status, 201, JSON.stringify(sourceOnly.data));
    await page.reload();
    await page.getByRole("button", { name: "Admin", exact: true }).click();
    await page.getByRole("button", { name: "Signatures", exact: true }).click();
    const sourceOnlyRow = signaturePanel.locator("tbody tr").filter({ hasText: "Browser Source Only" });
    await sourceOnlyRow.getByRole("button", { name: "Edit", exact: true }).click();
    await signatureEditEditor.waitFor({ state: "visible" });
    await signatureDialog.getByRole("button", { name: "Save Signature", exact: true }).click();
    await signatureDialog.waitFor({ state: "hidden" });
    const sourceOnlyHistoryResponse = await page.request.get(
      baseURL + "/api/admin/signatures/" + sourceOnly.data.id + "/versions"
    );
    assert.equal(sourceOnlyHistoryResponse.status(), 200);
    const sourceOnlyHistory = await sourceOnlyHistoryResponse.json();
    assert.deepEqual(sourceOnlyHistory.map(item => item.version_number), [1],
      "loading source-only markup through CKEditor must not auto-create a version on save");

    checkpoint("signature version history/restore: complete");

    // A timed rule is configured within Rules and overrides any regular rule while active.
    await page.getByRole("button", { name: "Rules", exact: true }).click();
    const timedRulesPanel = page.locator('[x-data="ruleManager"]');
    await timedRulesPanel.getByRole("button", { name: "+ Add Rule", exact: true }).click();
    const timedRuleDialog = timedRulesPanel.locator('[x-show="editing"][role="dialog"]');
    await assertFloatingDialog(timedRuleDialog, "timed rule editor");
    await timedRuleDialog.getByLabel("Name").fill("Browser Smoke Schedule");
    await timedRuleDialog.locator('select[x-model="form.signature_id"]').selectOption({ label: "Browser Smoke Signature" });
    await timedRuleDialog.locator('input[x-model="form.time_limited"]').check();
    const toLocalTimeValue = date => {
      const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
      return shifted.toISOString().slice(0, 16);
    };
    const scheduleNow = new Date();
    await timedRuleDialog.getByLabel("Start").fill(toLocalTimeValue(new Date(scheduleNow.getTime() - 2 * 60000)));
    await timedRuleDialog.getByLabel("End").fill(toLocalTimeValue(new Date(scheduleNow.getTime() - 3600000)));
    await timedRuleDialog.getByLabel("Priority").fill("10");
    await timedRuleDialog.getByRole("button", { name: "Save Rule" }).click();
    assert.equal(await timedRuleDialog.isVisible(), true, "invalid time ordering must leave rule editor open");
    await timedRuleDialog.getByLabel("End").fill(toLocalTimeValue(new Date(scheduleNow.getTime() + 3600000)));
    await timedRuleDialog.getByRole("button", { name: "Save Rule" }).click();
    let timedRuleRow = timedRulesPanel.locator("tbody tr").filter({ hasText: "Browser Smoke Schedule" });
    await timedRuleRow.waitFor();
    let timedRules = await (await page.request.get(baseURL + "/api/admin/rules")).json();
    let timedRule = timedRules.find(item => item.name === "Browser Smoke Schedule");
    assert.ok(timedRule, "a time-limited rule must persist as a regular rule");
    assert.equal(timedRule.priority, 10);
    assert.equal(timedRule.conditions.filter(item => item.kind === "time_window").length, 1);
    const oldWindow = timedRule.conditions.find(item => item.kind === "time_window");
    await timedRuleRow.getByRole("button", { name: "Edit" }).click();
    await timedRuleDialog.getByLabel("Priority").fill("42");
    const prioritySave = page.waitForResponse(response =>
      response.request().method() === "PUT" && /\/api\/admin\/rules\/[^/]+$/.test(new URL(response.url()).pathname));
    await timedRuleDialog.getByRole("button", { name: "Save Rule" }).click();
    assert.equal((await prioritySave).status(), 200, "priority update must succeed");
    await timedRuleDialog.waitFor({ state: "hidden" });
    const priorityResponse = await page.request.get(baseURL + "/api/admin/rules");
    assert.equal(priorityResponse.status(), 200);
    const priorityRules = await priorityResponse.json();
    const persistedPriority = priorityRules.find(item => item.id === timedRule.id);
    assert.ok(persistedPriority,
      "updated rule must remain present by stable ID; received: " +
      JSON.stringify(priorityRules.map(item => ({ id: item.id, name: item.name, priority: item.priority }))));
    assert.equal(persistedPriority.name, "Browser Smoke Schedule",
      "updating rule priority must not change the rule name");
    assert.equal(persistedPriority.priority, 42, "priority must be persisted before checking reactive UI");
    await page.waitForFunction(() => {
      const row = [...document.querySelectorAll('[x-data="ruleManager"] tbody tr')]
        .find(item => item.textContent.includes("Browser Smoke Schedule"));
      return row && row.children[1].textContent.trim() === "42";
    });
    timedRules = await (await page.request.get(baseURL + "/api/admin/rules")).json();
    timedRule = timedRules.find(item => item.name === "Browser Smoke Schedule");
    assert.equal(timedRule.priority, 42);
    assert.deepEqual(timedRule.conditions.find(item => item.kind === "time_window"), oldWindow);
    await page.reload();
    await page.getByRole("button", { name: "Rules", exact: true }).click();
    timedRuleRow = timedRulesPanel.locator("tbody tr").filter({ hasText: "Browser Smoke Schedule" });
    await timedRuleRow.waitFor();
    await timedRuleRow.getByRole("button", { name: "Delete" }).click();
    await page.locator('[x-data="confirmModal"]').getByRole("button", { name: "Confirm", exact: true }).click();
    await timedRuleRow.waitFor({ state: "detached" });
    timedRules = await (await page.request.get(baseURL + "/api/admin/rules")).json();
    assert.ok(!timedRules.some(item => item.name === "Browser Smoke Schedule"));

    // Existing schedules must remain visible and convert without creating duplicates.
    const legacyPayload = { name: "Legacy Browser Schedule", target_type: "SIGNATURE",
      signature_id: (await (await page.request.get(baseURL + "/api/admin/signatures")).json())
        .find(item => item.name === "Browser Smoke Signature").id,
      domain_id: null,
      starts_at: new Date(scheduleNow.getTime() - 120000).toISOString(),
      ends_at: new Date(scheduleNow.getTime() + 3600000).toISOString(),
      priority: 17, is_enabled: true };
    const legacyCreate = await page.evaluate(async payload => {
      const response = await fetch("/api/admin/schedules", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      return { status: response.status, body: await response.text() };
    }, legacyPayload);
    assert.equal(legacyCreate.status, 201, legacyCreate.body);
    await page.reload();
    await page.getByRole("button", { name: "Rules", exact: true }).click();
    const legacyRow = timedRulesPanel.locator("tbody tr").filter({ hasText: "Legacy Browser Schedule" });
    await legacyRow.waitFor();
    await legacyRow.getByRole("button", { name: "Edit" }).click();
    const convertedResponse = page.waitForResponse(response =>
      response.request().method() === "POST" && /\/api\/admin\/schedules\/[^/]+\/convert-rule$/.test(new URL(response.url()).pathname));
    await timedRuleDialog.getByRole("button", { name: "Save Rule" }).click();
    assert.equal((await convertedResponse).status(), 201, "legacy conversion must succeed before persistence checks");
    await timedRuleDialog.waitFor({ state: "hidden" });
    await legacyRow.waitFor();
    assert.equal((await (await page.request.get(baseURL + "/api/admin/schedules")).json())
      .some(item => item.name === "Legacy Browser Schedule"), false, "legacy schedule must be replaced atomically");
    assert.equal((await (await page.request.get(baseURL + "/api/admin/rules")).json())
      .filter(item => item.name === "Legacy Browser Schedule").length, 1);
    await legacyRow.getByRole("button", { name: "Delete" }).click();
    await page.locator('[x-data="confirmModal"]').getByRole("button", { name: "Confirm", exact: true }).click();
    await legacyRow.waitFor({ state: "detached" });

    checkpoint("scheduling lifecycle: complete");

    const uploadedAssetUrl = await page.evaluate(async () => {
      const bytes = new Uint8Array([137,80,78,71,13,10,26,10,1,2,3,4]);
      const response = await fetch("/api/admin/signature-assets", {
        method: "POST",
        headers: { "Content-Type": "image/png" },
        body: bytes
      });
      if (!response.ok) throw new Error("signature asset upload failed: " + await response.text());
      return (await response.json()).url;
    });
    assert.match(uploadedAssetUrl, /^\/signature-assets\/[0-9a-f]{64}\.png$/,
      "signature image upload must return a content-addressed public asset URL");
    const uploadedAsset = await page.request.get(baseURL + uploadedAssetUrl);
    assert.equal(uploadedAsset.status(), 200, "uploaded signature image must be publicly retrievable");

    // Exercise persistent branding and both asset upload paths. Restore defaults
    // afterwards so later smoke checks continue with the normal product identity.
    await page.getByRole("button", { name: "Branding", exact: true }).click();
    let brandingPanel = page.locator('[x-data="brandingManager"]');
    await brandingPanel.getByLabel("Application name").fill("OpenSigWeave Browser Smoke");
    await brandingPanel.locator('input[placeholder="#ff7043"]').fill("#f97316");
    const brandingFiles = brandingPanel.locator('input[type="file"]');
    const brandingLogoBytes = Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==",
      "base64"
    );
    const brandingLogoFile = { name: "logo.png", mimeType: "image/png", buffer: brandingLogoBytes };
    const brandingDarkLogoBytes = Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYPj/HwADAgH/5ncLrgAAAABJRU5ErkJggg==",
      "base64"
    );
    const icoDirectory = Buffer.alloc(16);
    icoDirectory[0] = 1;
    icoDirectory[1] = 1;
    icoDirectory.writeUInt16LE(1, 4);
    icoDirectory.writeUInt16LE(32, 6);
    icoDirectory.writeUInt32LE(brandingLogoBytes.length, 8);
    icoDirectory.writeUInt32LE(22, 12);
    const faviconBytes = Buffer.concat([Buffer.from([0, 0, 1, 0, 1, 0]), icoDirectory, brandingLogoBytes]);
    await brandingFiles.nth(0).setInputFiles(brandingLogoFile);
    await brandingFiles.nth(1).setInputFiles({ name: "dark-logo.png", mimeType: "image/png", buffer: brandingDarkLogoBytes });
    await brandingFiles.nth(2).setInputFiles({ name: "favicon.ico", mimeType: "application/octet-stream", buffer: faviconBytes });
    await page.waitForFunction(() => {
      const logo = document.querySelector('img[alt="Brand logo preview"]');
      const darkLogo = document.querySelector('img[alt="Dark mode logo preview"]');
      const favicon = document.querySelector('img[alt="Favicon preview"]');
      return logo && darkLogo && favicon
        && logo.getAttribute("src").startsWith("data:image/png;base64,")
        && darkLogo.getAttribute("src").startsWith("data:image/png;base64,")
        && favicon.getAttribute("src").startsWith("data:image/x-icon;base64,");
    });
    await assertCompactBrandingPreviews(brandingPanel, "uploaded branding previews");
    const brandingSave = brandingPanel.getByRole("button", { name: "Save Changes", exact: true });
    await Promise.all([
      page.waitForNavigation({ waitUntil: "domcontentloaded" }),
      brandingSave.click(),
    ]);
    await page.locator(".app-brand").filter({ hasText: "OpenSigWeave Browser Smoke" }).waitFor();
    const customBranding = await (await page.request.get(baseURL + "/api/admin/branding")).json();
    assert.equal(customBranding.app_name, "OpenSigWeave Browser Smoke");
    assert.equal(customBranding.app_color, "#f97316");
    assert.equal(customBranding.has_custom_logo, true, "branding update must persist the regular logo");
    assert.equal(customBranding.has_custom_dark_logo, true, "branding update must persist the dark mode logo");
    assert.equal(customBranding.has_custom_favicon, true, "branding update must persist the favicon");
    checkpoint("branding: custom assets saved");

    const customLogoResponse = await page.request.get(baseURL + "/branding/logo.png");
    const customDarkLogoResponse = await page.request.get(baseURL + "/branding/logo-dark.png");
    const customFaviconResponse = await page.request.get(baseURL + "/branding/favicon.ico");
    assert.equal(customLogoResponse.status(), 200);
    assert.equal(customDarkLogoResponse.status(), 200);
    assert.equal(customFaviconResponse.status(), 200);
    assert.deepEqual(await customLogoResponse.body(), brandingLogoBytes, "uploaded logo must be served verbatim");
    assert.deepEqual(await customDarkLogoResponse.body(), brandingDarkLogoBytes, "dark mode logo must be served separately");
    assert.deepEqual(await customFaviconResponse.body(), faviconBytes, "uploaded ICO favicon must be served verbatim");
    assert.match(customLogoResponse.headers()["cache-control"], /no-cache/, "branding logo must revalidate after updates");
    assert.match(customFaviconResponse.headers()["cache-control"], /no-cache/, "branding favicon must revalidate after updates");
    assert.match(customFaviconResponse.headers()["content-type"], /^image\/x-icon/);
    // A new src attribute does not mean that Chromium has decoded the image.
    // Wait for both the correct theme asset and natural dimensions before asserting.
    const awaitNavigationLogo = async expected => {
      await page.waitForFunction(src => {
        const img = document.querySelector('nav img[data-osw-brand-logo]');
        return img?.getAttribute('src') === src && img.complete && img.naturalWidth > 0;
      }, expected);
    };
    await awaitNavigationLogo('/branding/logo-dark.png');
    await page.locator('#theme-toggle').click();
    await awaitNavigationLogo('/branding/logo.png');
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), 'light');
    await page.locator('#theme-toggle').click();
    await awaitNavigationLogo('/branding/logo-dark.png');
    checkpoint("branding: navigation assets decoded in both themes");
    // Branding changes only primary button fills, not headings or hyperlinks.
    // The accessible button shade may be darker than the stored color to
    // preserve white-text contrast in both appearance modes.
    const appliedColors = await page.evaluate(() => {
      const root = getComputedStyle(document.documentElement);
      const button = document.querySelector("button.bg-blue-600");
      const heading = document.querySelector(".app-brand");
      const link = document.createElement("a");
      link.href = "/branding-color-regression";
      link.textContent = "Link visibility test";
      document.body.appendChild(link);
      const colors = {
        stored: root.getPropertyValue("--osw-brand-chosen").trim(),
        buttonFill: getComputedStyle(button).backgroundColor,
        expectedButtonFill: root.getPropertyValue("--osw-action-accent").trim(),
        toggleColor: getComputedStyle(document.getElementById("theme-toggle")).color,
        expectedToggleColor: root.getPropertyValue("--osw-button-accent").trim(),
        linkColor: getComputedStyle(link).color,
        expectedLinkColor: root.getPropertyValue("--osw-link").trim(),
        headingColor: getComputedStyle(heading).color,
      };
      link.remove();
      return colors;
    });
    const rgbFromHex = color => {
      const hex = color.slice(1);
      return "rgb(" + [0, 2, 4].map(index => parseInt(hex.slice(index, index + 2), 16)).join(", ") + ")";
    };
    assert.equal(appliedColors.stored, "#f97316", "branding must retain the user's chosen swatch");
    assert.equal(appliedColors.buttonFill, rgbFromHex(appliedColors.expectedButtonFill),
      "branding must visibly control primary button fill");
    assert.equal(appliedColors.toggleColor, rgbFromHex(appliedColors.expectedToggleColor),
      "branding must visibly control the theme button icon");
    assert.notEqual(appliedColors.buttonFill, rgbFromHex("#a63b1b"),
      "custom button branding must differ from the default action color");
    assert.equal(appliedColors.linkColor, rgbFromHex(appliedColors.expectedLinkColor),
      "links must use their own theme color, never branding color");
    assert.notEqual(appliedColors.linkColor, appliedColors.buttonFill,
      "links must remain visually distinguishable from buttons");
    assert.notEqual(appliedColors.headingColor, appliedColors.buttonFill,
      "the application heading must not inherit the branding button fill");
    const loginBranding = await page.request.get(baseURL + "/login");
    assert.match(await loginBranding.text(), /OpenSigWeave Browser Smoke/);
    assert.match(await loginBranding.text(), /data-osw-brand-logo/, "login page must support mode-aware logos");

    for (const invalid of [
      { name: "truncated PNG", logo_data_url: "data:image/png;base64," + Buffer.from([137,80,78,71,13,10,26,10,1]).toString("base64") },
      { name: "SVG", logo_data_url: "data:image/svg+xml;base64," + Buffer.from("<svg></svg>").toString("base64") },
      { name: "dark SVG", dark_logo_data_url: "data:image/svg+xml;base64," + Buffer.from("<svg></svg>").toString("base64") },
      { name: "dark truncated PNG", dark_logo_data_url: "data:image/png;base64," + Buffer.from([137,80,78,71,13,10,26,10,1]).toString("base64") },
      { name: "oversized PNG", logo_data_url: "data:image/png;base64," + Buffer.alloc(512 * 1024 + 1).toString("base64") },
      { name: "corrupt ICO", favicon_data_url: "data:image/x-icon;base64," + Buffer.from([0,0,1,0,1,0]).toString("base64") },
    ]) {
      const responseStatus = await page.evaluate(async change => {
        const response = await fetch("/api/admin/branding", {
          method: "PUT", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ app_name: "OpenSigWeave Browser Smoke", app_color: "#f97316", ...change })
        });
        return response.status;
      }, Object.fromEntries(Object.entries(invalid).filter(([key]) => key !== "name")));
      assert.equal(responseStatus, 422, invalid.name + " must be rejected server-side");
    }
    const unchangedBrand = await (await page.request.get(baseURL + "/api/admin/branding")).json();
    assert.equal(unchangedBrand.has_custom_logo, true, "failed uploads must not replace the existing logo");
    assert.equal(unchangedBrand.has_custom_dark_logo, true, "failed uploads must not replace the dark mode logo");
    assert.equal(unchangedBrand.has_custom_favicon, true, "failed uploads must not replace the existing favicon");

    await page.getByRole("button", { name: "Admin", exact: true }).click();
    await page.getByRole("button", { name: "Branding", exact: true }).click();
    brandingPanel = page.locator('[x-data="brandingManager"]');
    const resetButton = brandingPanel.getByRole("button", { name: "Reset to Default", exact: true });
    const resetDialog = page.locator('[x-data="confirmModal"] [role="alertdialog"]');
    await resetButton.click();
    await resetDialog.waitFor({ state: "visible" });
    await assertModalLayout(page, resetDialog, "branding reset confirmation");
    await resetDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await resetDialog.waitFor({ state: "hidden" });
    assert.equal((await (await page.request.get(baseURL + "/api/admin/branding")).json()).has_custom_dark_logo, true,
      "cancel must not modify persisted branding");

    await page.evaluate(() => { window.__brandingResetDocumentMarker = true; });
    const themeBeforeReset = await page.evaluate(() => ({
      selected: document.documentElement.dataset.theme,
      stored: localStorage.getItem("opensigweave.theme.v1")
    }));
    await resetButton.click();
    await resetDialog.waitFor({ state: "visible" });
    assert.match(await resetDialog.locator("#osw-confirm-description").textContent(), /light and dark mode logos/);
    await resetDialog.getByRole("button", { name: "Confirm", exact: true }).click();
    await page.waitForFunction(() => document.body.dataset.appColor === "#ff7043"
      && document.querySelector(".app-brand")?.textContent === "OpenSigWeave"
      && document.querySelector('nav img[data-osw-brand-logo]')?.getAttribute("src")?.includes("?v="));
    assert.equal(await page.evaluate(() => window.__brandingResetDocumentMarker), true,
      "reset must update the existing page without navigation");
    assert.deepEqual(await page.evaluate(() => ({
      selected: document.documentElement.dataset.theme,
      stored: localStorage.getItem("opensigweave.theme.v1")
    })), themeBeforeReset, "reset must preserve the selected theme and its storage");
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--osw-accent").trim()), "#ff7043");
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--osw-action-accent").trim()), "#c25533",
      "reset must restore the default button accent");
    assert.match(await page.locator('link[rel="icon"]').getAttribute("href"), /\/branding\/favicon\?v=/);
    await page.waitForFunction(() => {
      const logo = document.querySelector('nav img[data-osw-brand-logo]');
      return logo?.complete && logo.naturalWidth > 0;
    });
    await page.locator("#theme-toggle").click();
    await page.waitForFunction(() => document.documentElement.dataset.theme === "light"
      && document.querySelector('nav img[data-osw-brand-logo]')?.getAttribute("src")?.startsWith("/branding/logo.png?v="));
    await page.locator("#theme-toggle").click();
    await page.waitForFunction(() => document.documentElement.dataset.theme === "dark"
      && document.querySelector('nav img[data-osw-brand-logo]')?.getAttribute("src")?.startsWith("/branding/logo-dark.png?v="));
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.locator(".app-brand").filter({ hasText: "OpenSigWeave" }).waitFor();
    const repeatResetStatus = await page.evaluate(async () => (await fetch("/api/admin/branding/reset", { method: "POST" })).status);
    assert.equal(repeatResetStatus, 200, "full reset must be idempotent");
    const restoredBranding = await (await page.request.get(baseURL + "/api/admin/branding")).json();
    assert.equal(restoredBranding.app_name, "OpenSigWeave");
    assert.equal(restoredBranding.app_color, "#ff7043");
    assert.equal(restoredBranding.has_custom_logo, false);
    assert.equal(restoredBranding.has_custom_dark_logo, false);
    assert.equal(restoredBranding.has_custom_favicon, false);
    // The authenticated admin is redirected from /login to the portal.
    // Verify the default login branding without sharing the administrator session.
    const anonymousLoginContext = await browser.newContext();
    try {
      const loginAfterReset = await anonymousLoginContext.request.get(baseURL + "/login");
      assert.equal(loginAfterReset.status(), 200, "anonymous users must reach the login form");
      assert.match(await loginAfterReset.text(), /Sign in · OpenSigWeave/);
    } finally {
      await anonymousLoginContext.close();
    }
    const bundledLogo = await page.request.get(baseURL + "/branding/logo.png");
    assert.equal(bundledLogo.status(), 200, "built-in logo must remain available after restoring defaults");
    assert.equal(bundledLogo.headers()["content-type"], "image/svg+xml", "default logo must use SVG");
    assert.deepEqual(await (await page.request.get(baseURL + "/branding/logo-dark.png")).body(), await bundledLogo.body(), "dark mode must fall back to standard logo");
    assert.notDeepEqual(await bundledLogo.body(), brandingLogoBytes, "built-in image must replace the custom logo");
    const restoredFavicon = await page.request.get(baseURL + "/branding/favicon");
    const bundledFavicon = await page.request.get(baseURL + "/branding/builtin/favicon");
    assert.equal(bundledFavicon.status(), 200, "dedicated bundled favicon must remain available");
    assert.equal(bundledFavicon.headers()["content-type"], "image/png", "Docker must rasterize the SVG favicon");
    assert.deepEqual(await restoredFavicon.body(), await bundledFavicon.body(),
      "reset favicon must restore the bundled favicon, not the original logo image");
    assert.notDeepEqual(await restoredFavicon.body(), await bundledLogo.body(),
      "optimized Docker image must serve the dedicated small favicon");


    checkpoint("branding lifecycle: complete");

    await page.getByRole("button", { name: "Admin", exact: true }).click();
    const groupPanel = page.locator('[x-data="signatureGroupManager"]');
    await page.getByRole("button", { name: "Signature Groups", exact: true }).click();
    await groupPanel.getByRole("button", { name: "+ Add Group" }).click();
    const groupDialog = groupPanel.locator('[x-show="editing"][role="dialog"]');
    await assertFloatingDialog(groupDialog, "signature group editor");
    await groupPanel.getByLabel("Name").fill("Browser Smoke Group");
    await groupPanel.getByRole("button", { name: "Save Group", exact: true }).click();
    const groupCard = groupPanel.locator(".osw-table-scroll tbody tr").filter({ has: page.getByRole("heading", { name: "Browser Smoke Group", exact: true }) });
    await groupCard.getByRole("heading", { name: "Browser Smoke Group", exact: true }).waitFor();
    await groupPanel.getByRole("button", { name: "+ Add Signature to Group", exact: true }).click();
    const memberDialog = groupPanel.locator('div[x-show="memberEditor"]');
    await assertFloatingDialog(memberDialog, "group membership editor");
    await memberDialog.locator('select[x-model="memberForm.group_id"]').selectOption({ label: "Browser Smoke Group" });
    await memberDialog.locator('select[x-model="memberForm.signature_id"]').selectOption({ label: "Browser Smoke Signature" });
    await memberDialog.getByRole("button", { name: "Add Signature", exact: true }).click();
    const memberNameLabel = groupCard.locator(".osw-group-member-name").first();
    await memberNameLabel.waitFor();
    assert.equal(await memberNameLabel.textContent(), "Browser Smoke Signature",
      "signature names must be fully rendered and truncated only by CSS when space is scarce");
    assert.equal(await memberNameLabel.getAttribute("title"), "Browser Smoke Signature",
      "hovering over an overflowing name must show its full value");
    const memberCard = groupCard.locator(".osw-group-member").first();
    assert.ok(await memberCard.getByRole("spinbutton", { name: /Rotation weight for Browser Smoke Signature/ }).isVisible(),
      "group rotation weight input must be clearly labelled");
    assert.ok(await memberCard.getByText("Weight", { exact: true }).isVisible(),
      "the full Weight label must remain visible");
    assert.ok(await memberCard.getByRole("switch", { name: "Enabled" }).isVisible(),
      "group membership switch must remain accessible");
    assert.ok(await memberCard.getByRole("button", { name: "Remove" }).isVisible(),
      "member removal must remain inside the member card");
    assert.equal(await groupPanel.getByText("Domain scope", { exact: true }).count(), 0,
      "domain scope assignment must not appear in the group overview or editor");
    // Signature Groups: each group occupies a table row, not one card per field.
    const groupRowLayout = await groupCard.evaluate(row => {
      const table = row.closest("table");
      const head = table.querySelector("thead");
      const cells = [...row.querySelectorAll(":scope > td")];
      return {
        tableDisplay: getComputedStyle(table).display,
        rowDisplay: getComputedStyle(row).display,
        headerDisplay: getComputedStyle(head).display,
        cellDisplays: cells.map(cell => getComputedStyle(cell).display),
        groupCount: [...table.querySelectorAll("tbody > tr.osw-group-row")].length,
        horizontalOverflow: table.closest(".osw-table-scroll").scrollWidth
          - table.closest(".osw-table-scroll").clientWidth,
      };
    });
    assert.equal(groupRowLayout.tableDisplay, "table",
      "desktop signature groups must use a real table rather than standalone cards");
    assert.equal(groupRowLayout.rowDisplay, "table-row",
      "each signature group must be one full-width table row");
    assert.equal(groupRowLayout.headerDisplay, "table-header-group",
      "group table must show the same header as Domains");
    assert.ok(groupRowLayout.cellDisplays.every(display => display === "table-cell"),
      "all group columns must share the same row: " + JSON.stringify(groupRowLayout));
    assert.ok(groupRowLayout.horizontalOverflow <= 2,
      "group table must fit the available width: " + JSON.stringify(groupRowLayout));
    const nameHeader = await groupPanel.locator(".osw-groups-table thead th").first().evaluate(th => {
      const label = document.createRange();
      label.selectNodeContents(th);
      return {
        label: th.textContent.trim(),
        whiteSpace: getComputedStyle(th).whiteSpace,
        labelWidth: label.getBoundingClientRect().width,
        cellWidth: th.getBoundingClientRect().width,
        padding: parseFloat(getComputedStyle(th).paddingLeft) + parseFloat(getComputedStyle(th).paddingRight),
      };
    });
    assert.equal(nameHeader.label, "Name", "Name column title must not be abbreviated");
    assert.equal(nameHeader.whiteSpace, "nowrap", "Name heading must remain in one line");
    assert.ok(nameHeader.cellWidth >= nameHeader.labelWidth + nameHeader.padding - 2,
      "Name column must never clip the heading: " + JSON.stringify(nameHeader));
    const groupActions = await groupCard.locator(".osw-group-actions > button").evaluateAll(buttons =>
      buttons.map(button => {
        const rect = button.getBoundingClientRect();
        return { label: button.textContent.trim(), left: rect.left, top: rect.top, right: rect.right };
      }));
    assert.deepEqual(groupActions.map(action => action.label), ["Preview", "Edit", "Delete"],
      "redundant Advanced Preview button must be removed");
    for (let i = 1; i < groupActions.length; i++) {
      assert.ok(Math.abs(groupActions[i].top - groupActions[0].top) <= 2
        && groupActions[i].left >= groupActions[i - 1].right,
        "group actions must appear side by side without wrapping: " + JSON.stringify(groupActions));
    }
    // Signature, weight, switch and action must occupy one horizontal row.
    const memberLayout = await memberCard.evaluate(card => {
      const row = card.getBoundingClientRect();
      const parts = [
        card.querySelector(".osw-group-member-name"),
        card.querySelector(".osw-group-member-weight"),
        card.querySelector(".osw-group-member-enabled"),
        card.querySelector(".osw-group-member-remove"),
      ].map(el => {
        const rect = el.getBoundingClientRect();
        return { left: rect.left, top: rect.top, bottom: rect.bottom, right: rect.right };
      });
      return { display: getComputedStyle(card).display,
        columns: getComputedStyle(card).gridTemplateColumns, row, parts };
    });
    assert.equal(memberLayout.display, "flex", "group member fields must fit their content without unused name space");
    assert.ok(memberLayout.parts[1].left - memberLayout.parts[0].right < 24,
      "the Weight field must follow a short signature name without a large empty gap");
    const extendedGroupLayout = await groupCard.evaluate(row => {
      const title = row.querySelector(".osw-group-title");
      const member = row.querySelector(".osw-group-member");
      const name = member.querySelector(".osw-group-member-name");
      const originalTitle = title.textContent, originalName = name.textContent;
      const longTitle = "Browser Smoke Very Long Signature Group Name That Must Remain Readable";
      const longName = "Browser Smoke Signature With A Very Long Name That Must Truncate Responsively";
      const extra = member.cloneNode(true);
      try {
        title.textContent = longTitle;
        title.title = longTitle;
        name.textContent = longName;
        name.title = longName;
        extra.querySelector(".osw-group-member-name").textContent = "Additional Signature in Same Group";
        member.after(extra);
        const members = [member, extra].map(element => {
          const box = element.getBoundingClientRect();
          const nameBox = element.querySelector(".osw-group-member-name").getBoundingClientRect();
          const weight = element.querySelector(".osw-group-member-weight").getBoundingClientRect();
          const enabled = element.querySelector(".osw-group-member-enabled").getBoundingClientRect();
          const remove = element.querySelector(".osw-group-member-remove").getBoundingClientRect();
          return { row: { left: box.left, right: box.right },
            name: { left: nameBox.left, right: nameBox.right, top: nameBox.top },
            weight: { left: weight.left, right: weight.right, top: weight.top },
            enabled: { left: enabled.left, right: enabled.right, top: enabled.top },
            remove: { left: remove.left, right: remove.right, top: remove.top },
            nameOverflow: getComputedStyle(element.querySelector(".osw-group-member-name")).textOverflow,
          };
        });
        const container = row.closest(".osw-table-scroll");
        return { members, containerOverflow: container.scrollWidth - container.clientWidth,
          groupFullName: title.title, signatureFullName: name.title,
          groupTextOverflow: getComputedStyle(title).textOverflow };
      } finally {
        extra.remove();
        title.textContent = originalTitle;
        title.title = originalTitle;
        name.textContent = originalName;
        name.title = originalName;
      }
    });
    assert.equal(extendedGroupLayout.members.length, 2, "multiple signatures must remain distinct rows");
    assert.equal(extendedGroupLayout.groupTextOverflow, "ellipsis");
    assert.ok(extendedGroupLayout.members.every(item => item.nameOverflow === "ellipsis"),
      "long signature names must preserve readable truncation");
    assert.ok(extendedGroupLayout.containerOverflow <= 2,
      "long group and signature names must not overflow the table: " + JSON.stringify(extendedGroupLayout));
    for (const item of extendedGroupLayout.members) {
      assert.ok(item.name.right <= item.weight.left + 1 &&
        item.weight.right <= item.enabled.left + 1 &&
        item.enabled.right <= item.remove.left + 1,
        "Remove must be after all other fields: " + JSON.stringify(item));
      assert.ok(Math.abs(item.remove.right - item.row.right) <= 12,
        "Remove must remain at the far-right edge: " + JSON.stringify(item));
    }
    // Narrow mobile: the full group row must fit without any horizontal pan.
    const originalViewport = page.viewportSize();
    try {
      await page.setViewportSize({ width: 390, height: 844 });
      const mobile = await memberCard.evaluate(card => {
        const container = card.closest(".osw-table-scroll");
        const rect = card.getBoundingClientRect();
        const bounds = container.getBoundingClientRect();
        const controls = [...card.children].map(element => {
          const r = element.getBoundingClientRect();
          return { left: r.left, right: r.right, top: r.top, bottom: r.bottom };
        });
        const tr = card.closest("tr.osw-group-row");
        const groupCells = [...tr.querySelectorAll(":scope > td")];
        return { documentWidth: document.documentElement.scrollWidth,
          viewportWidth: innerWidth, scrollWidth: container.scrollWidth, clientWidth: container.clientWidth,
          cardLeft: rect.left, cardRight: rect.right, left: bounds.left, right: bounds.right, controls,
          groupRowDisplay: getComputedStyle(tr).display,
          groupCellCount: groupCells.length,
          groupRowMarginBottom: getComputedStyle(tr).marginBottom,
          groupRowRadius: getComputedStyle(tr).borderRadius,
          groupRowRight: tr.getBoundingClientRect().right };
      });
      assert.ok(mobile.documentWidth <= mobile.viewportWidth + 2
        && mobile.scrollWidth <= mobile.clientWidth + 2,
        "group list must not require side scrolling on mobile: " + JSON.stringify(mobile));
      assert.ok(mobile.cardLeft >= mobile.left - 2 && mobile.cardRight <= mobile.right + 2,
        "member row must fit its group on mobile: " + JSON.stringify(mobile));
      assert.equal(mobile.groupRowDisplay, "grid",
        "mobile group data must remain in a single responsive row: " + JSON.stringify(mobile));
      assert.equal(mobile.groupCellCount, 4, "all visible group fields must stay in the same row");
      assert.equal(mobile.groupRowMarginBottom, "0px", "group rows must not be separated as cards");
      assert.equal(mobile.groupRowRadius, "0px", "group rows must not have card styling");
      assert.ok(mobile.groupRowRight <= mobile.right + 2,
        "a signature group must not extend outside its table: " + JSON.stringify(mobile));
      for (let i = 1; i < mobile.controls.length; i++) {
        const middle = item => (item.top + item.bottom) / 2;
        assert.ok(mobile.controls[i].left >= mobile.controls[i - 1].right - 1
          && Math.abs(middle(mobile.controls[i]) - middle(mobile.controls[0])) <= 5,
          "mobile signature, weight, switch and remove must stay on one row: " + JSON.stringify(mobile));
      }
    } finally {
      await page.setViewportSize(originalViewport);
    }
    for (let i = 1; i < memberLayout.parts.length; i++) {
      assert.ok(memberLayout.parts[i].left >= memberLayout.parts[i - 1].right - 1,
        "group controls must follow the signature name without overlap: " + JSON.stringify(memberLayout));
      assert.ok(Math.abs((memberLayout.parts[i].top + memberLayout.parts[i].bottom) / 2
        - (memberLayout.parts[0].top + memberLayout.parts[0].bottom) / 2) <= 3,
        "group controls must stay vertically centered in the same row: " + JSON.stringify(memberLayout));
    }

    checkpoint("group create/membership: complete");

    await page.getByRole("button", { name: "Signatures", exact: true }).click();
    await signaturePanel.getByRole("button", { name: "+ Add Signature", exact: true }).click();
    const previewCleanupEditor = signaturePanel.locator('[aria-label="Signature editor"][role="dialog"]');
    await previewCleanupEditor.waitFor({ state: "visible" });
    assert.equal(await previewCleanupEditor.getByText("Advanced: Insert signature group tag").count(), 0);
    await dismissAndDiscard(previewCleanupEditor);

    await page.getByRole("button", { name: "Signature Groups", exact: true }).click();
    assert.equal(await groupPanel.locator("#group-preview-domain").count(), 1,
      "the preview domain selector must exist inside the on-demand dialog");
    assert.equal(await groupPanel.locator("#group-preview-domain").isVisible(), false,
      "the preview domain selector must remain hidden while the dialog is closed");
    let activePreviewDomains = (await (await page.request.get(baseURL + "/domains/")).json())
      .filter(domain => domain.is_active);
    if (!activePreviewDomains.length) {
      const created = await page.request.post(baseURL + "/domains/", {
        data: { domain_name: "group-preview-smoke.test", is_active: true }
      });
      assert.equal(created.status(), 200);
      await groupPanel.evaluate(el => window.Alpine.$data(el).fetchAll());
      activePreviewDomains = (await (await page.request.get(baseURL + "/domains/")).json())
        .filter(domain => domain.is_active);
    }
    const eligiblePreviewDomainIds = await groupPanel.evaluate(element => {
      const component = window.Alpine.$data(element);
      const group = component.groups.find(item => item.name === "Browser Smoke Group");
      return component.previewDomainsForGroup(group).map(domain => domain.id);
    });
    assert.ok(eligiblePreviewDomainIds.length > 0, "group preview needs an eligible domain");
    const groupLivePreview = page.locator('[x-data="previewModal"]');
    const groupPreviewPicker = groupPanel.getByRole("dialog", { name: "Group Preview" });
    let groupPreviewResponse;
    if (eligiblePreviewDomainIds.length === 1) {
      [groupPreviewResponse] = await Promise.all([
        page.waitForResponse(response => response.url().includes("/api/admin/signature-groups/")
          && response.url().includes("/preview?domain_id=")),
        groupCard.getByRole("button", { name: "Preview", exact: true }).click()
      ]);
      assert.equal(await groupPreviewPicker.isVisible(), false,
        "one eligible domain must preview directly");
    } else {
      await groupCard.getByRole("button", { name: "Preview", exact: true }).click();
      await groupPreviewPicker.waitFor({ state: "visible" });
      await groupPreviewPicker.getByRole("button", { name: "Cancel", exact: true }).click();
      await groupPreviewPicker.waitFor({ state: "hidden" });
      await groupCard.getByRole("button", { name: "Preview", exact: true }).click();
      await groupPreviewPicker.waitFor({ state: "visible" });
      await groupPreviewPicker.getByLabel("Preview domain")
        .selectOption(String(eligiblePreviewDomainIds.at(-1)));
      [groupPreviewResponse] = await Promise.all([
        page.waitForResponse(response => response.url().includes("/api/admin/signature-groups/")
          && response.url().includes("/preview?domain_id=")),
        groupPreviewPicker.getByRole("button", { name: "Preview", exact: true }).click()
      ]);
      assert.ok(groupPreviewResponse.url().includes("domain_id=" + eligiblePreviewDomainIds.at(-1)),
        "domain picker must preview the selected domain");
      await groupPreviewPicker.waitFor({ state: "hidden" });
    }
    assert.equal(groupPreviewResponse.status(), 200, "group preview must be domain-aware");
    await groupLivePreview.waitFor({ state: "visible" });
    await groupLivePreview.getByRole("button", { name: "Close", exact: true }).click();
    await groupLivePreview.waitFor({ state: "hidden" });
    checkpoint("group preview modes: complete");

    const rulesPanel = page.locator('[x-data="ruleManager"]');
    await page.getByRole("button", { name: "Rules", exact: true }).click();
    await rulesPanel.getByRole("button", { name: "+ Add Rule" }).click();
    const ruleDialog = rulesPanel.locator('[x-show="editing"][role="dialog"]');
    await assertFloatingDialog(ruleDialog, "signature rule editor");
    await rulesPanel.getByLabel("Name").fill("Browser Smoke Rule");
    await rulesPanel.getByLabel("Action").selectOption("GROUP");
    // The wrapping label also contains the select's option text, so Playwright's
    // exact accessible-label match is not stable once groups are loaded.
    const ruleGroupSelect = rulesPanel.locator('select[x-model="form.group_id"]');
    await page.waitForFunction(() => {
      const action = document.querySelector('[x-data="ruleManager"] select[x-model="form.action_mode"]');
      return action && action.value === "GROUP";
    });
    await ruleGroupSelect.waitFor({ state: "visible" });
    await page.waitForFunction(() => {
      const select = document.querySelector('[x-data="ruleManager"] select[x-model="form.group_id"]');
      return select && [...select.options].some(option => option.textContent.trim() === "Browser Smoke Group");
    });
    await ruleGroupSelect.selectOption({ label: "Browser Smoke Group" });
    await rulesPanel.getByRole("button", { name: "Save Rule", exact: true }).click();
    await rulesPanel.getByText("Browser Smoke Rule", { exact: true }).waitFor();

    // Exercise update and delete paths as well as the initial create flows.
    const createdRuleRow = rulesPanel.locator("tbody tr").filter({ hasText: "Browser Smoke Rule" });
    await createdRuleRow.getByRole("button", { name: "Edit", exact: true }).click();
    await rulesPanel.getByLabel("Priority").fill("25");
    await rulesPanel.getByRole("button", { name: "+ Add Condition" }).click();
    const conditionRows = rulesPanel.locator("div.grid.grid-cols-1.md\\:grid-cols-12");
    const kindSelect = conditionRows.last().locator('select[x-model="condition.kind"]');
    const attributeKey = conditionRows.last().locator('input[x-model="condition.key"]');
    await kindSelect.selectOption("attribute_equals");
    await attributeKey.waitFor({ state: "visible" });
    await attributeKey.fill("department");
    await kindSelect.selectOption("sender_not_equals");
    await attributeKey.waitFor({ state: "hidden" });
    assert.equal(await attributeKey.inputValue(), "", "irrelevant attribute key must be cleared");
    await conditionRows.last().locator('input[placeholder="Value"]').fill("example.test");
    await rulesPanel.getByRole("button", { name: "Save Rule", exact: true }).click();
    await page.waitForFunction(() => {
      const row = [...document.querySelectorAll('[x-data="ruleManager"] tbody tr')]
        .find(item => item.textContent.includes("Browser Smoke Rule"));
      return row && row.children[1].textContent.trim() === "25"
        && row.children[3].textContent.includes("Sender not equal to")
        && row.children[3].textContent.includes("example.test");
    });

    await createdRuleRow.getByRole("button", { name: "Edit", exact: true }).click();
    assert.equal(await conditionRows.last().locator('select[x-model="condition.kind"]').inputValue(), "sender_not_equals",
      "negative comparison must remain selected after saving and reopening a rule");
    await dismissAndDiscard(ruleDialog);

    checkpoint("rule create/update: complete");
    // Return to the group tab before interacting with its hidden Alpine panel.
    await page.getByRole("button", { name: "Signature Groups", exact: true }).click();

    // Update the group metadata and verify the existing membership survives.
    await groupPanel.getByRole("heading", { name: "Browser Smoke Group", exact: true }).waitFor({ state: "visible" });
    await groupCard.getByRole("button", { name: "Edit", exact: true }).click();
    const groupForm = groupPanel.locator("div[x-show='editing']");
    await groupForm.getByLabel("Name").fill("Browser Smoke Group Updated");
    await groupForm.getByLabel("Slug").fill("browser-smoke-group-updated");
    const groupUpdateResponse = page.waitForResponse(response =>
      response.request().method() === "PUT"
      && response.url().includes("/api/admin/signature-groups/")
      && response.status() === 200
    );
    await groupForm.getByRole("button", { name: "Save Group", exact: true }).click();
    await groupUpdateResponse;
    const updatedGroupCard = groupPanel.locator(".osw-table-scroll tbody tr")
      .filter({ has: page.getByRole("heading", { name: "Browser Smoke Group Updated", exact: true }) });
    await updatedGroupCard.getByText("Browser Smoke Group Updated", { exact: true }).waitFor();
    const updatedMemberLabel = updatedGroupCard.locator(".osw-group-member-name").first();
    await updatedMemberLabel.waitFor();
    assert.equal(await updatedMemberLabel.textContent(), "Browser Smoke Signature",
      "signature name must remain intact after editing a group");
    assert.equal(await updatedMemberLabel.getAttribute("title"), "Browser Smoke Signature",
      "full signature name must remain available on hover after editing a group");

    // Update a group member's weight and verify the UI remains operational.
    const memberWeight = updatedGroupCard.locator('input[type="number"]').first();
    await memberWeight.fill("4");
    await memberWeight.dispatchEvent("change");

    // Exercise explicit membership removal independently from group deletion.
    const updatedMemberRow = updatedMemberLabel.locator("xpath=..");
    await updatedMemberRow.getByRole("button", { name: "Remove", exact: true }).click();
    await page.locator('[x-data="confirmModal"]').getByRole("button", { name: "Confirm", exact: true }).click();
    await updatedMemberLabel.waitFor({ state: "detached" });

    // Update the signature metadata without creating an extra HTML version.
    await page.getByRole("button", { name: "Signatures", exact: true }).click();
    const updatedSignatureRow = signaturePanel.locator("tbody tr").filter({ hasText: "Browser Smoke Signature" });
    await updatedSignatureRow.getByRole("button", { name: "Edit", exact: true }).click();
    await signaturePanel.getByLabel("Name").fill("Browser Smoke Signature Updated");
    await signaturePanel.getByRole("button", { name: "Save Signature", exact: true }).click();
    await signaturePanel.locator("tbody tr").filter({ hasText: "Browser Smoke Signature Updated" })
      .getByText("Browser Smoke Signature Updated", { exact: true }).waitFor();

    checkpoint("group/signature updates: complete");
    // Remove the rule and group again so this test also covers destructive UI paths.
    await page.getByRole("button", { name: "Rules", exact: true }).click();
    const updatedRuleRow = rulesPanel.locator("tbody tr").filter({ hasText: "Browser Smoke Rule" });
    await updatedRuleRow.getByRole("button", { name: "Delete", exact: true }).click();
    await page.locator('[x-data="confirmModal"]').getByRole("button", { name: "Confirm", exact: true }).click();
    await updatedRuleRow.waitFor({ state: "detached" });

    await page.getByRole("button", { name: "Signature Groups", exact: true }).click();
    await updatedGroupCard.getByRole("button", { name: "Delete", exact: true }).click();
    await page.locator('[x-data="confirmModal"]').getByRole("button", { name: "Confirm", exact: true }).click();
    await groupPanel.getByRole("heading", { name: "Browser Smoke Group Updated", exact: true }).waitFor({ state: "detached" });

    await page.getByRole("button", { name: "Signatures", exact: true }).click();
    await signaturePanel.locator("tbody tr").filter({ hasText: "Browser Smoke Signature Updated" })
      .getByText("Browser Smoke Signature Updated", { exact: true }).waitFor();

    checkpoint("rule/group deletion: complete");

    // Create a login-capable OIDC provider through the real UI and verify that its
    // non-secret SSO settings survive a reload. Secrets intentionally remain hidden.
    await page.getByRole("button", { name: "Identity Providers", exact: true }).click();
    const ssoProviderPanel = page.locator('[x-data="identityProviderManager"]');
    await ssoProviderPanel.getByRole("button", { name: "+ Add Login Provider" }).click();
    const ssoProviderDialog = ssoProviderPanel.locator('[aria-label="Web Interface provider editor"]');
    await ssoProviderDialog.getByLabel("Provider ID").fill("browser-smoke-login-provider");
    await ssoProviderDialog.getByLabel("Display Name").fill("Browser Smoke Login Provider");
    await ssoProviderDialog.getByLabel("Provider Type").selectOption("oidc");
    const oidcFields = ssoProviderDialog.locator('div[x-show="form.provider_type === \'oidc\' || form.provider_type === \'authentik\'"]');
    await oidcFields.getByLabel("Discovery URL", { exact: true }).fill("https://idp.example.org/.well-known/openid-configuration");
    await oidcFields.getByLabel("Client ID", { exact: true }).fill("browser-smoke-client");
    await oidcFields.getByLabel("Client Secret", { exact: true }).fill("browser-smoke-secret");
    await oidcFields.getByLabel("Scope", { exact: true }).fill("openid email profile groups");
    await oidcFields.getByLabel("OIDC Callback / Redirect URI").fill("https://signatures.example.org/auth/browser-smoke-login-provider");
    // Assert Alpine persisted non-secret x-model values before submitting.
    // Do not log the client secret or raw request/response bodies.
    const oidcFormState = await ssoProviderDialog.evaluate(el => {
      const form = window.Alpine.$data(el).form;
      return {
        id: form.id, provider_type: form.provider_type,
        discovery: !!form.settings.OIDC_DISCOVERY_URL,
        client_id: !!form.settings.OIDC_CLIENT_ID,
        client_secret_present: !!form.settings.OIDC_CLIENT_SECRET,
        redirect: !!form.settings.OIDC_REDIRECT_URI,
      };
    });
    assert.ok(oidcFormState.discovery && oidcFormState.client_id
      && oidcFormState.client_secret_present && oidcFormState.redirect,
      "OIDC x-model fields must be bound before POST: "
      + JSON.stringify(oidcFormState));
    const createSsoProvider = page.waitForResponse(response =>
      response.request().method() === "POST"
      && response.url().endsWith("/api/admin/identity-providers")
    );
    // Do not hide a 4xx/5xx response behind the generic response timeout.
    // Avoid logging credentials or the raw POST body when diagnosing a failure.
    await ssoProviderDialog.getByRole("button", { name: "Save Provider", exact: true }).click();
    let createSsoResponse;
    try {
      createSsoResponse = await createSsoProvider;
    } catch (error) {
      const diagnostic = await ssoProviderDialog.evaluate(el => {
        const state = window.Alpine?.$data(el);
        return { id: state?.form?.id, display_name: state?.form?.display_name,
          provider_type: state?.form?.provider_type,
          oidc_field_count: el.querySelectorAll('input[x-model^="form.settings.OIDC_"]').length };
      });
      throw new Error("No identity-provider POST after Save. Non-secret form state: "
        + JSON.stringify(diagnostic), { cause: error });
    }
    assert.equal(createSsoResponse.status(), 201,
      "Identity-provider POST failed with HTTP " + createSsoResponse.status());
    const ssoProviderRow = ssoProviderPanel.locator("tbody tr").filter({ hasText: "Browser Smoke Login Provider" });
    await ssoProviderRow.waitFor();

    await page.reload();
    await page.getByRole("heading", { name: "Identity Providers" }).waitFor({ state: "visible" });

    // Verify persistence at the API boundary first. This distinguishes an actual
    // storage regression from a browser timing issue in the async edit dialog.
    const persistedProviders = await (await page.request.get(baseURL + "/api/admin/identity-providers")).json();
    const persistedSsoProvider = persistedProviders.find(item => item.id === "browser-smoke-login-provider");
    assert.ok(persistedSsoProvider, "saved OIDC provider must still exist after reload");
    assert.equal(persistedSsoProvider.settings.OIDC_DISCOVERY_URL,
      "https://idp.example.org/.well-known/openid-configuration");
    assert.equal(persistedSsoProvider.settings.OIDC_CLIENT_ID, "browser-smoke-client");
    assert.equal(persistedSsoProvider.settings.OIDC_REDIRECT_URI,
      "https://signatures.example.org/auth/browser-smoke-login-provider");
    assert.equal(Object.prototype.hasOwnProperty.call(persistedSsoProvider.settings, "OIDC_CLIENT_SECRET"), false,
      "OIDC client secret must remain write-only");

    const reloadedSsoProviderRow = page.locator('[x-data="identityProviderManager"] tbody tr')
      .filter({ hasText: "Browser Smoke Login Provider" });
    await reloadedSsoProviderRow.getByRole("button", { name: "Edit", exact: true }).click();
    const reloadedSsoDialog = page.locator('[x-data="identityProviderManager"] [aria-label="Web Interface provider editor"]');
    await reloadedSsoDialog.waitFor({ state: "visible" });
    const reloadedOidcFields = reloadedSsoDialog.locator('div[x-show="form.provider_type === \'oidc\' || form.provider_type === \'authentik\'"]');
    await reloadedOidcFields.waitFor({ state: "visible" });
    assert.equal(await reloadedOidcFields.getByLabel("Discovery URL", { exact: true }).inputValue(),
      "https://idp.example.org/.well-known/openid-configuration");
    assert.equal(await reloadedOidcFields.getByLabel("Client ID", { exact: true }).inputValue(), "browser-smoke-client");
    assert.equal(await reloadedOidcFields.getByLabel("OIDC Callback / Redirect URI").inputValue(),
      "https://signatures.example.org/auth/browser-smoke-login-provider");
    assert.equal(await reloadedOidcFields.getByLabel("Client Secret", { exact: true }).inputValue(), "",
      "saved OIDC secrets must remain write-only in the browser");

    // Updating an existing OIDC provider intentionally leaves the write-only
    // client-secret input blank. The existing credential must be retained before
    // validation while changed non-secret settings persist across another reload.
    await reloadedOidcFields.getByLabel("Scope", { exact: true }).fill("openid email profile groups offline_access");
    // Attach the response waiter and click together. If the click fails,
    // no orphaned waitForRequest/Response promise can hide the real error.
    const [scopeResponse] = await Promise.all([
      page.waitForResponse(response =>
        response.request().method() === "PUT"
        && response.url().endsWith("/api/admin/identity-providers/browser-smoke-login-provider")
      ),
      reloadedSsoDialog.getByRole("button", { name: "Save Provider", exact: true }).click(),
    ]);
    const scopePayload = JSON.parse(scopeResponse.request().postData() || "{}");
    assert.equal(scopePayload.settings?.OIDC_SCOPES, "openid email profile groups offline_access",
      "OIDC form must send the current scope value instead of an earlier x-model snapshot");
    // Do not read response.text() on a successful Playwright response:
    // the browser's body-reading promise may outlive the request and stall CI.
    assert.equal(scopeResponse.status(), 200,
      "OIDC provider update must succeed (HTTP " + scopeResponse.status() + ")");
    await page.reload();
    await page.getByRole("heading", { name: "Identity Providers" }).waitFor({ state: "visible" });

    const updatedProviders = await (await page.request.get(baseURL + "/api/admin/identity-providers")).json();
    const updatedSsoProvider = updatedProviders.find(item => item.id === "browser-smoke-login-provider");
    assert.ok(updatedSsoProvider, "updated OIDC provider must still exist after reload");
    assert.equal(updatedSsoProvider.settings.OIDC_SCOPES, "openid email profile groups offline_access",
      "OIDC settings edited with a blank secret field must persist");
    const updatedSsoProviderRow = page.locator('[x-data="identityProviderManager"] tbody tr')
      .filter({ hasText: "Browser Smoke Login Provider" });
    await updatedSsoProviderRow.getByRole("button", { name: "Edit", exact: true }).click();
    const updatedSsoDialog = page.locator('[x-data="identityProviderManager"] [aria-label="Web Interface provider editor"]');
    await updatedSsoDialog.waitFor({ state: "visible" });
    const updatedOidcFields = updatedSsoDialog.locator('div[x-show="form.provider_type === \'oidc\' || form.provider_type === \'authentik\'"]');
    await updatedOidcFields.waitFor({ state: "visible" });
    assert.equal(await updatedOidcFields.getByLabel("Scope", { exact: true }).inputValue(),
      "openid email profile groups offline_access");
    assert.equal(await updatedOidcFields.getByLabel("Client Secret", { exact: true }).inputValue(), "",
      "OIDC client secret must remain write-only after update and reload");
    await updatedSsoDialog.press("Escape");
    await updatedSsoDialog.waitFor({ state: "hidden" });

    // Exercise the complete domain lifecycle through the administrator UI.
    await page.getByRole("button", { name: "Domains", exact: true }).click();
    const domainPanel = page.locator('[x-data="domainManager"]');
    await domainPanel.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    await domainPanel.getByRole("button", { name: "+ Add Domain" }).click();
    const addDomainDialog = page.locator('[x-data="addDomainModal"]');
    await addDomainDialog.getByRole("textbox", { name: "Mail domain" }).fill("browser-smoke-domain.test");
    const createDomainResponse = page.waitForResponse(response =>
      response.request().method() === "POST"
      && response.url().endsWith("/domains/")
      && response.status() === 200
    );
    await addDomainDialog.getByRole("button", { name: "Register Domain", exact: true }).click();
    await createDomainResponse;
    let domainRow = domainPanel.locator("tbody tr").filter({ hasText: "browser-smoke-domain.test" });
    await domainRow.waitFor();
    let domainRecords = await (await page.request.get(baseURL + "/domains/", { timeout: 15000 })).json();
    let createdDomain = domainRecords.find(item => item.domain_name === "browser-smoke-domain.test");
    assert.ok(createdDomain, "new domain must be persisted by the create workflow");

    checkpoint("domain create: complete");
    assert.equal(await domainRow.locator("select").count(), 0,
      "provider assignments must not be editable in the domain overview");
    await domainRow.getByRole("button", { name: "Manage Domain", exact: true }).click();
    const assignmentDialog = page.locator('[x-data="domainSettingsModal"]');
    const profileProviderSelect = assignmentDialog.getByLabel("Identity Provider", { exact: true });
    const loginProviderSelect = assignmentDialog.getByLabel("Authentication / SSO Provider", { exact: true });
    await profileProviderSelect.selectOption("browser-smoke-profile-provider");
    await loginProviderSelect.selectOption("browser-smoke-login-provider");
    const saveProviderSettingsButton = assignmentDialog.getByRole("button", { name: "Save Settings", exact: true });
    const inspectProviderState = () => page.evaluate(() => {
      const modal = document.querySelector('[x-data="domainSettingsModal"]');
      const data = window.Alpine?.$data(modal);
      const selects = [...modal.querySelectorAll('select')].slice(0, 2);
      return {
        show: data?.show, saving: data?.saving, providerLoading: data?.providerLoading,
        providerError: data?.providerError, identityProviderId: data?.identityProviderId,
        authenticationProviderId: data?.authenticationProviderId,
        selectedProfileUnavailable: data?.selectedProfileUnavailable(),
        selectedLoginUnavailable: data?.selectedLoginUnavailable(),
        saveDisabled: [...modal.querySelectorAll('button')].find(b => b.textContent.trim() === 'Save Settings')?.disabled,
        selectedOptions: selects.map(el => ({ value: el.value, disabled: el.disabled })),
        providers: data?.providers.map(item => ({
          id: item.id, type: item.provider_type, enabled: item.is_enabled, configured: item.configured
        }))
      };
    });
    checkpoint("domain provider assignment pre-save: " + JSON.stringify(await inspectProviderState()));
    let providerAssignment;
    try {
      [, providerAssignment] = await Promise.all([
        saveProviderSettingsButton.click({ timeout: 8000 }),
        page.waitForResponse(response =>
          response.request().method() === "PUT"
          && response.url().endsWith("/domains/" + createdDomain.id),
          { timeout: 9000 })
      ]);
    } catch (error) {
      throw new Error("Domain provider Save Settings failed: "
        + JSON.stringify(await inspectProviderState()), { cause: error });
    }
    assert.equal(providerAssignment.status(), 200, "domain provider settings must save together");

    domainRecords = await (await page.request.get(baseURL + "/domains/")).json();
    createdDomain = domainRecords.find(item => item.domain_name === "browser-smoke-domain.test");
    assert.equal(createdDomain.identity_provider_id, "browser-smoke-profile-provider",
      "profile assignment must be saved from Manage Domain");
    assert.equal(createdDomain.authentication_provider_id, "browser-smoke-login-provider",
      "SSO login assignment must be saved from Manage Domain");

    // Both provider labels remain visible, but editable only inside Domain Management.
    const providerRecords = await (await page.request.get(baseURL + "/api/admin/identity-providers")).json();
    const profileRecord = providerRecords.find(item => item.id === "browser-smoke-profile-provider");
    const loginRecord = providerRecords.find(item => item.id === "browser-smoke-login-provider");
    assert.ok(profileRecord && loginRecord, "browser smoke providers must be configured");
    // The 200 response confirms persistence, but domainManager refetches its
    // table asynchronously on domain-updated. Wait for the actual rendered
    // values instead of asserting against the previous "No provider" snapshot.
    // The timeout still fails if the overview never reflects the saved IDs.
    await page.waitForFunction(({ domainName, profileName, loginName }) => {
      const rows = document.querySelectorAll('[x-data="domainManager"] tbody tr');
      const row = [...rows].find(item => item.cells[0]?.textContent.trim() === domainName);
      return row?.cells[2]?.textContent.trim() === profileName
        && row?.cells[3]?.textContent.trim() === loginName;
    }, {
      domainName: "browser-smoke-domain.test",
      profileName: profileRecord.display_name,
      loginName: loginRecord.display_name
    }, { timeout: 15000 });
    assert.equal((await domainRow.locator("td").nth(2).textContent()).trim(),
      profileRecord.display_name, "domain overview must show the saved profile provider");
    assert.equal((await domainRow.locator("td").nth(3).textContent()).trim(),
      loginRecord.display_name, "domain overview must show the saved login provider");

    await page.reload();
    await page.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    domainRow = page.locator('[x-data="domainManager"] tbody tr').filter({ hasText: "browser-smoke-domain.test" });
    await domainRow.waitFor();
    assert.equal(await domainRow.locator("select").count(), 0);
    await domainRow.getByRole("button", { name: "Manage Domain", exact: true }).click();
    const restoredDialog = page.locator('[x-data="domainSettingsModal"]');
    assert.equal(await restoredDialog.getByLabel("Identity Provider", { exact: true }).inputValue(),
      "browser-smoke-profile-provider",
      "profile provider must remain selected after reload");
    assert.equal(await restoredDialog.getByLabel("Authentication / SSO Provider", { exact: true }).inputValue(),
      "browser-smoke-login-provider",
      "login provider must remain selected after reload");
    await restoredDialog.getByRole("button", { name: "Close", exact: true }).click();

    checkpoint("provider assignment and persistence: complete");
    // Disable and re-enable the domain through the confirmation dialog.
    const domainStatus = domainRow.locator("td").nth(1).getByRole("button",
      { name: "Disable domain browser-smoke-domain.test", exact: true });
    await domainStatus.waitFor({ state: "visible" });
    await domainStatus.click();
    const confirmDialog = page.locator('[x-data="confirmModal"]');
    const disableDomainResponse = page.waitForResponse(response =>
      response.request().method() === "PUT"
      && response.url().endsWith("/domains/" + createdDomain.id)
      && response.status() === 200
    );
    const disableDomainNavigation = page.waitForNavigation({ waitUntil: "domcontentloaded" });
    await confirmDialog.getByRole("button", { name: "Confirm", exact: true }).click();
    await Promise.all([disableDomainResponse, disableDomainNavigation]);
    await page.getByRole("button", { name: "Admin", exact: true }).click();
    await page.getByRole("button", { name: "Domains", exact: true }).click();
    await domainPanel.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    domainRow = domainPanel.locator("tbody tr").filter({ hasText: "browser-smoke-domain.test" });
    await domainRow.locator("td").nth(1).getByRole("button",
      { name: "Enable domain browser-smoke-domain.test", exact: true }).click();
    const enableDomainResponse = page.waitForResponse(response =>
      response.request().method() === "PUT"
      && response.url().endsWith("/domains/" + createdDomain.id)
      && response.status() === 200
    );
    const enableDomainNavigation = page.waitForNavigation({ waitUntil: "domcontentloaded" });
    await confirmDialog.getByRole("button", { name: "Confirm", exact: true }).click();
    await Promise.all([enableDomainResponse, enableDomainNavigation]);
    await page.getByRole("button", { name: "Admin", exact: true }).click();
    await page.getByRole("button", { name: "Domains", exact: true }).click();
    await domainPanel.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });

    checkpoint("domain status lifecycle: complete");
    // Save domain policy settings, reload the UI, and verify persistence.
    domainRow = domainPanel.locator("tbody tr").filter({ hasText: "browser-smoke-domain.test" });
    await domainRow.getByRole("button", { name: "Manage Domain", exact: true }).click();
    const domainSettings = page.locator('[x-data="domainSettingsModal"]');
    // The retired domain master editor is gone. Policy changes must preserve old data.
    assert.equal(await domainSettings.locator("#domain-rich-editor").count(), 0);
    const historicalDomainTemplate = createdDomain.template_html;
    const saveDomainPolicy = page.waitForResponse(response =>
      response.request().method() === "PUT"
      && response.url().endsWith("/domains/" + createdDomain.id)
      && response.status() === 200
    );
    await domainSettings.getByRole("button", { name: "Save Settings", exact: true }).click();
    await saveDomainPolicy;
    domainRecords = await (await page.request.get(baseURL + "/domains/")).json();
    createdDomain = domainRecords.find(item => item.domain_name === "browser-smoke-domain.test");
    assert.equal(createdDomain.template_html, historicalDomainTemplate,
      "saving domain policy must not erase existing retired master-template data");

    // Exercise the administrator's per-user override editor and save workflow.
    await domainRow.getByRole("button", { name: "Manage Domain", exact: true }).click();
    await domainSettings.getByRole("button", { name: "Users & Overrides", exact: true }).click();
    await domainSettings.getByRole("heading", { name: "Domain users" }).waitFor({ state: "visible" });
    const usersApi = await page.request.get(baseURL + "/api/admin/domains/" + createdDomain.id + "/users");
    assert.equal(usersApi.status(), 200, "authorized administrator can inspect domain users");
    assert.equal((await usersApi.json()).items.some(u => u.email === "nonexistent@browser-smoke-domain.test"), false,
      "domain users must not be invented");
    await domainSettings.getByPlaceholder("user@domain.com").fill("editor-smoke@browser-smoke-domain.test");
    await domainSettings.getByRole("button", { name: "+ Add or Edit User" }).click();
    const adminEditor = domainSettings.locator("#admin-rich-editor .ck-editor__editable");
    await adminEditor.waitFor({ state: "visible" });
    const adminFontFamily = domainSettings.locator("#admin-rich-editor .osw-signature-family-input input");
    const adminFontSize = domainSettings.locator("#admin-rich-editor .osw-signature-size-input input");
    await adminFontFamily.waitFor({ state: "visible" });
    await adminFontSize.waitFor({ state: "visible" });
    // Font choices are rendered lazily when the shared combobox opens, not
    // when CKEditor mounts. Check the real user interaction in this third
    // editor instance rather than expecting a hidden pre-rendered list.
    await adminFontFamily.click();
    const adminFontList = page.locator("#" + await adminFontFamily.getAttribute("aria-controls"));
    await adminFontList.waitFor({ state: "visible" });
    assert.equal(await adminFontList.getByRole("option", { name: "Georgia", exact: true }).count(), 1,
      "admin CKEditor must share the searchable family list");
    await adminFontFamily.fill("geo");
    assert.deepEqual(await adminFontList.locator('[role="option"]').allTextContents(), ["Georgia"]);
    await adminFontFamily.press("Escape");
    assert.equal(await adminFontList.isVisible(), false,
      "Escape must close the font menu without closing domain settings");
    await checkEditorModes(page, "admin-rich-editor", "admin-raw-html-editor");
    const adminHtmlImport = page.locator('input[data-osw-html-import-input="admin"]');
    assert.equal(await adminHtmlImport.getAttribute("accept"), ".html,.htm,text/html");
    await adminHtmlImport.setInputFiles({
      name: "admin-override.html", mimeType: "text/html", buffer: Buffer.from("<p>Administrator file import</p>")
    });
    await page.waitForFunction(() => document.querySelector("#admin-raw-html-editor")?.value === "<p>Administrator file import</p>");
    await adminEditor.fill("Administrator user override");
    await adminEditor.press("Control+A");
    await adminEditor.press("Control+B");
    await page.waitForFunction(() =>
      document.querySelector("#admin-raw-html-editor").value.includes("<strong>Administrator user override</strong>")
    );
    assert.match(await adminEditor.innerHTML(), /<strong>Administrator user override<\/strong>/,
      "administrator override CKEditor must format content and synchronize its source textarea");
    const saveAdminOverride = page.waitForResponse(response =>
      response.request().method() === "POST"
      && response.url().endsWith("/api/admin/overrides")
      && response.status() === 200
    );
    await domainSettings.getByRole("button", { name: "Save Changes", exact: true }).click();
    await saveAdminOverride;
    await domainSettings.getByText("editor-smoke@browser-smoke-domain.test", { exact: true }).first().waitFor();
    const refreshedUsers = await (await page.request.get(baseURL + "/api/admin/domains/" + createdDomain.id + "/users")).json();
    assert.ok(refreshedUsers.items.some(u => u.email === "editor-smoke@browser-smoke-domain.test" && u.override_status === "Configured"),
      "user directory must show a newly created override");
    const adminOverrides = await (await page.request.get(baseURL + "/api/admin/overrides/browser-smoke-domain.test")).json();
    const editorOverride = adminOverrides.find(item => item.user_email === "editor-smoke@browser-smoke-domain.test");
    assert.ok(editorOverride, "administrator override must be persisted and returned by the domain API");
    assert.match(editorOverride.html_content, /<strong>Administrator user override<\/strong>/,
      "administrator override API must return the formatted HTML");
    await domainSettings.getByRole("button", { name: "Close", exact: true }).click();
    await domainRow.getByRole("button", { name: "Manage Domain", exact: true }).click();
    // State-setting operations are deterministic: repeated test runs may start
    // with an enabled policy and clicking its label would invert it incorrectly.
    const allowOverridesControl = domainSettings.getByRole("switch", { name: "Allow Personal Signature Overrides" });
    const replyInjectionControl = domainSettings.getByRole("switch", { name: "Apply Signatures to Replies" });
    await allowOverridesControl.uncheck();
    await replyInjectionControl.check();
    assert.equal(await allowOverridesControl.isChecked(), false,
      "personal overrides switch must show its disabled state");
    assert.equal(await replyInjectionControl.isChecked(), true,
      "reply injection switch must show its enabled state");
    const saveDomainSettingsResponse = page.waitForResponse(response =>
      response.request().method() === "PUT"
      && response.url().endsWith("/domains/" + createdDomain.id)
      && response.status() === 200
    );
    await domainSettings.getByRole("button", { name: "Save Settings", exact: true }).click();
    await saveDomainSettingsResponse;
    domainRecords = await (await page.request.get(baseURL + "/domains/")).json();
    createdDomain = domainRecords.find(item => item.domain_name === "browser-smoke-domain.test");
    assert.equal(createdDomain.allow_overrides, false);
    assert.equal(createdDomain.inject_on_replies, true);
    assert.equal(createdDomain.identity_provider_id, "browser-smoke-profile-provider",
      "saving domain settings must preserve the profile provider assignment");
    assert.equal(createdDomain.authentication_provider_id, "browser-smoke-login-provider",
      "saving domain settings must preserve the SSO login provider assignment");

    await page.reload();
    await page.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    domainRow = page.locator('[x-data="domainManager"] tbody tr').filter({ hasText: "browser-smoke-domain.test" });
    await domainRow.waitFor();
    assert.equal(await domainRow.locator("select").count(), 0, "provider columns must stay read-only");
    await domainRow.getByRole("button", { name: "Manage Domain", exact: true }).click();
    const reloadedSettings = page.locator('[x-data="domainSettingsModal"]');
    assert.equal(await reloadedSettings.getByLabel("Identity Provider", { exact: true }).inputValue(),
      "browser-smoke-profile-provider");
    assert.equal(await reloadedSettings.getByLabel("Authentication / SSO Provider", { exact: true }).inputValue(),
      "browser-smoke-login-provider", "login provider must remain selected after page reload");
    await reloadedSettings.locator("label").filter({ hasText: "Allow Personal Signature Overrides" })
      .locator('input[type="checkbox"]').waitFor();
    assert.equal(await reloadedSettings.locator("label").filter({ hasText: "Allow Personal Signature Overrides" })
      .locator('input[type="checkbox"]').isChecked(), false);
    assert.equal(await reloadedSettings.locator("label").filter({ hasText: "Apply Signatures to Replies (Experimental)" })
      .locator('input[type="checkbox"]').isChecked(), true);
    // Native on/off switches retain accessible names, Space-key operation and Alpine bindings.
    const overridesSwitch = reloadedSettings.getByRole("switch", { name: "Allow Personal Signature Overrides" });
    assert.equal(await overridesSwitch.isChecked(), false);
    assert.equal(await overridesSwitch.evaluate(node => getComputedStyle(node).appearance), "none");
    await overridesSwitch.focus();
    await overridesSwitch.press("Space");
    assert.equal(await overridesSwitch.isChecked(), true);
    await overridesSwitch.press("Space");
    assert.equal(await overridesSwitch.isChecked(), false);
    // Keyboard changes correctly mark the dialog as dirty, even when reverted.
    // Confirm the discard instead of leaving a modal backdrop over later tests.
    await reloadedSettings.getByRole("button", { name: "Close", exact: true }).click();
    const discardDomainSettings = page.locator('[x-data="confirmModal"]');
    await discardDomainSettings.waitFor({ state: "visible" });
    // The second layer must blur and disable the underlying dialog,
    // while leaving the active confirmation crisp and interactive.
    await page.waitForFunction(() =>
      document.querySelector('[x-data="domainSettingsModal"] .osw-modal-shell')
        ?.classList.contains("osw-modal-underlay"));
    const stackedModalState = await page.evaluate(() => {
      const covered = document.querySelector('[x-data="domainSettingsModal"] .osw-modal-shell');
      const current = document.querySelector('[x-data="confirmModal"] .osw-modal-shell');
      return {
        coveredBlur: getComputedStyle(covered).filter,
        coveredInert: covered.inert,
        currentBlur: getComputedStyle(current).filter,
        currentInert: current.inert,
        backdropCount: document.querySelectorAll(".osw-dialog-backdrop").length,
      };
    });
    assert.match(stackedModalState.coveredBlur, /blur\(3px\)/);
    assert.equal(stackedModalState.coveredInert, true);
    assert.equal(stackedModalState.currentBlur, "none");
    assert.equal(stackedModalState.currentInert, false);
    assert.equal(stackedModalState.backdropCount, 1);
    // Cancel should restore the first dialog without closing its form.
    await discardDomainSettings.getByRole("button", { name: "Cancel", exact: true }).click();
    await discardDomainSettings.waitFor({ state: "hidden" });
    await page.waitForFunction(() => {
      const dialog = document.querySelector('[x-data="domainSettingsModal"] .osw-modal-shell');
      return dialog && !dialog.inert && !dialog.classList.contains("osw-modal-underlay");
    });
    await reloadedSettings.getByRole("button", { name: "Close", exact: true }).click();
    await discardDomainSettings.waitFor({ state: "visible" });
    await discardDomainSettings.getByRole("button", { name: "Confirm", exact: true }).click();
    await reloadedSettings.waitFor({ state: "hidden" });
    await discardDomainSettings.waitFor({ state: "hidden" });

    checkpoint("domain settings: complete");

    // Visual regression matrix: actual Alpine dialogs in two themes and two viewports.
    checkpoint("dialog visual matrix: desktop/mobile and dark/light");
    for (const [mode, width, height] of [
      ["dark", 1440, 900], ["light", 1440, 900],
      ["dark", 390, 844], ["light", 390, 844],
    ]) {
      const visualContext = await browser.newContext({ viewport: { width, height } });
      await visualContext.addCookies(await page.context().cookies());
      const visualPage = await visualContext.newPage();
      visualPage.setDefaultTimeout(15000);
      try {
        await visualPage.goto(baseURL + "/admin/domains");
        // The layout reference uses actual populated Domain Management cells.
        // Await the lazy domain fetch before navigating away; otherwise an
        // asynchronous empty tbody yields getComputedStyle(null).
        await visualPage.locator('[x-data="domainManager"] .osw-table-scroll tbody td')
          .first().waitFor({ state: "attached" });
        await visualPage.evaluate(theme => {
          localStorage.setItem("opensigweave.theme.v1", theme);
          document.documentElement.dataset.theme = theme;
        }, mode);
        const prefix = width + "x" + height + "-" + mode + "-";
        const nav = async name => visualPage.getByRole("button", { name, exact: true }).click();
        const shell = sel => visualPage.locator(sel);
        const inspect = async (sel, name) => assertModalLayout(visualPage, shell(sel), prefix + name, true);
        for (const [tab, selector] of [
          ["Identity Providers", '[x-data="identityProviderManager"]'],
          ["Domains", '[x-data="domainManager"]'],
          ["Signatures", '[x-data="signatureManager"]'],
          ["Signature Groups", '[x-data="signatureGroupManager"]'],
          ["Rules", '[x-data="ruleManager"]'],
          ["Branding", '[x-data="brandingManager"]'],
          ["Backup", '[x-data="backupManager"]'],
          ["Import / Export", '[x-show="adminTab === \'import-export\'"]'],
          ["System", '[x-data="systemStatusManager"]'],
        ]) {
          await nav(tab);
          const section = shell(selector);
          await assertAdminSectionLayout(section, prefix + tab);
          if (tab === "System") {
            // Validate below-button markers and both panels at every viewport
            // and appearance; the shared button-fit assertion remains strict.
            for (const name of ["System Status", "Configuration"]) {
              await section.getByRole("button", { name, exact: true }).click();
              await assertAdminSectionLayout(section, prefix + tab + "-" + name);
              const active = section.locator(".osw-mail-tabs button[aria-pressed=true]");
              assert.equal(await active.count(), 1);
              assert.equal(await active.textContent(), name);
              const fits = await active.evaluate(button => {
                const wrapper = button.parentElement;
                const marker = getComputedStyle(wrapper, "::after");
                const markBottom = wrapper.getBoundingClientRect().bottom - parseFloat(marker.bottom);
                const markTop = markBottom - parseFloat(marker.height);
                const brand = document.createElement("span");
                brand.style.background = "var(--osw-brand-chosen, var(--osw-ui-accent))";
                wrapper.appendChild(brand);
                const matchesBrand = marker.backgroundColor === getComputedStyle(brand).backgroundColor;
                brand.remove();
                return marker.content !== "none" && markTop >= button.getBoundingClientRect().bottom
                  && matchesBrand;
              });
              assert.ok(fits, prefix + name + " active marker must be below the button and follow branding");
              if (name === "Configuration") {
                const actions = section.locator(".osw-adapter-action");
                assert.equal(await actions.count(), 9);
                assert.ok(await actions.evaluateAll(wrappers => wrappers.every(wrapper => {
                  const marker = getComputedStyle(wrapper, "::after");
                  return marker.content !== "none" && parseFloat(marker.height) === 2
                    && parseFloat(marker.marginTop) > 0;
                })));
              }
            }
          }
          const viewportFit = await visualPage.evaluate(() => ({
            viewport: innerWidth,
            doc: document.documentElement.scrollWidth,
            body: document.body.scrollWidth,
          }));
          assert.ok(viewportFit.doc <= viewportFit.viewport + 2 && viewportFit.body <= viewportFit.viewport + 2,
            prefix + tab + " must not cause horizontal page scrolling: " + JSON.stringify(viewportFit));
          if (tab === "Branding") await assertCompactBrandingPreviews(section, prefix + tab);
        }
        const close = async sel => {
          await shell(sel).locator("[data-osw-dialog-close]:visible").first().click();
          await shell(sel).waitFor({ state: "hidden" });
        };
        await nav("Identity Providers");
        await visualPage.getByRole("button", { name: "+ Add Login Provider" }).click();
        const providerSelector = '[x-data="identityProviderManager"] [aria-label="Web Interface provider editor"]';
        await inspect(providerSelector, "identity-provider");
        if (width === 1440 && mode === "dark") {
          await shell(providerSelector).getByLabel("Display Name").fill("Unsaved");
          await shell(providerSelector).getByRole("button", { name: "Cancel", exact: true }).click();
          const confirmation = visualPage.locator('[x-data="confirmModal"]');
          await confirmation.waitFor({ state: "visible" });
          await confirmation.getByRole("button", { name: "Cancel", exact: true }).click();
          assert.equal(await shell(providerSelector).isVisible(), true, "canceling the discard must preserve the form");
          await shell(providerSelector).getByRole("button", { name: "Cancel", exact: true }).click();
          await confirmation.getByRole("button", { name: "Confirm", exact: true }).click();
          await shell(providerSelector).waitFor({ state: "hidden" });
          await visualPage.getByRole("button", { name: "+ Add Login Provider" }).click();
          assert.equal(await shell(providerSelector).getByLabel("Display Name").inputValue(), "", "reopening must reset draft");
        }
        await close(providerSelector);
        await nav("Signatures");
        await visualPage.getByRole("button", { name: "+ Add Signature" }).click();
        const signatureSelector = '[x-data="signatureManager"] [role="dialog"][aria-label="Signature editor"]';
        await inspect(signatureSelector, "signature-editor");
        const fontToolbar = shell(signatureSelector).locator("#signature-template-editor .ck-toolbar");
        const familyControl = fontToolbar.locator(".osw-signature-family-input input");
        const sizeControl = fontToolbar.locator(".osw-signature-size-input input");
        for (const [index, control] of [familyControl, sizeControl].entries()) {
          await control.waitFor({ state: "visible" });
          await control.scrollIntoViewIfNeeded();
          const bounds = await control.evaluate(element => {
            const r = element.getBoundingClientRect();
            return { left: r.left, right: r.right, top: r.top, bottom: r.bottom,
              vw: innerWidth, vh: innerHeight };
          });
          assert.ok(bounds.left >= -2 && bounds.right <= bounds.vw + 2
            && bounds.top >= -2 && bounds.bottom <= bounds.vh + 2,
            "signature font control " + index + " must fit viewport: " + JSON.stringify(bounds));
        }
        assert.equal(await sizeControl.getAttribute("inputmode"), "decimal",
          "font size must be an editable numeric input without dropdown");
        const urlButton = shell(signatureSelector).getByRole("button", { name: "Import Image from URL" });
        // The toolbar button exists before OpenSigWeaveEditor.create() returns its adapter.
        // Avoid clicking during that initialization window in the visual layout matrix.
        await visualPage.waitForFunction(() => {
          const manager = Alpine.$data(document.querySelector('[x-data="signatureManager"]'));
          return manager.editing && !manager.isViewingHistoricalVersion
            && !!window.signatureRichEditor
            && !!document.getElementById("signature-template-editor").__openSigWeaveEditor;
        });
        await urlButton.scrollIntoViewIfNeeded();
        await urlButton.click();
        const urlSelector = '[x-data="signatureManager"] [role="dialog"][aria-label="Import Image from URL"]';
        const modalState = await visualPage.evaluate(() => {
          const manager = Alpine.$data(document.querySelector('[x-data="signatureManager"]'));
          return { editing: manager.editing, imageImportOpen: manager.imageImportOpen,
            historic: manager.isViewingHistoricalVersion,
            editorReady: !!window.signatureRichEditor };
        });
        console.log("[browser-smoke] signature URL dialog " + prefix + JSON.stringify(modalState));
        await inspect(urlSelector, "image-url-import");
        await close(urlSelector);
        await close(signatureSelector);
        await nav("Signature Groups");
        await visualPage.getByRole("button", { name: "+ Add Group" }).click();
        const groupSelector = '[x-data="signatureGroupManager"] [x-show="editing"][role="dialog"]';
        await inspect(groupSelector, "signature-group");
        await close(groupSelector);
        await visualPage.getByRole("button", { name: "+ Add Signature to Group" }).click();
        const memberSelector = '[x-data="signatureGroupManager"] [x-show="memberEditor"][role="dialog"]';
        await inspect(memberSelector, "group-member");
        await close(memberSelector);
        await nav("Rules");
        await visualPage.getByRole("button", { name: "+ Add Rule" }).click();
        const ruleSelector = '[x-data="ruleManager"] [role="dialog"]';
        await inspect(ruleSelector, "rule");
        await shell(ruleSelector).locator('input[x-model="form.time_limited"]').check();
        await inspect(ruleSelector, "timed-rule");
        // Changing the time toggle makes the draft dirty. The common modal
        // coordinator correctly asks for discard confirmation before closing.
        await shell(ruleSelector).locator("[data-osw-dialog-close]:visible").first().click();
        const discardTimedRule = visualPage.locator('[x-data="confirmModal"] [role="alertdialog"]');
        await discardTimedRule.waitFor({ state: "visible" });
        await discardTimedRule.getByRole("button", { name: "Confirm", exact: true }).click();
        await shell(ruleSelector).waitFor({ state: "hidden" });
        await nav("Domains");
        // Alpine's tab change is asynchronous. Measuring a hidden tab yields
        // zero-sized client rects even while getComputedStyle reports 14px.
        // Wait for the active section before testing rendered spacing.
        const domainSpacingSection = shell('[x-data="domainManager"]');
        await domainSpacingSection.waitFor({ state: "visible" });
        // Exercise real portal layout rather than relying on Tailwind utilities:
        // adjacent inline links need a visible gap, and bordered cards need
        // text insets without modifying tables or CKEditor email HTML.
        const spacing = await domainSpacingSection.evaluate(section => {
          const fixture = document.createElement("div");
          fixture.className = "bg-gray-800 rounded-lg border border-gray-700";
          fixture.innerHTML = '<span>Inset sample</span><div><a href="#first">First</a><a href="#second">Second</a></div>';
          section.appendChild(fixture);
          const css = getComputedStyle(fixture);
          const [first, second] = fixture.querySelectorAll("a");
          const result = {
            paddingLeft: parseFloat(css.paddingLeft),
            paddingRight: parseFloat(css.paddingRight),
            inlineLinkGap: second.getBoundingClientRect().left - first.getBoundingClientRect().right,
            computedLinkMargin: getComputedStyle(second).marginInlineStart,
            sectionVisible: section.getBoundingClientRect().width > 0,
            fixtureWidth: fixture.getBoundingClientRect().width,
            firstLinkWidth: first.getBoundingClientRect().width,
            secondLinkWidth: second.getBoundingClientRect().width,
          };
          fixture.remove();
          return result;
        });
        assert.ok(spacing.paddingLeft >= 16 && spacing.paddingRight >= 16,
          prefix + " bordered card needs an inset for text: " + JSON.stringify(spacing));
        assert.ok(spacing.sectionVisible && spacing.fixtureWidth > 0
          && spacing.firstLinkWidth > 0 && spacing.secondLinkWidth > 0,
          prefix + " link-spacing fixture must be rendered: " + JSON.stringify(spacing));
        assert.ok(spacing.inlineLinkGap >= 12,
          prefix + " adjacent links must remain separated: " + JSON.stringify(spacing));
        await visualPage.getByRole("button", { name: "+ Add Domain" }).click();
        const addDomainSelector = '[x-data="addDomainModal"] [role="dialog"]';
        await inspect(addDomainSelector, "add-domain");
        await close(addDomainSelector);
        const row = visualPage.locator('[x-data="domainManager"] tbody tr')
          .filter({ hasText: "browser-smoke-domain.test" });
        await row.getByRole("button", { name: "Manage Domain" }).click();
        const domainSelector = '[x-data="domainSettingsModal"] [role="dialog"]';
        await inspect(domainSelector, "domain-settings");
        // Inspect both switch states in the actual dialog at every viewport
        // and appearance. A throwaway unbound input prevents Alpine form dirtiness.
        const switchGeometry = await shell(domainSelector).locator("input.osw-switch").first().evaluate(async source => {
          const probe = document.createElement("input");
          probe.type = "checkbox";
          probe.className = "osw-switch";
          source.parentElement.appendChild(probe);
          const sample = () => {
            const track = getComputedStyle(probe);
            const thumb = getComputedStyle(probe, "::before");
            const width = parseFloat(track.width), height = parseFloat(track.height);
            const border = parseFloat(track.borderLeftWidth);
            const left = parseFloat(thumb.left), top = parseFloat(thumb.top);
            const thumbWidth = parseFloat(thumb.width), thumbHeight = parseFloat(thumb.height);
            const translation = thumb.transform === "none" ? 0 : new DOMMatrixReadOnly(thumb.transform).m41;
            return {
              borderColor: track.borderTopColor,
              fillColor: track.backgroundColor,
              thumbColor: thumb.backgroundColor,
              leftGap: border + left + translation,
              rightGap: width - border - left - thumbWidth - translation,
              topGap: border + top,
              bottomGap: height - border - top - thumbHeight,
            };
          };
          try {
            probe.checked = false;
            await new Promise(resolve => setTimeout(resolve, 220));
            const off = sample();
            probe.checked = true;
            await new Promise(resolve => setTimeout(resolve, 220));
            return { off, on: sample() };
          } finally {
            probe.remove();
          }
        });
        // A two-state switch is centered *vertically* in each state. Its
        // horizontal symmetry is mirrored between OFF and ON, not within a
        // single state: the thumb must be at the opposite end of the track.
        for (const [state, geometry] of Object.entries(switchGeometry)) {
          assert.ok(Math.abs(geometry.topGap - geometry.bottomGap) <= 1,
            prefix + " switch thumb must be vertically centered in " + state + ": " + JSON.stringify(geometry));
          assert.ok(geometry.leftGap >= 3 && geometry.rightGap >= 3,
            prefix + " switch knob needs clearance from both track edges in " + state);
        }
        assert.ok(Math.abs(switchGeometry.off.leftGap - switchGeometry.on.rightGap) <= 1,
          prefix + " OFF left inset must equal ON right inset: " + JSON.stringify(switchGeometry));
        assert.ok(Math.abs(switchGeometry.off.rightGap - switchGeometry.on.leftGap) <= 1,
          prefix + " switch travel must be mirrored between states: " + JSON.stringify(switchGeometry));
        assert.ok(Math.abs(switchGeometry.off.leftGap - switchGeometry.off.topGap) <= 1,
          prefix + " switch thumb must have equal inset from left and top when OFF");
        assert.ok(Math.abs(switchGeometry.on.rightGap - switchGeometry.on.bottomGap) <= 1,
          prefix + " switch thumb must have equal inset from right and bottom when ON");
        const neutral = (switchGeometry.off.borderColor.match(/\d+/g) || []).slice(0, 3).map(Number);
        assert.ok(neutral.length === 3 && neutral[0] >= neutral[1] && neutral[1] >= neutral[2],
          prefix + " unchecked outline must use neutral warm gray, not blue");
        assert.notEqual(switchGeometry.off.borderColor, "rgb(255, 255, 255)",
          prefix + " unchecked outline must not have a white halo");
        assert.equal(switchGeometry.on.borderColor, switchGeometry.on.fillColor,
          prefix + " checked outline must use the same warm accent as its track");
        await shell(domainSelector).getByRole("button", { name: "Users & Overrides" }).click();
        // The Users view fetches asynchronously. Wait for its content to settle
        // before measuring footer position across a body scroll.
        await visualPage.waitForFunction(() => {
          const controller = Alpine.$data(document.querySelector('[x-data="domainSettingsModal"]'));
          return controller.modalTab === "users" && !controller.userLoading;
        });
        await inspect(domainSelector, "domain-users");
        await close(domainSelector);
        assert.equal(await visualPage.locator('[x-data="sanitizerModal"]').count(), 0,
          "HTML import must not open a paste dialog");
        assert.equal(await visualPage.locator('input[data-osw-html-import-input="admin"]').getAttribute("accept"),
          ".html,.htm,text/html", "administrator HTML import must use the shared file picker");
        await visualPage.evaluate(() => window.dispatchEvent(new CustomEvent("open-preview", { detail: { html: "<p>Preview</p>", rendered: true } })));
        const previewSelector = '[x-data="previewModal"] [role="dialog"]';
        await inspect(previewSelector, "preview");
        await close(previewSelector);
        await visualPage.evaluate(() => window.dispatchEvent(new CustomEvent("open-confirm", { detail: { action: "clear-user" } })));
        const confirmSelector = '[x-data="confirmModal"] [role="alertdialog"]';
        await inspect(confirmSelector, "confirmation");
        await shell(confirmSelector).getByRole("button", { name: "Cancel", exact: true }).click();
        await shell(confirmSelector).waitFor({ state: "hidden" });
        assert.equal(await visualPage.evaluate(() => document.body.classList.contains("osw-overlay-open")), false);
      } finally {
        await visualContext.close();
      }
    }
    checkpoint("dialog visual matrix: complete");

    // Narrow phones and tablet layouts share one functional viewport check.
    for (const [width, height] of [[390, 844], [320, 568], [768, 1024]]) {
    const mobileContext = await browser.newContext({ viewport: { width, height } });
    await mobileContext.addCookies(await page.context().cookies());
    const mobilePage = await mobileContext.newPage();
    await mobilePage.goto(baseURL + "/admin/domains");
    await mobilePage.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    const mobileLayout = await mobilePage.evaluate(() => ({
      documentWidth: document.documentElement.scrollWidth,
      viewportWidth: document.documentElement.clientWidth,
    }));
    assert.ok(mobileLayout.documentWidth <= mobileLayout.viewportWidth + 2,
      "mobile administrative view must not scroll horizontally: " + JSON.stringify(mobileLayout));
    // User and Admin overrides share the same CKEditor toolbar. Exercise it
    // at phone/tablet widths rather than only testing the admin tables.
    // The local administrator must never gain User rights. Test the
    // responsive personal editor under an independently authorized User cookie.
    assert.equal((await mobilePage.request.get(baseURL + "/user")).status(), 403,
      "administrator-only mobile session must not access the personal editor");
    const mobileUserContext = await browser.newContext({ viewport: { width, height } });
    await mobileUserContext.addCookies([{
      name: "opensigweave-session", value: process.env.BROWSER_TEST_NORMAL_USER_SESSION,
      domain: "localhost", path: "/", httpOnly: true, secure: false, sameSite: "Lax",
    }]);
    const mobileUserPage = await mobileUserContext.newPage();
    assert.equal((await mobileUserPage.goto(baseURL + "/user")).status(), 200,
      "mapped mobile User session should open the personal editor");
    const mobileEditor = mobileUserPage.locator("#user-rich-editor .ck-editor__editable");
    await mobileEditor.waitFor({ state: "visible" });
    const responsiveEditor = await mobileUserPage.evaluate(() => {
      const host = document.querySelector("#user-rich-editor");
      const items = host.querySelector(".ck-toolbar__items");
      const fields = [...host.querySelectorAll(".osw-ckeditor-font-input input")];
      return {
        viewport: innerWidth,
        documentWidth: document.documentElement.scrollWidth,
        toolbarWrap: getComputedStyle(items).flexWrap,
        hostWidth: host.getBoundingClientRect().width,
        sourceAfterDivider: [...items.querySelectorAll(".ck-button")]
          .find(button => button.querySelector(".ck-button__label")?.textContent.trim() === "Source")
          ?.previousElementSibling?.classList.contains("ck-toolbar__separator"),
        themeButtonAtRight: (() => {
          const button = items.querySelector(".ck-button.osw-editor-theme-cycle");
          return !!button && button === items.lastElementChild
            && button.getBoundingClientRect().right >= items.getBoundingClientRect().right - 20;
        })(),
        fieldBounds: fields.map(field => {
          const rect = field.getBoundingClientRect();
          return { left: rect.left, right: rect.right };
        })
      };
    });
    assert.ok(responsiveEditor.documentWidth <= responsiveEditor.viewport + 2,
      "personal editor must not cause horizontal page scrolling: " + JSON.stringify(responsiveEditor));
    assert.equal(responsiveEditor.toolbarWrap, "wrap",
      "personal CKEditor toolbar must wrap instead of clipping controls");
    assert.equal(responsiveEditor.sourceAfterDivider, true,
      "SourceEditing must remain after a divider on responsive toolbars");
    assert.equal(responsiveEditor.themeButtonAtRight, true,
      "the icon-only theme cycle must remain at the right edge on responsive toolbars");
    assert.equal(responsiveEditor.fieldBounds.length, 2,
      "both shared font controls must be present in narrow user editor");
    assert.ok(responsiveEditor.fieldBounds.every(rect => rect.left >= -2
      && rect.right <= responsiveEditor.viewport + 2),
      "font controls must remain reachable without horizontal page scrolling");
    await mobileUserContext.close();
    await mobilePage.goto(baseURL + "/admin/domains");
    await mobilePage.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    const mobileRow = mobilePage.locator('[x-data="domainManager"] tbody tr').filter({ hasText: "browser-smoke-domain.test" });
    await mobileRow.getByRole("button", { name: "Manage Domain", exact: true }).click();
    await mobilePage.locator('[x-data="domainSettingsModal"]').getByRole("button", { name: "Users & Overrides", exact: true }).click();
    await mobilePage.getByRole("heading", { name: "Domain users" }).waitFor({ state: "visible" });
    const mobileOverlayOverflow = await mobilePage.evaluate(() => {
      const modal = document.querySelector('[x-data="domainSettingsModal"]');
      return { scrollWidth: modal.scrollWidth, clientWidth: modal.clientWidth };
    });
    assert.ok(mobileOverlayOverflow.scrollWidth <= mobileOverlayOverflow.clientWidth + 2,
      "domain dialog overlay must not overflow horizontally: " + JSON.stringify(mobileOverlayOverflow));
    assert.equal(await mobilePage.evaluate(() => document.body.classList.contains("osw-overlay-open")), true,
      "opening a dialog must lock background scrolling");
    await mobilePage.locator('[x-data="domainSettingsModal"]').getByRole("button", { name: "Close", exact: true }).click();
    await mobilePage.waitForFunction(() => !document.body.classList.contains("osw-overlay-open"));
    await mobileContext.close();
    }

    // Delete the test domain and verify it is removed from persistence and the UI.
    await domainRow.getByRole("button", { name: "Delete", exact: true }).click();
    const deleteDomainResponse = page.waitForResponse(response =>
      response.request().method() === "DELETE"
      && response.url().endsWith("/domains/" + createdDomain.id)
      && response.status() === 200
    );
    const deleteDomainNavigation = page.waitForNavigation({ waitUntil: "domcontentloaded" });
    await confirmDialog.getByRole("button", { name: "Confirm", exact: true }).click();
    await Promise.all([deleteDomainResponse, deleteDomainNavigation]);
    await page.getByRole("button", { name: "Admin", exact: true }).click();
    await page.getByRole("button", { name: "Domains", exact: true }).click();
    await domainPanel.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
    assert.equal(await domainPanel.locator("tbody tr").filter({ hasText: "browser-smoke-domain.test" }).count(), 0,
      "deleted domain must disappear from the administrator UI");
    assert.equal((await (await page.request.get(baseURL + "/domains/")).json())
      .some(item => item.domain_name === "browser-smoke-domain.test"), false,
      "deleted domain must no longer be returned by the API");

    const deleteSsoProvider = await page.evaluate(async () => {
      const response = await fetch("/api/admin/identity-providers/browser-smoke-login-provider", { method: "DELETE" });
      return { status: response.status, body: await response.text() };
    });
    assert.equal(deleteSsoProvider.status, 200,
      "browser smoke SSO provider cleanup failed: " + deleteSsoProvider.body);

    checkpoint("domain lifecycle: complete");
    // Exercise normal-user authorization with signed, non-admin browser sessions.
    // The CI workflow signs these sessions with the same secret used by SessionMiddleware.
    const normalContext = await browser.newContext();
    await normalContext.addCookies([{
      name: "opensigweave-session",
      value: process.env.BROWSER_TEST_NORMAL_USER_SESSION,
      domain: 'localhost',
      path: '/',
      httpOnly: true,
      secure: false,
      sameSite: "Lax",
    }]);
    const normalPage = await normalContext.newPage();
    const normalHome = await normalPage.goto(baseURL + "/");
    assert.equal(normalHome.status(), 200, "regular signature user can open the portal");
    await normalPage.locator("#logout-button").waitFor();
    assert.equal(await normalPage.getByRole("button", { name: "Admin", exact: true }).count(), 0,
      "regular users must not see administrator navigation");
    const normalSignature = await normalPage.request.get(baseURL + "/api/my-signature");
    assert.equal(normalSignature.status(), 200, "regular user can read only their personal signature");
    assert.equal((await normalSignature.json()).html_content, "");
    // Authorized personal editors must support the same real CKEditor image
    // chooser as administrator templates, not only an HTML-source workaround.
    const normalEditor = normalPage.locator("#user-rich-editor .ck-editor__editable");
    await normalEditor.waitFor({ state: "visible" });
    const normalToolbar = normalPage.locator("#user-rich-editor .ck-toolbar");
    const personalUploadButton = normalToolbar.getByRole("button", { name: /image/i }).first();
    await personalUploadButton.waitFor({ state: "visible" });
    const normalChooserPromise = normalPage.waitForEvent("filechooser");
    const normalUploadPromise = normalPage.waitForResponse(response =>
      response.request().method() === "POST"
      && response.url().endsWith("/api/signature-assets")
      && response.status() === 201
    );
    await normalEditor.fill("Personal image round trip");
    await personalUploadButton.click();
    const normalChooser = await normalChooserPromise;
    await normalChooser.setFiles({
      name: imageFixtures.png.name,
      mimeType: imageFixtures.png.type,
      buffer: Buffer.from(imageFixtures.png.base64, "base64")
    });
    const normalAsset = (await (await normalUploadPromise).json()).url;
    await normalPage.waitForFunction(path =>
      document.querySelector("#raw-html-editor").value.includes(path), normalAsset);
    const normalSavePromise = normalPage.waitForResponse(response =>
      response.request().method() === "POST" && response.url().endsWith("/api/my-signature")
    );
    await normalPage.locator("#save-user-signature").click();
    assert.equal((await normalSavePromise).status(), 200,
      "personal editor must save signatures containing managed images");
    await normalPage.reload();
    await normalEditor.waitFor({ state: "visible" });
    assert.ok((await normalPage.locator("#raw-html-editor").inputValue()).includes(normalAsset),
      "personal image URL must survive saving and reopening");
    assert.ok(await normalEditor.locator('img[src*="/signature-assets/"]').count() >= 1,
      "saved personal image must render in CKEditor on reopen");
    const rows = await normalPage.locator(".osw-profile-row").evaluateAll(elements => elements.map(row => {
      const dt = row.querySelector("dt");
      const dd = row.querySelector("dd");
      const labelRect = dt.getBoundingClientRect();
      const valueRect = dd.getBoundingClientRect();
      return {
        label: dt.textContent.trim(),
        sameLine: Math.abs(labelRect.top - valueRect.top) <= 3,
        hasTooltip: dd.title === dd.textContent,
        nowrap: getComputedStyle(dd).whiteSpace === "nowrap"
      };
    }));
    assert.equal(rows.length, 4, "Your Profile must render one row per attribute");
    assert.ok(rows.every(row => row.sameLine && row.hasTooltip && row.nowrap),
      "profile values must align with labels and remain accessible: " + JSON.stringify(rows));
    // Exercise effective viewport layouts at the requested 50–150% scaling.
    // CSS zoom is a layout regression surrogate; manual browser UI zoom still
    // needs confirmation outside the headless test runner.
    for (const zoom of [0.5, 0.75, 1, 1.25, 1.5]) {
      const bounds = await normalPage.evaluate(async factor => {
        document.documentElement.style.zoom = String(factor);
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        const host = document.querySelector("#user-rich-editor").getBoundingClientRect();
        const fieldRects = [...document.querySelectorAll("#user-rich-editor .osw-ckeditor-font-input input")]
          .map(field => field.getBoundingClientRect());
        return {
          documentWidth: document.documentElement.scrollWidth,
          viewport: document.documentElement.clientWidth,
          editorLeft: host.left,
          editorRight: host.right,
          fieldsVisible: fieldRects.every(rect => rect.left >= -2 && rect.right <= innerWidth + 2)
        };
      }, zoom);
      assert.ok(bounds.documentWidth <= bounds.viewport + 3 && bounds.fieldsVisible,
        "personal editor must not overflow at zoom " + zoom + ": " + JSON.stringify(bounds));
    }
    await normalPage.evaluate(() => { document.documentElement.style.zoom = ""; });
    await normalPage.locator("#user-rich-editor .osw-editor-import-url-button").click();
    const overrideImport = normalPage.locator('[x-data="overrideImageImporter"] .osw-modal-shell');
    await overrideImport.waitFor({ state: "visible" });
    await overrideImport.getByRole("button", { name: "Cancel" }).click();
    await overrideImport.waitFor({ state: "hidden" });
    checkpoint("normal-user CKEditor image lifecycle and zoom: complete");
    const deniedAdminApi = await normalPage.request.get(baseURL + "/api/admin/signatures");
    assert.equal(deniedAdminApi.status(), 403, "regular user must be denied administrator APIs");
    assert.equal((await normalPage.request.get(baseURL + "/admin/signatures")).status(), 403,
      "a regular user must not open administrator deep links");
    const regularSocket = await normalPage.evaluate(() => new Promise(resolve => {
      const scheme = location.protocol === "https:" ? "wss:" : "ws:";
      const socket = new WebSocket(scheme + "//" + location.host + "/ws/portal");
      const observed = [];
      let finished = false;
      const finish = () => {
        if (finished) return;
        finished = true;
        socket.close();
        resolve(observed);
      };
      socket.addEventListener("open", () => socket.send(JSON.stringify({ type: "subscribe-status" })));
      socket.addEventListener("message", event => {
        try { observed.push(JSON.parse(event.data)); } catch (_error) {}
        if (observed.length) setTimeout(finish, 250);
      });
      setTimeout(finish, 2000);
    }));
    assert.ok(regularSocket.some(message => message.type === "ready" && message.status_available === false),
      "regular users may connect but must not be granted system status access");
    assert.ok(!regularSocket.some(message => message.type === "system-status"),
      "regular users must not receive private system diagnostic frames");
    const deniedDirectory = await normalPage.request.get(baseURL + "/api/admin/domains/1/users");
    assert.equal(deniedDirectory.status(), 403, "regular user must not enumerate domain users");
    const savedPersonalSignature = await normalPage.request.post(baseURL + "/api/my-signature", {
      headers: { "X-CSRF-Token": "ci-normal-user-csrf-token" },
      data: { html_content: "<p>Normal user browser signature</p>" },
    });
    assert.equal(savedPersonalSignature.status(), 200,
      "regular user can save a personal override when the assigned domain permits it");
    const savedSignature = await normalPage.request.get(baseURL + "/api/my-signature");
    assert.equal((await savedSignature.json()).html_content, "<p>Normal user browser signature</p>");
    await normalContext.close();

    checkpoint("normal-user authorization: complete");
    const restrictedContext = await browser.newContext();
    await restrictedContext.addCookies([{
      name: "opensigweave-session",
      value: process.env.BROWSER_TEST_RESTRICTED_USER_SESSION,
      domain: 'localhost',
      path: '/',
      httpOnly: true,
      secure: false,
      sameSite: "Lax",
    }]);
    const restrictedPage = await restrictedContext.newPage();
    const restrictedHome = await restrictedPage.goto(baseURL + "/");
    assert.equal(restrictedHome.status(), 200, "restricted-domain user can open the portal");
    await restrictedPage.getByRole("heading", { name: "Editing Disabled" }).waitFor();
    const disabledSaveButton = restrictedPage.locator("#save-user-signature");
    assert.equal(await disabledSaveButton.isDisabled(), true,
      "domain override policy must disable personal signature editing in the UI");
    const deniedOverrideSave = await restrictedPage.request.post(baseURL + "/api/my-signature", {
      headers: { "X-CSRF-Token": "ci-restricted-user-csrf-token" },
      data: { html_content: "<p>Must be rejected</p>" },
    });
    assert.equal(deniedOverrideSave.status(), 403,
      "domain override policy must also be enforced by the API");
    const deniedImageUpload = await restrictedPage.request.post(baseURL + "/api/signature-assets", {
      headers: { "X-CSRF-Token": "ci-restricted-user-csrf-token", "Content-Type": "image/png" },
      data: Buffer.from(imageFixtures.png.base64, "base64"),
    });
    assert.equal(deniedImageUpload.status(), 403,
      "restricted domain may not upload signature images");
    assert.equal(await restrictedPage.locator("#user-rich-editor .ck-toolbar").getByRole("button", { name: /image/i }).count(), 0,
      "restricted editor must not expose image upload controls");
    await restrictedContext.close();

    assert.deepEqual(pageErrors, [], "browser runtime must not raise uncaught JavaScript errors");
    const cspViolations = await page.evaluate(() => window.__cspViolations || []);
    assert.deepEqual(cspViolations, [],
      "The exercised portal and CKEditor workflows must not produce CSP violation events: " + JSON.stringify(cspViolations));
    const inlineStyleElements = await page.locator("[style]").evaluateAll(elements => elements.map(element => ({ tag: element.tagName, className: element.className, style: element.getAttribute("style") })).slice(0, 30));
    process.stdout.write("CSP report-only browser violations during exercised portal/editor workflows: " + JSON.stringify(cspViolations) + "\\n");
    process.stdout.write("Inline style elements: " + JSON.stringify(inlineStyleElements) + "\\n");
    checkpoint("session: expired browser session must leave stale admin navigation");
    const expiredContext = await browser.newContext();
    await expiredContext.addCookies(await page.context().cookies());
    try {
      const expiredPage = await expiredContext.newPage();
      await expiredPage.goto(baseURL + "/admin/domains");
      await expiredPage.getByRole("heading", { name: "Managed Domains" }).waitFor({ state: "visible" });
      assert.equal((await expiredPage.request.get(baseURL + "/api/session/status")).status(), 204);
      // Simulates expiration/logout in another tab while this page stays open.
      await expiredContext.clearCookies();
      // The session guard may redirect proactively before the user manages
      // to click another tab. A Playwright click racing that redirect must not
      // be mistaken for an application failure.
      if (new URL(expiredPage.url()).pathname !== "/login") {
        try {
          await expiredPage.getByRole("button", { name: "Signatures", exact: true }).click({ timeout: 5000 });
        } catch (error) {
          if (new URL(expiredPage.url()).pathname !== "/login") throw error;
        }
      }
      await expiredPage.waitForURL("**/login");
      await expiredPage.getByLabel("Email address").waitFor();
    } finally {
      await expiredContext.close();
    }
    await page.locator("#logout-button").click();
    await page.waitForURL("**/login");
    await page.getByLabel("Email address").waitFor();
    const protectedPage = await page.request.get(baseURL + "/", { timeout: 15000 });
    assert.equal(protectedPage.status(), 200);
    assert.match(protectedPage.url(), /\/login$/, "logged-out session must be redirected to login");
    process.stdout.write("Browser smoke passed: administrator login, personal API, all admin sections, branding upload/reset, scheduling create/update/delete, export ZIP download and import preview, signature create/update/versioning, group create/update/member-weight update/membership removal/group delete, GROUP rule create/update/delete, regular-user authorization, domain override allow/deny policies, logout and session invalidation.\n");
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  process.stderr.write((error && error.stack) || String(error));
  process.exitCode = 1;
});
