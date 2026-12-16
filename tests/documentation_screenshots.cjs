const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const { chromium } = require("playwright");

const base = "http://localhost:8085";
const output = "test-artifacts/documentation";
const slug = value => value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

async function main() {
  const browser = await chromium.launch({ headless: true });
  const manifest = [];
  try {
    for (const theme of ["light", "dark"]) {
      const context = await browser.newContext({
        viewport: { width: 1920, height: 1080 },
        deviceScaleFactor: 1, locale: "en-US", colorScheme: theme,
        reducedMotion: "reduce",
      });
      try {
        await context.addInitScript(mode => localStorage.setItem("opensigweave.theme.v1", mode), theme);
        const page = await context.newPage();
        const dir = output + "/" + theme;
        await fs.mkdir(dir, { recursive: true });
        async function capture(name) {
          await page.waitForFunction(mode => document.documentElement.dataset.theme === mode, theme);
          await page.evaluate(async () => { await document.fonts.ready; });
          await page.waitForTimeout(500);
          const file = theme + "/" + slug(name) + ".png";
          await page.screenshot({ path: output + "/" + file, animations: "disabled" });
          manifest.push({ file, path: new URL(page.url()).pathname });
        }
        assert.equal((await page.goto(base + "/login")).status(), 200);
        await capture("login");
        await page.getByLabel("Email address").fill(process.env.BROWSER_TEST_EMAIL);
        await page.getByLabel("Password").fill(process.env.BROWSER_TEST_PASSWORD);
        await page.getByRole("button", { name: "Sign in" }).click();
        await page.waitForURL(url => url.pathname === "/admin/system");
        await page.locator("#logout-button").waitFor();
        const sections = [
          ["System", "System Status"], ["Identity Providers", "Identity Providers"],
          ["Domains", "Managed Domains"], ["Signatures", "Signature Catalog"],
          ["Signature Groups", "Signature Groups"], ["Rules", "Signature Rules"],
          ["Branding", "Branding"], ["Backup", "Backup Management"],
          ["Import / Export", "Import / Export"],
        ];
        for (const [tab, heading] of sections) {
          await page.getByRole("button", { name: tab, exact: true }).click();
          if (tab === "System") await page.getByRole("button", { name: "System Status", exact: true }).click();
          await page.getByRole("heading", { name: heading, exact: true }).waitFor();
          await capture(tab);
        }
        // Discover the actual system subnavigation without inventing routes.
        await page.getByRole("button", { name: "System", exact: true }).click();
        const status = page.getByRole("button", { name: "System Status", exact: true });
        await status.waitFor();
        const siblings = await status.evaluate(el => [...el.parentElement.querySelectorAll("button")]
          .map(button => button.textContent.trim()).filter(Boolean));
        for (const label of [...new Set(siblings)]) {
          if (label === "System Status") continue;
          const tab = page.getByRole("button", { name: label, exact: true });
          if (await tab.count() === 1 && await tab.isVisible() && await tab.isEnabled()) {
            await tab.click();
            await capture("system-" + label);
          }
        }
      } finally { await context.close(); }
    }
  } finally {
    await browser.close();
    await fs.mkdir(output, { recursive: true });
    await fs.writeFile(output + "/manifest.json", JSON.stringify(manifest, null, 2));
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
