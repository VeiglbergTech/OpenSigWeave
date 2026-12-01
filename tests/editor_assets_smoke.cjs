// Unit-level simulation of the CSP-safe, shared, retryable CKEditor asset loader.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const loaderSource = fs.readFileSync("static/js/editor-assets.js", "utf8");
const template = fs.readFileSync("templates/index.html", "utf8");
const assetPaths = [
  "/static/vendor/ckeditor5/49.1.0/ckeditor5.css",
  "/static/vendor/ckeditor5/49.1.0/ckeditor5.js",
  "/static/js/rich-editor.js"
];
function environment({ failedPath = "", timeoutPath = "" } = {}) {
  const calls = [];
  const failures = new Map();
  const window = {};
  const head = {
    appendChild(node) {
      const url = node.src || node.href;
      const path = url.split("?")[0];
      calls.push(path);
      queueMicrotask(() => {
        if (node.removed) return;
        if (path === timeoutPath && !failures.has(path)) {
          failures.set(path, 1);
          return;
        }
        if (path === failedPath && !failures.has(path)) {
          failures.set(path, 1);
          node.onerror();
          return;
        }
        if (path.endsWith("ckeditor5.js")) window.CKEDITOR = {ClassicEditor: {}};
        if (path.endsWith("rich-editor.js")) window.OpenSigWeaveEditor = {create() {}};
        node.onload();
      });
      return node;
    }
  };
  const document = {
    head,
    createElement(tag) {
      return {
        tag, removed:false, setAttribute() {},
        remove() { this.removed = true; }
      };
    }
  };
  vm.runInNewContext(loaderSource, {
    window, document, console,
    setTimeout: (callback, ms) => setTimeout(callback, timeoutPath ? 5 : ms),
    clearTimeout
  }, {filename:"editor-assets.js"});
  return { window, calls };
}
async function run() {
  assert.doesNotMatch(template, /<script[^>]+src="\/static\/vendor\/ckeditor5\//);
  assert.doesNotMatch(template, /<link[^>]+href="\/static\/vendor\/ckeditor5\//);
  assert.doesNotMatch(template, /<script[^>]+src="\/static\/js\/rich-editor\.js/);
  assert.match(template, /src="\/static\/js\/editor-assets\.js\?v=/);
  assert.doesNotMatch(loaderSource, /\beval\s*\(|\bnew\s+Function\b/);
  const portal = fs.readFileSync("static/js/portal.js", "utf8");
  assert.match(portal, /if \(!personalEditorReady\)/,
    "personal editor must block saving before its initial effective signature loads");
  assert.match(portal, /if \(this\.editorLoading\)/,
    "catalog editor must block saves while its instance initializes");
  assert.match(portal, /if \(this\.adminEditorLoading\)/,
    "administrator override must block saving while fetching a different user");
  assert.match(portal, /if \(request !== this\.adminEditorLoadToken \|\| this\.editingUserEmail !== email\) return;\s*document\.getElementById\('admin-raw-html-editor'\)\.value = content/,
    "late administrator lookups must not overwrite newer user drafts");

  const happy = environment();
  assert.equal(happy.calls.length, 0, "non-editor page must not fetch CKEditor");
  await Promise.all(Array.from({length: 5}, () => happy.window.OpenSigWeaveEditorAssets.load()));
  for (const path of assetPaths)
    assert.equal(happy.calls.filter(x => x === path).length, 1, "concurrent load duplicated " + path);
  await happy.window.OpenSigWeaveEditorAssets.load();
  assert.equal(happy.calls.length, 3, "warm load must not refetch any assets");

  const retry = environment({failedPath:assetPaths[0]});
  await assert.rejects(retry.window.OpenSigWeaveEditorAssets.load(), /Could not load visual editor resource/);
  await retry.window.OpenSigWeaveEditorAssets.load();
  assert.equal(retry.calls.filter(x => x === assetPaths[0]).length, 2, "failed CSS must retry");
  assert.equal(retry.calls.filter(x => x === assetPaths[1]).length, 1, "successful JS must be reused");
  assert.equal(retry.calls.filter(x => x === assetPaths[2]).length, 1);

  const timedOut = environment({timeoutPath:assetPaths[1]});
  await assert.rejects(timedOut.window.OpenSigWeaveEditorAssets.load(), /timed out/);
  await timedOut.window.OpenSigWeaveEditorAssets.load();
  assert.equal(timedOut.calls.filter(x => x === assetPaths[1]).length, 2, "timed-out JS must retry");
  console.log("CKEditor lazy asset loader: cold, concurrent, warm, error and timeout checks passed");
}
run().catch(error => { console.error(error); process.exitCode = 1; });
