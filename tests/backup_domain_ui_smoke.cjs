/* Isolated client regressions for backup history and destination rendering.
 * Run with: node tests/backup_domain_ui_smoke.cjs
 * No server, real backup archive or browser required. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const portal = fs.readFileSync(path.join(__dirname, "../static/js/portal.js"), "utf8");
const start = portal.indexOf("function backupManager() {");
const end = portal.indexOf("function systemStatusManager() {", start);
assert.ok(start !== -1 && end > start, "Backup manager must exist");

let source = [];
const requests = [];
const fragment = () => ({
    children: [],
    appendChild(node) { this.children.push(node); }
});
const document = {
    createDocumentFragment: fragment,
    createTextNode(value) { return { type: "text", text: value }; },
    createElement(tag) { return { type: tag }; }
};
const fetch = async (target) => {
    const url = new URL(target, "https://example.test");
    assert.equal(url.pathname, "/api/admin/backups/history");
    const q = url.searchParams;
    requests.push(q.toString());
    const page = Number(q.get("page"));
    const perPage = Number(q.get("page_size"));
    assert.equal(perPage, 7);
    assert.ok(page > 0);
    let rows = source.filter(item =>
        (!q.get("status") || item.status === q.get("status")) &&
        (!q.get("rule_id") || item.rule_id === q.get("rule_id"))
    );
    rows = rows.sort((a, b) => q.get("order") === "oldest"
        ? a.id.localeCompare(b.id) : b.id.localeCompare(a.id));
    return {
        ok: true,
        async json() {
            return { items: rows.slice((page - 1) * perPage, page * perPage),
                total: rows.length, page, page_size: perPage };
        }
    };
};
const context = { URLSearchParams, fetch, document };
vm.createContext(context);
vm.runInContext(portal.slice(portal.indexOf("// BEGIN SHARED ERROR DIAGNOSTICS"), portal.indexOf("// END SHARED ERROR DIAGNOSTICS")) + "\n" + portal.slice(start, end) + "\nthis.makeBackupManager = backupManager;", context);
const manager = context.makeBackupManager();
const make = n => Array.from({ length: n }, (_, i) => ({
    id: String(i + 1).padStart(32, "0"),
    status: i % 2 ? "failed" : "success",
    rule_id: "a".repeat(32),
    requested_at: new Date(1700000000000 + i * 1000).toISOString()
}));
(async () => {
    await manager.fetchHistory();
    assert.equal(manager.historyTotal, 0);
    assert.equal(manager.historyPageCount, 1);
    assert.equal(manager.filteredHistory.length, 0);

    source = make(7);
    await manager.fetchHistory();
    assert.equal(manager.historyPageCount, 1);
    assert.equal(manager.history.length, 7);
    manager.nextHistoryPage();
    assert.equal(manager.historyPage, 1);

    source = make(8);
    await manager.fetchHistory();
    assert.equal(manager.historyPageCount, 2);
    await manager.nextHistoryPage();
    assert.equal(manager.historyPage, 2);
    assert.equal(manager.history.length, 1);
    assert.equal(manager.history[0].id, source[0].id);
    await manager.previousHistoryPage();
    assert.equal(manager.historyPage, 1);
    assert.equal(manager.history[0].id, source[7].id);

    source = make(18);
    await manager.fetchHistory();
    assert.equal(manager.historyPageCount, 3);
    await manager.nextHistoryPage();
    await manager.nextHistoryPage();
    assert.equal(manager.history.length, 4);
    assert.equal(manager.historyPage, 3);

    manager.historyStatus = "success";
    await manager.refreshHistoryFirstPage();
    assert.equal(manager.historyPage, 1);
    assert.equal(manager.historyTotal, 9);
    assert.ok(manager.history.every(x => x.status === "success"));
    manager.historyStatus = "";
    manager.historyOrder = "oldest";
    await manager.refreshHistoryFirstPage();
    assert.equal(manager.history[0].id, source[0].id);
    await manager.nextHistoryPage();
    assert.equal(manager.history[0].id, source[7].id);

    manager.historyOrder = "newest";
    await manager.refreshHistoryFirstPage();
    await manager.nextHistoryPage();
    await manager.nextHistoryPage();
    source = make(14);
    await manager.fetchHistory();
    assert.equal(manager.historyPage, 2);
    assert.equal(manager.historyTotal, 14);
    assert.equal(manager.history.length, 7);
    source = make(15);
    await manager.fetchHistory();
    assert.equal(manager.historyTotal, 15);
    assert.equal(manager.historyPageCount, 3);

    manager.historyRule = "b".repeat(32);
    await manager.refreshHistoryFirstPage();
    assert.equal(manager.historyTotal, 0);
    manager.historyRule = "";
    await manager.refreshHistoryFirstPage();
    assert.equal(manager.historyTotal, 15);
    assert.ok(requests.every(q => q.includes("page_size=7")));

    // API status=success proves encrypted publication, not a new-host restore.
    manager.openHistoryDetails({ status: "success",
        verification_level: "encrypted-archive-verified",
        full_restore_tested: false, duration_seconds: null });
    assert.equal(manager.detailVerification(), "Encrypted archive verified (restore not proven)");
    assert.equal(manager.detailRestoreProof(), "Not tested");
    assert.equal(manager.detailDuration(), "—");
    manager.openHistoryDetails({ status: "failed",
        verification_level: "not-verified", full_restore_tested: false,
        duration_seconds: 0 });
    assert.equal(manager.detailVerification(), "Not verified");
    assert.equal(manager.detailDuration(), "0 s");
    manager.openHistoryDetails({ status: "success", full_restore_tested: true });
    assert.equal(manager.detailVerification(), "Unknown");
    assert.equal(manager.detailRestoreProof(), "Tested");
    manager.openHistoryDetails({ status: "pending" });
    assert.equal(manager.detailRestoreProof(), "Unknown");
    assert.equal(manager.detailDuration(), "—");

    const destination = "/var/lib/opensigweave/backups/daily/backup-file.tar.gz";
    const span = { textContent: "", children: [], replaceChildren(frag) {
        this.children = frag.children;
        this.textContent = frag.children.filter(item => item.type === "text")
            .map(item => item.text).join("");
    } };
    manager.renderDestination(span, { type: "local", local_path: destination });
    assert.equal(span.textContent, destination);
    assert.equal(span.children.filter(node => node.type === "wbr").length,
        destination.split("/").length - 1);
    const count = span.children.length;
    manager.renderDestination(span, { type: "local", local_path: destination });
    assert.equal(span.children.length, count);
    const unsafe = "/tmp/<img src=x onerror=alert(1)>/archive.tar.gz";
    manager.renderDestination(span, { type: "local", local_path: unsafe });
    assert.equal(span.textContent, unsafe);
    assert.ok(span.children.every(node => node.type === "text" || node.type === "wbr"));
    const smb = manager.locationDescription({ type: "smb", server: "host",
        share: "backups", directory: "daily/archive" });
    manager.renderDestination(span, { type: "local", local_path: smb });
    assert.equal(span.textContent, smb);
    assert.ok(span.children.some(node => node.type === "wbr"));
    console.log("Backup/domain UI client smoke: OK");
})().catch(err => { console.error(err); process.exitCode = 1; });
