const userData = JSON.parse(document.body.dataset.userData || "{}");
const opensigweaveCsrfToken = document.body.dataset.csrfToken || "";
const originalFetch = window.fetch.bind(window);
let portalSessionRedirecting = false;
let portalSessionCheckInFlight = null;
let portalSessionLastCheckStartedAt = 0;
let portalSessionForceAfterFlight = false;
const portalSessionCheckIntervalMs = 15000;

function redirectExpiredPortalSession() {
    if (portalSessionRedirecting) return;
    portalSessionRedirecting = true;
    // Replace the stale page in history, so Back cannot reopen it.
    window.location.replace("/login");
}

// Portal HTML and every API are authorized by the server. A tab change only
// switches already-rendered panels; session validation must never gate it.
// Coalesce focus, navigation and API-error checks and limit repeated checks
// while offline. A 401 is authoritative; a failed network request is not.
function checkPortalSession(force = false) {
    if (portalSessionRedirecting) return Promise.resolve(false);
    if (portalSessionCheckInFlight) {
        // A 401/403 received after a concurrent session read may be newer.
        // Perform at most one trailing forced check instead of trusting it.
        if (force) portalSessionForceAfterFlight = true;
        return portalSessionCheckInFlight;
    }
    if (!force && Date.now() - portalSessionLastCheckStartedAt < portalSessionCheckIntervalMs) {
        return Promise.resolve(true);
    }
    portalSessionLastCheckStartedAt = Date.now();
    const flight = originalFetch("/api/session/status", {
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "application/json" }
    }).then(response => {
        if (response.status === 401) redirectExpiredPortalSession();
        else if (response.status === 403 && !portalSessionRedirecting) {
            // Access to the entire portal was revoked, not merely one API.
            // Re-render through the server's 403 guard rather than showing
            // an out-of-date, previously authorized client-side panel.
            portalSessionRedirecting = true;
            window.location.reload();
        }
        return response.ok;
    }).catch(_error => {
        // Keep the already-rendered UI; protected operations still require
        // server authorization. Revalidate on the next eligible trigger.
        return false;
    }).finally(() => {
        portalSessionCheckInFlight = null;
        if (portalSessionForceAfterFlight && !portalSessionRedirecting) {
            portalSessionForceAfterFlight = false;
            void checkPortalSession(true);
        }
    });
    portalSessionCheckInFlight = flight;
    return flight;
}

window.fetch = async (resource, options = {}) => {
    const method = (options.method || "GET").toUpperCase();
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
        const headers = new Headers(options.headers || {});
        headers.set("X-CSRF-Token", opensigweaveCsrfToken);
        options = { ...options, headers };
    }
    const response = await originalFetch(resource, options);
    // Some admin endpoints return 403 for missing sessions, while other
    // operations return legitimate 401/403 errors. Check the real session
    // before redirecting; never mistake a permission error for a logout.
    if (response.status === 401 || response.status === 403) {
        void checkPortalSession(true);
    }
    return response;
};

// One authenticated WebSocket per portal page. CRUD remains REST; changes and
// system health arrive as events rather than repeated browser HTTP polling.
const portalRealtime = (() => {
    let socket = null, reconnectTimer = null, reconnectDelay = 1000;
    let statusWanted = false, backupWanted = false, intentionallyClosed = false;
    const emit = (name, detail) => window.dispatchEvent(new CustomEvent(name, { detail }));
    const connectionState = state => emit("osw-realtime-connection", state);

    function send(type) {
        if (!socket || socket.readyState !== WebSocket.OPEN) return false;
        socket.send(JSON.stringify({ type }));
        return true;
    }
    function connect() {
        if (intentionallyClosed || !("WebSocket" in window)) {
            connectionState("unavailable");
            return;
        }
        if (socket && (socket.readyState === WebSocket.CONNECTING || socket.readyState === WebSocket.OPEN)) return;
        if (reconnectTimer !== null) { clearTimeout(reconnectTimer); reconnectTimer = null; }
        const scheme = window.location.protocol === "https:" ? "wss:" : "ws:";
        socket = new WebSocket(scheme + "//" + window.location.host + "/ws/portal");
        connectionState("connecting");
        socket.addEventListener("open", () => {
            reconnectDelay = 1000;
            connectionState("connected");
            if (statusWanted) send("subscribe-status");
            if (backupWanted) send("subscribe-backups");
        });
        socket.addEventListener("message", event => {
            let message;
            try { message = JSON.parse(event.data); } catch (_error) { return; }
            if (!message || typeof message !== "object") return;
            if (message.type === "system-status") emit("osw-realtime-status", message.data);
            if (message.type === "system-status-error") emit("osw-realtime-status-error", message.message);
            if (message.type === "resource-changed") {
                const path = String(message.path || "");
                emit("osw-realtime-change", path);
                if (path.startsWith("/api/admin/signatures")) {
                    emit("osw-live-signatures", path);
                    emit("osw-live-groups", path);
                } else if (path.startsWith("/api/admin/signature-groups")) {
                    emit("osw-live-groups", path);
                    emit("osw-live-rules", path);
                } else if (path.startsWith("/api/admin/rules") || path.startsWith("/api/admin/schedules")) {
                    emit("osw-live-rules", path);
                } else if (path.startsWith("/domains/") || path.startsWith("/api/admin/domains")) {
                    emit("osw-live-domains", path);
                    emit("osw-live-signatures", path);
                    emit("osw-live-groups", path);
                } else if (path.startsWith("/api/admin/overrides")) {
                    emit("osw-live-overrides", path);
                } else if (path.startsWith("/api/admin/identity-providers")) {
                    emit("osw-live-providers", path);
                    emit("osw-live-domains", path);
                } else if (path.startsWith("/api/admin/branding")) {
                    emit("osw-live-branding", path);
                } else if (path.startsWith("/api/admin/backups")) {
                    emit("osw-live-backups", path);
                }
            }
        });
        socket.addEventListener("close", event => {
            socket = null;
            connectionState("disconnected");
            if (intentionallyClosed) return;
            // A rejected handshake (policy/auth) should not be retried forever.
            if (event.code === 1008 || event.code === 4401 || event.code === 4403) {
                connectionState("unavailable");
                return;
            }
            reconnectTimer = setTimeout(connect, reconnectDelay);
            reconnectDelay = Math.min(30000, reconnectDelay * 2);
        });
    }
    return {
        connect,
        setStatusActive(active) {
            const next = !!active;
            if (next === statusWanted) return;
            statusWanted = next;
            send(next ? "subscribe-status" : "unsubscribe-status");
        },
        setBackupActive(active) {
            const next = !!active;
            if (next === backupWanted) return;
            backupWanted = next;
            send(next ? "subscribe-backups" : "unsubscribe-backups");
        },
        refreshStatus() {
            if (!send("refresh-status")) {
                connectionState("disconnected");
                return false;
            }
            return true;
        },
        close() {
            intentionallyClosed = true;
            if (reconnectTimer !== null) clearTimeout(reconnectTimer);
            if (socket) socket.close();
            socket = null;
        }
    };
})();

// Lazy per-tab snapshots. Hidden Alpine components register but never read
// authenticated data until activated. Keep components mounted for draft state.
const portalTabData = (() => {
    const ttlMs = 60000, views = new Map();
    const isActive = section => {
        const path = window.location.pathname.replace(/\/+$/, "") || "/";
        return path === "/admin/" + section || (section === "system" && path === "/admin");
    };
    function activate(section) {
        const view = views.get(section);
        if (!view || !isActive(section)) return;
        if (view.inFlight) return view.inFlight;
        if (!view.dirty && Date.now() - view.loadedAt < ttlMs) return;
        if (view.loadedAt && (view.manager.editing || view.manager.memberEditor ||
            view.manager.locationModal || view.manager.saving || view.manager.busy ||
            view.draftDirty)) return;
        return view.manager[view.method]();
    }
    const schedule = view => {
        if (view.timer !== null) return;
        view.timer = setTimeout(() => {
            view.timer = null;
            void activate(view.section);
        }, 60);
    };
    function register(section, manager, method) {
        const original = manager[method].bind(manager);
        const view = { section, manager, method, loadedAt: 0, dirty: true,
            generation: 0, inFlight: null, timer: null };
        manager[method] = (...args) => {
            if (view.inFlight) return view.inFlight;
            const generation = view.generation;
            const flight = Promise.resolve().then(() => original(...args)).then(ok => {
                if (ok !== false) {
                    view.loadedAt = Date.now();
                    view.dirty = view.generation !== generation;
                }
                return ok;
            }).catch(error => {
                console.error("OpenSigWeave: could not refresh " + section, error);
                return false;
            }).finally(() => {
                view.inFlight = null;
                if (view.dirty && view.generation !== generation && isActive(section)) schedule(view);
            });
            view.inFlight = flight;
            return flight;
        };
        views.set(section, view);
        if (section === "branding") {
            // Inline settings fields are a live form (not an editing modal).
            // Preserve unsaved changes even after the snapshot TTL expires.
            const root = document.querySelector('[x-data="brandingManager"]');
            const dirty = () => { view.draftDirty = true; };
            root?.addEventListener("input", dirty);
            root?.addEventListener("change", dirty);
        }
        if (isActive(section)) queueMicrotask(() => { void activate(section); });
    }
    function invalidate(section) {
        const view = views.get(section);
        if (!view) return;
        view.dirty = true;
        view.generation += 1;
        if (isActive(section)) schedule(view);
    }
    const dependencies = {
        "osw-live-signatures": ["signatures", "signature-groups", "rules"],
        "osw-live-groups": ["signature-groups", "rules"],
        "osw-live-rules": ["rules"],
        "osw-live-domains": ["domains", "signatures", "signature-groups", "rules"],
        "osw-live-providers": ["identity-providers", "domains"],
        "osw-live-branding": ["branding"],
        "osw-live-backups": ["backups"],
        "signature-catalog-updated": ["signatures", "signature-groups", "rules"],
        "signature-groups-updated": ["signature-groups", "rules"],
        "domain-updated": ["domains", "signatures", "signature-groups", "rules"]
    };
    for (const [event, sections] of Object.entries(dependencies))
        window.addEventListener(event, () => {
            for (const section of sections) invalidate(section);
        });
    return {
        register, activate, invalidate,
        markDraft(section) { const view = views.get(section); if (view) view.draftDirty = true; },
        markClean(section) { const view = views.get(section); if (view) view.draftDirty = false; }
    };
})();

        var userRichEditor, adminRichEditor, signatureRichEditor;
        let personalEffective = null;
        async function reloadPersonalEffective() {
            const raw = document.getElementById("raw-html-editor");
            if (!raw) return null;
            const response = await fetch("/api/my-signature/effective", {
                credentials: "same-origin", cache: "no-store"
            });
            if (!response.ok) throw new Error("Could not load the effective signature (" + response.status + ").");
            const data = await response.json();
            personalEffective = data;
            raw.value = data.html_content || "";
            if (userRichEditor) userRichEditor.setData(raw.value);
            checkAllLocks();
            return data;
        }
        const notify = (msg, type = 'success') => window.dispatchEvent(new CustomEvent('notify', { detail: { msg, type } }));

        // Keep HTML editing available even if a visual asset fails or times out.
        // A retry upgrades the same host without losing typed raw HTML.
        function mountHtmlEditorFallback(host, raw, options, error) {
            console.error("OpenSigWeave: CKEditor unavailable; using HTML source editor.", error);
            const warning = document.createElement("p");
            warning.setAttribute("role", "alert");
            warning.className = "mb-2 text-sm text-amber-300";
            warning.textContent = "Visual editor unavailable. You can still edit the HTML source below.";
            const textarea = document.createElement("textarea");
            textarea.className = "osw-editor-fallback w-full min-h-[180px] rounded border border-amber-700 bg-gray-950 p-3 font-mono text-sm text-green-300";
            textarea.setAttribute("aria-label", "HTML signature source");
            textarea.value = raw.value;
            let onChange = typeof options.onChange === "function" ? options.onChange : null;
            const changed = () => {
                raw.value = textarea.value;
                if (onChange) onChange(textarea.value);
                checkAllLocks();
            };
            textarea.addEventListener("input", changed);
            const adapter = {
                isFallback: true,
                getData: () => textarea.value,
                setData(html) { textarea.value = typeof html === "string" ? html : ""; raw.value = textarea.value; },
                setOnChange(callback) { onChange = typeof callback === "function" ? callback : null; },
                setReadOnly(value) { textarea.readOnly = !!value; },
                focus() { textarea.focus(); },
                saveImageImportSelection() {},
                clearImageImportSelection() {},
                insertText(value) {
                    if (textarea.readOnly) return;
                    textarea.setRangeText(String(value || ""), textarea.selectionStart, textarea.selectionEnd, "end");
                    changed();
                },
                insertImage(url) {
                    const asset = new URL(url, window.location.origin);
                    if (asset.origin !== window.location.origin ||
                        !/^\/signature-assets\/[a-f0-9]{64}\.(?:png|jpg|webp|gif)$/.test(asset.pathname) ||
                        asset.search || asset.hash) throw new Error("Only managed signature images are allowed.");
                    this.insertText('<img src="' + asset.pathname + '" alt="">');
                },
                destroy() { host.replaceChildren(); }
            };
            adapter.setReadOnly(options.readOnly);
            const retry = document.createElement("button");
            retry.type = "button";
            retry.className = "osw-editor-retry-button mt-2 text-sm";
            retry.textContent = "Retry visual editor";
            retry.addEventListener("click", async () => {
                retry.disabled = true;
                retry.textContent = "Loading visual editor…";
                try { await mountRichEditor(host.id, raw.id, options); }
                finally {
                    retry.disabled = false;
                    retry.textContent = "Retry visual editor";
                }
            });
            host.replaceChildren(warning, textarea, retry);
            host.__openSigWeaveEditor = adapter;
            bindRawEditorSync(host, raw);
            return adapter;
        }

        function bindRawEditorSync(host, raw) {
            if (raw.dataset.richEditorSyncBound) return;
            raw.addEventListener("input", () => {
                if (host.__openSigWeaveEditor) host.__openSigWeaveEditor.setData(raw.value);
                checkAllLocks();
            });
            raw.dataset.richEditorSyncBound = "true";
        }

        function registerRichEditor(hostId, adapter) {
            if (hostId === "user-rich-editor") userRichEditor = adapter;
            if (hostId === "admin-rich-editor") adminRichEditor = adapter;
            if (hostId === "signature-template-editor") signatureRichEditor = adapter;
            return adapter;
        }

        async function mountRichEditor(hostId, rawId, options = {}) {
            const host = document.getElementById(hostId);
            const raw = document.getElementById(rawId);
            if (!host || !raw) return null;
            host.classList.add("osw-rich-editor");
            const onChange = html => {
                raw.value = html;
                if (typeof options.onChange === "function") options.onChange(html);
                checkAllLocks();
            };
            const reuse = adapter => {
                if (!adapter) return null;
                adapter.setOnChange(onChange);
                if (adapter.getData() !== raw.value) adapter.setData(raw.value);
                adapter.setReadOnly(!!options.readOnly);
                return registerRichEditor(hostId, adapter);
            };

            // Only one initialization per host; callers joining it receive the
            // latest raw content rather than mounting a second CKEditor instance.
            if (host.__openSigWeaveMountFlight) {
                const adapter = await host.__openSigWeaveMountFlight;
                return reuse(adapter);
            }
            if (host.__openSigWeaveEditor && !host.__openSigWeaveEditor.isFallback) {
                return reuse(host.__openSigWeaveEditor);
            }

            const existing = host.__openSigWeaveEditor;
            if (!existing) {
                const status = document.createElement("p");
                status.setAttribute("role", "status");
                status.className = "text-sm text-gray-400";
                status.textContent = "Loading visual editor…";
                host.replaceChildren(status);
            }
            const flight = (async () => {
                try {
                    if (!window.OpenSigWeaveEditorAssets) throw new Error("Visual editor asset loader unavailable.");
                    await window.OpenSigWeaveEditorAssets.load();
                    const initialHtml = raw.value;
                    const target = document.createElement("div");
                    target.setAttribute("data-editor-target", "");
                    host.replaceChildren(target);
                    const adapter = await window.OpenSigWeaveEditor.create(target, {
                        initialData: initialHtml,
                        readOnly: !!options.readOnly,
                        imageUpload: !!options.imageUpload,
                        onImportImageFromUrl: options.onImportImageFromUrl,
                        uploadUrl: options.uploadUrl,
                        csrfToken: options.csrfToken,
                        onChange
                    });
                    // Raw HTML can change while a large bundle is downloading.
                    if (raw.value !== initialHtml) adapter.setData(raw.value);
                    host.__openSigWeaveEditor = adapter;
                    bindRawEditorSync(host, raw);
                    return adapter;
                } catch (error) {
                    return mountHtmlEditorFallback(host, raw, options, error);
                }
            })();
            host.__openSigWeaveMountFlight = flight;
            try {
                return registerRichEditor(hostId, await flight);
            } finally {
                if (host.__openSigWeaveMountFlight === flight) {
                    host.__openSigWeaveMountFlight = null;
                }
            }
        }

        let signatureEditorRequestSerial = 0;
        async function initSignatureRichEditor(manager) {
            const request = ++signatureEditorRequestSerial;
            const signatureId = manager.form.id;
            const source = document.getElementById("signature-html-source");
            if (source) source.value = manager.form.html_content || "";
            const adapter = await mountRichEditor("signature-template-editor", "signature-html-source", {
                imageUpload: true,
                onImportImageFromUrl: () => manager.openImageImportDialog(),
                uploadUrl: "/api/admin/signature-assets",
                csrfToken: opensigweaveCsrfToken,
                readOnly: manager.isViewingHistoricalVersion,
                onChange: html => { manager.form.html_content = html; }
            });
            // The dialog may have been closed or replaced while assets loaded.
            if (request !== signatureEditorRequestSerial || !manager.editing || manager.form.id !== signatureId) return;
            signatureRichEditor = adapter;
            if (source && adapter && adapter.getData() !== source.value) adapter.setData(source.value);
            // Preserve original source despite CKEditor's initial normalization.
            manager.loadedEditorHtml = adapter ? adapter.getData() : manager.form.html_content;
            manager.editorLoading = false;
        }

        // THE SMART LOCK ENGINE
        function toggleLock(lockId, rawId) {
            const rawElement = document.getElementById(rawId);
            const lockEl = document.getElementById(lockId);
            if (!rawElement || !lockEl) return;
            // CKEditor supports normal HTML tables. Only block visual edits for
            // Outlook-specific markup the editor cannot safely round-trip.
            // Raw HTML remains available and untouched until an actual edit.
            const hasUnsupportedOutlookMarkup = /<!--\s*\[if\s+mso\b|<\s*v:[a-z][\w-]*/i.test(rawElement.value);
            lockEl.classList.toggle('hidden', !hasUnsupportedOutlookMarkup);
        }
        function checkOutlookMarkupWarnings() {
            const editors = [
                ['raw-html-editor', 'outlook-markup-warning'],
                                ['admin-raw-html-editor', 'admin-outlook-markup-warning']
            ];
            const outlookMarkup = /<!--\s*\[if\s+mso\b|<\s*v:[a-z][\w-]*/i;
            editors.forEach(([editorId, warningId]) => {
                const editor = document.getElementById(editorId);
                const warning = document.getElementById(warningId);
                if (editor && warning) {
                    warning.classList.toggle('hidden', !outlookMarkup.test(editor.value));
                }
            });
        }
        function checkAllLocks() {
            toggleLock('user-rich-editor-lock', 'raw-html-editor');
            toggleLock('admin-rich-editor-lock', 'admin-raw-html-editor');
            checkOutlookMarkupWarnings();
        }

        let personalEditorFlight = null;
        let personalEditorReady = false;
        function ensurePersonalEditor() {
            if (personalEditorFlight) return personalEditorFlight;
            const raw = document.getElementById('raw-html-editor');
            if (!document.getElementById('user-rich-editor') || !raw) return Promise.resolve();
            personalEditorFlight = (async () => {
                await reloadPersonalEffective();
                userRichEditor = await mountRichEditor('user-rich-editor', 'raw-html-editor', {
                    readOnly: document.body.dataset.canEdit !== "true",
                    imageUpload: document.body.dataset.canEdit === "true",
                    uploadUrl: "/api/signature-assets",
                    csrfToken: opensigweaveCsrfToken,
                    onImportImageFromUrl: () => window.dispatchEvent(new CustomEvent("osw-open-override-image-import", { detail: { target: "personal" } }))
                });
                personalEditorReady = true; // HTML fallback is a valid, editable ready state.
            })().catch(error => {
                personalEditorReady = false;
                personalEditorFlight = null;
                notify(error.message, "error");
            });
            return personalEditorFlight;
        }
        document.addEventListener('DOMContentLoaded', () => {
            if (window.location.pathname === "/user") void ensurePersonalEditor();
        });

        window.addEventListener('sanitize-html', (e) => {
            const { html, target } = e.detail;
            if (!html) return;

            const parser = new DOMParser();
            const doc = parser.parseFromString(html, 'text/html');
            // Work on parsed nodes, never attempt to recognize HTML tags with a regex.
            doc.querySelectorAll('script').forEach((node) => node.remove());
            const cleanHtml = doc.body.innerHTML.trim();

            if (target === 'personal') {
                document.getElementById('raw-html-editor').value = cleanHtml;
                if (userRichEditor) userRichEditor.setData(cleanHtml);
            } else if (target === 'admin') {
                document.getElementById('admin-raw-html-editor').value = cleanHtml;
                if (adminRichEditor) adminRichEditor.setData(cleanHtml);
            }
            checkAllLocks();
            notify("HTML imported. Review the source before saving.");
        });

        async function saveUserSignature() {
            if (!personalEditorReady) {
                notify('Wait until your signature has finished loading.', 'error');
                return;
            }
            const finalHtml = document.getElementById('raw-html-editor').value;
            const res = await fetch('/api/my-signature', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ html_content: finalHtml }) });
            if (res.ok) {
                await reloadPersonalEffective();
                notify("Signature saved.");
            } else notify("Could not save signature.", "error");
        }

        // Shared import dialog for personal and administrator user overrides.
        // Signature catalog retains its existing version-aware import workflow.
        function overrideImageImporter() {
            return {
                show: false,
                busy: false,
                url: "",
                target: "",
                controller: null,
                open(event) {
                    const target = event.detail && event.detail.target;
                    if (target !== "personal" && target !== "admin") return;
                    if (target === "personal" && document.body.dataset.canEdit !== "true") return;
                    if (target === "admin" && document.body.dataset.isAdmin !== "true") return;
                    const editor = target === "personal" ? userRichEditor : adminRichEditor;
                    if (!editor) return;
                    editor.saveImageImportSelection();
                    this.target = target;
                    this.url = "";
                    this.show = true;
                },
                close() {
                    if (this.controller) this.controller.abort();
                    if (this.target === "personal" && userRichEditor) userRichEditor.clearImageImportSelection();
                    if (this.target === "admin" && adminRichEditor) adminRichEditor.clearImageImportSelection();
                    this.controller = null;
                    this.busy = false;
                    this.url = "";
                    this.target = "";
                    this.show = false;
                },
                async importUrl() {
                    if (!this.show || this.busy) return;
                    const editor = this.target === "personal" ? userRichEditor : adminRichEditor;
                    if (!editor) return;
                    let source;
                    try { source = new URL(this.url.trim()); }
                    catch (_) { notify("Enter a valid HTTPS image URL.", "error"); return; }
                    if (source.protocol !== "https:" || !source.hostname || source.username || source.password) {
                        notify("Enter an HTTPS image URL without credentials.", "error");
                        return;
                    }
                    const controller = new AbortController();
                    this.controller = controller;
                    this.busy = true;
                    const target = this.target;
                    try {
                        const endpoint = target === "personal"
                            ? "/api/signature-assets/import-url" : "/api/admin/signature-assets/import-url";
                        const response = await fetch(endpoint, {
                            method: "POST",
                            headers: { "Content-Type": "application/json" },
                            body: JSON.stringify({ url: source.href }),
                            signal: controller.signal
                        });
                        const result = await response.json();
                        if (controller.signal.aborted || !this.show || this.target !== target) return;
                        if (!response.ok || !result.url) throw new Error(result.detail || "Image import failed.");
                        editor.insertImage(result.url);
                        this.close();
                        notify("Image added to the signature.");
                    } catch (error) {
                        if (!controller.signal.aborted)
                            notify(error && error.message ? error.message : "Image import failed.", "error");
                    } finally {
                        if (this.controller === controller) {
                            this.controller = null;
                            this.busy = false;
                        }
                    }
                }
            };
        }

        function portalShell() {
    const stateKey = "opensigweave.portal-state.v1";
    const isAdmin = document.body.dataset.isAdmin === "true";
    const hasPersonal = document.body.dataset.isUser === "true";
    let visibleAdminTabs = [];
    try { visibleAdminTabs = JSON.parse(document.body.dataset.allowedAdminTabs || "[]"); } catch (_e) {}
    const allowedAdminTabs = new Set(Array.isArray(visibleAdminTabs) ? visibleAdminTabs : []);
    const firstAdminTab = visibleAdminTabs[0] || "system";
    const normalizeAdminTab = section => ({
        imports: "import-export", exports: "import-export", scheduling: "rules"
    })[section] || section;
    let saved = {};
    try { saved = JSON.parse(sessionStorage.getItem(stateKey) || "{}"); } catch (_error) {}
    const currentPath = () => window.location.pathname.replace(/\/+$/, "") || "/";
    const tabFromPath = () => {
        const path = currentPath();
        if (isAdmin && (path === "/admin" || path.startsWith("/admin/"))) {
            const section = normalizeAdminTab(path.split("/")[2] || firstAdminTab);
            return { tab: "admin", adminTab: allowedAdminTabs.has(section) ? section : firstAdminTab };
        }
        return hasPersonal ? { tab: "personal", adminTab: "" }
            : { tab: "admin", adminTab: firstAdminTab };
    };
    const route = tabFromPath();
    const previousAdminTab = normalizeAdminTab(saved.adminTab);
    const initialAdminTab = route.tab === "admin" ? route.adminTab
        : allowedAdminTabs.has(previousAdminTab) ? previousAdminTab : firstAdminTab;
    return {
        tab: route.tab,
        adminTab: initialAdminTab,
        saveNavigation(push = true) {
            try { sessionStorage.setItem(stateKey, JSON.stringify({tab: this.tab, adminTab: this.adminTab})); }
            catch (_error) { /* Session storage is optional. */ }
            const next = this.tab === "admin" ? "/admin/" + this.adminTab : "/user";
            if (next !== currentPath() || window.location.search) {
                window.history[push ? "pushState" : "replaceState"]({}, "", next + window.location.hash);
            }
            portalRealtime.setStatusActive(this.tab === "admin" && this.adminTab === "system"
                && document.visibilityState === "visible");
            portalRealtime.setBackupActive(this.tab === "admin" && this.adminTab === "backups"
                && document.visibilityState === "visible");
            if (this.tab === "admin") void portalTabData.activate(this.adminTab);
            else void ensurePersonalEditor();
        },
        init() {
            portalRealtime.connect();
            // The bare /admin entry point displays System, and keeps its URL
            // until the user explicitly selects a tab.
            if (currentPath() !== "/admin" || firstAdminTab !== "system") this.saveNavigation(false);
            else {
                portalRealtime.setStatusActive(document.visibilityState === "visible");
                portalRealtime.setBackupActive(false);
            }
            window.addEventListener("popstate", async () => {
                if (portalSessionRedirecting) return;
                const restored = tabFromPath();
                this.tab = restored.tab;
                if (restored.adminTab) this.adminTab = restored.adminTab;
                portalRealtime.setStatusActive(this.tab === "admin" && this.adminTab === "system"
                    && document.visibilityState === "visible");
                portalRealtime.setBackupActive(this.tab === "admin" && this.adminTab === "backups"
                    && document.visibilityState === "visible");
                if (this.tab === "admin") void portalTabData.activate(this.adminTab);
                else void ensurePersonalEditor();
                void checkPortalSession();
            });
            window.addEventListener("pageshow", event => {
                if (event.persisted) void checkPortalSession();
            });
            document.addEventListener("visibilitychange", () => {
                if (!document.hidden) void checkPortalSession();
                portalRealtime.setStatusActive(this.tab === "admin" && this.adminTab === "system"
                    && !document.hidden);
                portalRealtime.setBackupActive(this.tab === "admin" && this.adminTab === "backups"
                    && !document.hidden);
            });
            window.addEventListener("focus", () => { void checkPortalSession(); });
        },
        async setAdminTab(section) {
            if (!isAdmin || !allowedAdminTabs.has(section) || portalSessionRedirecting) return;
            this.adminTab = section;
            this.tab = "admin";
            this.saveNavigation();
            void checkPortalSession();
        },
        async openPersonal() {
            if (!hasPersonal || portalSessionRedirecting) return;
            this.tab = "personal";
            this.saveNavigation();
            void checkPortalSession();
        },
        async openAdmin() {
            if (!isAdmin || portalSessionRedirecting) return;
            this.tab = "admin";
            this.saveNavigation();
            void checkPortalSession();
        },
        emit(name, detail) { window.dispatchEvent(new CustomEvent(name, { detail })); },
        confirmClearUser() { this.emit("open-confirm", { action: "clear-user" }); },
        confirmDomainToggle(domain) { this.emit("open-confirm", { domain, action: "toggle" }); },
        confirmDomainDelete(domain) { this.emit("open-confirm", { domain, action: "delete" }); },
        confirmClearAdmin(targetId) { this.emit("open-confirm", { action: "clear-admin", targetId }); },
        async previewUserSignature() {
            const raw = document.getElementById("raw-html-editor")?.value || "";
            if (personalEffective && raw === (personalEffective.html_content || "")) {
                try {
                    const current = await reloadPersonalEffective();
                    this.emit("open-preview", { html: current.preview_html, rendered: true });
                } catch (error) { notify(error.message, "error"); }
            } else {
                this.emit("open-preview", { html: raw });
            }
        },
        previewAdminSignature(email) { this.emit("open-preview", { html: document.getElementById("admin-raw-html-editor")?.value || "", previewEmail: email }); }
    };
}
function htmlEditorToggle() { return { showHtml: false }; }

function eligibleProfileProvider(provider) {
    return provider && provider.is_enabled && provider.configured &&
        (provider.provider_type === 'ldap' || provider.provider_type === 'authentik');
}
function eligibleLoginProvider(provider) {
    if (!provider || !provider.is_enabled || !provider.configured) return false;
    if (provider.provider_type === 'ldap') return true;
    return (provider.provider_type === 'authentik' || provider.provider_type === 'oidc') &&
        !!(provider.settings && provider.settings.OIDC_DISCOVERY_URL &&
           provider.settings.OIDC_CLIENT_ID && provider.settings.OIDC_REDIRECT_URI &&
           (provider.provider_type === 'authentik' ? provider.oidc_secret_configured : provider.secret_configured));
}
function domainProviderLabel(providers, providerId, kind) {
    if (!providerId) return kind === 'profile' ? 'No provider' : 'Local Sign-in (No SSO)';
    const provider = providers.find(item => item.id === providerId);
    if (!provider) return 'Missing provider (' + providerId + ')';
    const eligible = kind === 'profile' ? eligibleProfileProvider(provider) : eligibleLoginProvider(provider);
    return provider.display_name + (eligible ? '' : ' (Unavailable)');
}
function domainManager() { return {
    domains: [], providers: [], desiredPolicyVersion: null,
    init() { portalTabData.register("domains", this, "fetchDomains"); },
    providerLabel(providerId, kind) { return domainProviderLabel(this.providers, providerId, kind); },
    async downloadPolicy() {
        try {
            const response = await fetch('/api/v1/mail/domain-policy', { cache: 'no-store', credentials: 'same-origin' });
            if (!response.ok) throw new Error('HTTP ' + response.status);
            const policy = await response.json();
            if (!/^[a-f0-9]{64}$/.test(policy.policy_version || '')) throw new Error('Invalid policy version');
            this.desiredPolicyVersion = policy.policy_version;
            const blob = new Blob([JSON.stringify(policy, null, 2) + '\n'], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const link = document.createElement('a');
            link.href = url;
            link.download = 'opensigweave-domain-policy.json';
            document.body.appendChild(link);
            link.click();
            link.remove();
            URL.revokeObjectURL(url);
            notify('Desired policy ' + this.desiredPolicyVersion + '. Confirm the matching version on every Mailcow host; downloading is not an acknowledgment.');
        } catch (error) {
            notify('Could not export domain policy: ' + error.message, 'error');
        }
    },
    async fetchDomains() {
        const [domainsResponse, providersResponse, policyResponse] = await Promise.all([
            fetch('/domains/'),
            fetch('/api/admin/identity-providers'),
            fetch('/api/v1/mail/domain-policy', { cache: 'no-store', credentials: 'same-origin' })
        ]);
        if (domainsResponse.ok) this.domains = await domainsResponse.json();
        else notify('Could not load domains.', 'error');
        if (providersResponse.ok) this.providers = await providersResponse.json();
        else notify('Could not load identity providers.', 'error');
        if (policyResponse.ok) {
            const policy = await policyResponse.json().catch(() => null);
            this.desiredPolicyVersion = /^[a-f0-9]{64}$/.test(policy?.policy_version || '')
                ? policy.policy_version : null;
        } else {
            this.desiredPolicyVersion = null;
        }
        return domainsResponse.ok && providersResponse.ok && policyResponse.ok;
    }
} }
function identityProviderManager() { return {
    providers: [], editing: false, editorSection: null, saving: false,
    // The existing per-provider mapping tables are edited as local drafts. No
    // separate roles registry or browser-side privilege source is introduced.
    mappingRoles: [], editorMappings: [], editorProvisioningGroups: [],
    storedMappings: [], storedProvisioningGroups: [],
    editorLoading: false, editorError: '', editorGeneration: 0, editorRowSequence: 0,
    groupSuggestions: [], suggestionsAvailable: false, suggestionNotice: '',
    sessionSettings: {duration_seconds:3600, offer_remember_me:false}, sessionSaving: false,
    sessionDurations: [
        {value:900,label:'15 minutes'}, {value:1800,label:'30 minutes'},
        {value:3600,label:'1 hour'}, {value:28800,label:'8 hours'},
        {value:86400,label:'24 hours'}, {value:604800,label:'7 days'},
        {value:2592000,label:'30 days'}
    ],
    init() { portalTabData.register("identity-providers", this, "fetchAll"); },
    form: {id:'', original_id:null, display_name:'', provider_type:'oidc', is_enabled:true, settings:{}},
    webProviders() {
        // New Authentik API-only provisioning providers are not web logins.
        // Keep previously configured combined Authentik OIDC logins visible
        // for safe management and backward compatibility.
        return this.providers.filter(item => {
            if (item.provider_type === 'oidc' || item.provider_type === 'ldap') return true;
            if (item.provider_type !== 'authentik') return false;
            const settings = item.settings || {};
            return !!(settings.OIDC_DISCOVERY_URL || settings.OIDC_CLIENT_ID ||
                item.oidc_secret_configured);
        });
    },
    provisioningProviders() {
        return this.providers.filter(item => ['authentik', 'ldap'].includes(item.provider_type));
    },
    providerTypeLabel(provider, section) {
        // Legacy combined Authentik entries already authenticate via OIDC.
        // Present their actual login protocol in Web Interface while keeping
        // the Authentik API provider and all stored references intact.
        if (section === 'web' && provider.provider_type === 'authentik') return 'Generic OIDC';
        return ({oidc:'Generic OIDC', authentik:'Authentik', ldap:'LDAP / Active Directory'})[provider.provider_type] || 'Unknown';
    },
    webProviderReady(provider) {
        if (!provider.configured || !provider.is_enabled) return false;
        if (provider.provider_type === 'ldap') return true;
        const settings = provider.settings || {};
        return !!(settings.OIDC_DISCOVERY_URL && settings.OIDC_CLIENT_ID &&
            settings.OIDC_REDIRECT_URI && provider.oidc_secret_configured);
    },
    provisioningProviderReady(provider) {
        if (!provider.configured || !provider.is_enabled) return false;
        if (provider.provider_type === 'ldap') return true;
        const settings = provider.settings || {};
        return !!(settings.AUTHENTIK_URL && provider.authentik_api_secret_configured);
    },
    webProviderStatus(provider) {
        if (!provider.configured) return 'Configuration missing';
        if (!provider.is_enabled) return 'Disabled';
        return this.webProviderReady(provider) ? 'Active' : 'Login not configured';
    },
    provisioningProviderStatus(provider) {
        if (!provider.configured) return 'Configuration missing';
        if (!provider.is_enabled) return 'Disabled';
        return this.provisioningProviderReady(provider) ? 'Active' : 'Provisioning not configured';
    },
    editorCanMap() {
        // Group roles belong to the Web Interface editor only, even when the
        // same LDAP/Authentik provider also supports user provisioning.
        return this.editorSection === 'web' &&
            (this.form.provider_type === 'oidc' || this.form.provider_type === 'ldap' ||
             (this.form.provider_type === 'authentik' &&
              !!(this.form.settings.OIDC_CLIENT_ID || this.form.settings.OIDC_DISCOVERY_URL)));
    },
    editorCanProvision() {
        // Signature provisioning eligibility is independent of browser roles.
        // Never show, fetch, validate or persist it from the Web Interface editor.
        return this.editorSection === 'provisioning' &&
            (this.form.provider_type === 'ldap' || this.form.provider_type === 'authentik');
    },
    async fetchAll() {
        const response = await fetch('/api/admin/identity-providers');
        if (!response.ok) {
            notify('Could not load identity providers.', 'error');
            return false;
        }
        this.providers = await response.json();
        await Promise.all([this.loadSessionSettings(), this.loadMappingRoles()]);
        return true;
    },
    async loadSessionSettings() {
        const response=await fetch('/api/admin/browser-session-settings');
        if (response.ok) this.sessionSettings=await response.json();
        else notify('Could not load browser session settings.', 'error');
    },
    async saveSessionSettings() {
        if (this.sessionSaving) return;
        this.sessionSaving=true;
        try {
            const response=await fetch('/api/admin/browser-session-settings', {
                method:'PUT', headers:{'Content-Type':'application/json'},
                body:JSON.stringify({
                    duration_seconds:Number(this.sessionSettings.duration_seconds),
                    offer_remember_me:!!this.sessionSettings.offer_remember_me
                })
            });
            if (!response.ok) throw new Error('HTTP '+response.status);
            this.sessionSettings=await response.json();
            notify('Browser session settings saved.');
        } catch (_error) {
            notify('Could not save session settings.', 'error');
            await this.loadSessionSettings();
        } finally { this.sessionSaving=false; }
    },
    mappingRoleLabel(role) {
        const match = this.mappingRoles.find(item => item.value === role);
        return match ? match.label : role;
    },
    async loadMappingRoles() {
        const response = await fetch('/api/admin/oidc-role-mappings/roles');
        if (response.ok) this.mappingRoles = await response.json();
        else { this.mappingRoles = []; notify('Could not load supported roles.', 'error'); }
    },
    markEditorDirty() {
        // Input/change tracking alone does not detect Add/Delete buttons.
        document.querySelectorAll('.osw-idp-dialog').forEach(dialog => {
            if (dialog.getClientRects().length)
                dialog.dispatchEvent(new CustomEvent('osw-dialog-dirty', {bubbles:true}));
        });
    },
    resetEditorGroups() {
        ++this.editorGeneration;
        this.editorMappings = []; this.editorProvisioningGroups = [];
        this.storedMappings = []; this.storedProvisioningGroups = [];
        this.editorError = ''; this.editorLoading = false;
        this.groupSuggestions = []; this.suggestionsAvailable = false;
    },
    async openProviderEditor(provider, section) {
        this.editProvider(provider, section);
        await this.loadEditorGroups();
    },
    async loadEditorGroups() {
        const providerId = this.form.original_id;
        const generation = ++this.editorGeneration;
        if (!providerId) return;
        this.editorLoading = true; this.editorError = '';
        try {
            const wantsMap = this.editorCanMap();
            const wantsProvision = this.editorCanProvision();
            const requests = [];
            if (wantsMap) requests.push(fetch('/api/admin/oidc-role-mappings?provider_id='+
                encodeURIComponent(providerId)));
            if (wantsProvision) requests.push(fetch('/api/admin/idp-provisioning-groups?provider_id='+
                encodeURIComponent(providerId)));
            const responses = await Promise.all(requests);
            if (responses.some(item => !item.ok)) throw new Error('HTTP '+responses.find(item => !item.ok).status);
            const bodies = await Promise.all(responses.map(item => item.json()));
            if (generation !== this.editorGeneration || this.form.original_id !== providerId) return;
            let index = 0;
            this.storedMappings = wantsMap ? bodies[index++].map(item => ({...item})) : [];
            this.storedProvisioningGroups = wantsProvision ? bodies[index++].map(item => ({...item})) : [];
            this.editorMappings = this.storedMappings.map(item => ({...item, draftKey:item.id}));
            this.editorProvisioningGroups = this.storedProvisioningGroups.map(item => ({...item, draftKey:item.id}));
        } catch (_error) {
            if (generation === this.editorGeneration) {
                this.editorError = 'Could not load this provider\'s group settings. No changes were made.';
                notify(this.editorError, 'error');
            }
        } finally {
            if (generation === this.editorGeneration) this.editorLoading = false;
        }
    },
    async loadGroupSuggestions() {
        // Optional provider API; manual exact entry never requires this lookup.
        this.groupSuggestions = []; this.suggestionsAvailable = false;
        const provider = this.providers.find(item => item.id === this.form.original_id);
        if (!provider || provider.provider_type !== 'authentik' ||
                !provider.authentik_api_secret_configured) return;
        const id = this.form.original_id;
        try {
            const response = await fetch('/api/admin/oidc-group-suggestions?provider_id='+encodeURIComponent(id));
            if (!response.ok) return;
            const data = await response.json();
            if (this.form.original_id !== id) return;
            this.suggestionsAvailable = data.available === true;
            this.groupSuggestions = Array.isArray(data.groups) ? data.groups : [];
        } catch (_error) { /* Exact manual entry remains available. */ }
    },
    addEditorMapping() {
        if (this.editorLoading || this.editorMappings.length >= 640 || !this.editorCanMap()) return;
        this.editorMappings.push({id:null, draftKey:'new-map-'+(++this.editorRowSequence),
            group_value:'',role:'signature_user',is_enabled:true});
        this.markEditorDirty();
    },
    deleteEditorMapping(index) {
        if (this.editorLoading || this.saving) return;
        this.editorMappings.splice(index, 1);
        this.markEditorDirty();
    },
    addEditorProvisioningGroup() {
        if (this.editorLoading || this.editorProvisioningGroups.length >= 128 ||
                !this.editorCanProvision()) return;
        this.editorProvisioningGroups.push({id:null, draftKey:'new-provision-'+(++this.editorRowSequence),
            group_value:'',is_enabled:true});
        this.markEditorDirty();
    },
    deleteEditorProvisioningGroup(index) {
        if (this.editorLoading || this.saving) return;
        this.editorProvisioningGroups.splice(index, 1);
        this.markEditorDirty();
    },
    validExactGroup(value) {
        return typeof value === 'string' && value.length > 0 && value.length <= 255 &&
            !!value.trim() && !/[\x00-\x1f\x7f]/.test(value);
    },
    validateEditorGroups() {
        const roles = ['administrator','signature_administrator','auditor','signature_user',
                       'backup_administrator'];
        if (this.editorCanMap()) {
            if (this.editorMappings.length > 640 ||
                roles.some(role => !this.mappingRoles.some(item => item.value === role)))
                return 'The five supported Web Interface roles could not be verified.';
            const seen = new Set();
            for (const row of this.editorMappings) {
                if (!this.validExactGroup(row.group_value) || !roles.includes(row.role))
                    return 'Web Interface – Group Map contains an invalid group or role.';
                const key = row.group_value + '\u0000' + row.role;
                if (seen.has(key)) return 'Duplicate Remote Group / Local Role mapping.';
                seen.add(key);
            }
        }
        if (this.editorCanProvision()) {
            if (this.editorProvisioningGroups.length > 128)
                return 'Too many provisioning groups (maximum 128).';
            const seen = new Set();
            for (const row of this.editorProvisioningGroups) {
                if (!this.validExactGroup(row.group_value))
                    return 'Allowed Signature Groups contains an invalid group.';
                if (seen.has(row.group_value)) return 'Duplicate allowed signature group.';
                seen.add(row.group_value);
            }
        }
        return '';
    },
    async groupRequest(url, method, payload) {
        const response = await fetch(url, {method, headers:{'Content-Type':'application/json'},
            ...(payload ? {body:JSON.stringify(payload)} : {})});
        if (!response.ok) {
            let detail = 'HTTP '+response.status;
            try {
                const data = await response.json();
                if (typeof data.detail === 'string') detail = data.detail;
            } catch (_error) { /* Keep generic status. */ }
            throw new Error(detail);
        }
        return method === 'DELETE' ? null : response.json();
    },
    async syncEditorGroups(path, drafts, saved, providerId, mapping) {
        // Deletions precede new grants. Successful steps update the snapshot so
        // a retry after partial network failure never replays an old insert.
        for (const old of [...saved]) {
            if (drafts.some(row => row.id === old.id)) continue;
            await this.groupRequest(path+'/'+encodeURIComponent(old.id), 'DELETE');
            saved.splice(saved.findIndex(row => row.id === old.id), 1);
        }
        for (const row of drafts) {
            const payload = {provider_id:providerId, group_value:row.group_value,
                ...(mapping ? {role:row.role} : {}), is_enabled:!!row.is_enabled};
            const original = row.id && saved.find(item => item.id === row.id);
            if (original && original.group_value === payload.group_value &&
                    (!mapping || original.role === payload.role) &&
                    original.is_enabled === payload.is_enabled) continue;
            const result = await this.groupRequest(
                row.id ? path+'/'+encodeURIComponent(row.id) : path,
                row.id ? 'PUT' : 'POST', payload);
            if (original) Object.assign(original, result);
            else { row.id = result.id; saved.push({...result}); }
        }
    },
    defaultsForType(type) {
        if(type==='ldap') return {LDAP_TIMEOUT:'5', LDAP_USER_FILTER:'(&(objectCategory=person)(objectClass=user)(mail={email}))', LDAP_VERIFY_CERTIFICATE:true};
        // All x-model keys must exist before Alpine CSP attaches the editor.
        // Otherwise new OIDC providers may POST incomplete settings (422).
        const oidc = {
            OIDC_DISCOVERY_URL:'', OIDC_CLIENT_ID:'', OIDC_CLIENT_SECRET:'',
            OIDC_SCOPES:'openid email profile groups',
            OIDC_REDIRECT_URI:'', OIDC_POST_LOGOUT_REDIRECT_URI:''
        };
        if(type==='oidc') return oidc;
        return {...oidc, AUTHENTIK_URL:'', AUTHENTIK_API_TOKEN:'', AUTHENTIK_TIMEOUT:'5'};
    },
    newWebProvider() { this.newProvider('web'); },
    newProvisioningProvider() { this.newProvider('provisioning'); },
    newProvider(section) {
        this.editorSection=section;
        const type=section==='provisioning'?'ldap':'oidc';
        this.form={id:'',original_id:null,display_name:'',provider_type:type,is_enabled:true,
            settings:this.defaultsForType(type)};
        this.resetEditorGroups();
        this.editing=true;
    },
    changeType(event) {
        const providerType = event && event.target && event.target.value ? event.target.value : this.form.provider_type;
        const allowed = this.editorSection==='web' ? ['oidc','ldap'] : ['authentik','ldap'];
        if (!allowed.includes(providerType)) return;
        this.form.provider_type=providerType;
        this.form.settings=this.defaultsForType(providerType);
        this.resetEditorGroups();
    },
    editProvider(provider, section) {
        if (!provider || !['web','provisioning'].includes(section)) return;
        const settings={...(provider.settings||{})};
        if(provider.provider_type==='authentik') {
            settings.AUTHENTIK_API_TOKEN='';
            settings.OIDC_CLIENT_SECRET='';
        }
        if(provider.provider_type==='oidc') settings.OIDC_CLIENT_SECRET='';
        if(provider.provider_type==='ldap') {
            settings.LDAP_BIND_PASSWORD='';
            // Older configurations may have disabled certificate validation.
            // Never reopen such a credentialed connection; require an explicit
            // administrator save with verified CA trust before re-enabling.
            // The editor always displays the mandatory CA-trust warning;
            // it must not rely on an ambient notification function here.
            settings.LDAP_VERIFY_CERTIFICATE = true;
            delete settings.LDAP_CA_CERT_FILE;
        }
        this.form={id:provider.id,original_id:provider.id,display_name:provider.display_name,
            provider_type:provider.provider_type,is_enabled:provider.is_enabled,settings};
        this.editorSection=section;
        this.resetEditorGroups();
        this.editing=true;
    },
    async saveProvider() {
        if (this.$nextTick) await this.$nextTick();
        if (this.saving || this.editorLoading || this.editorError) return;
        if (!this.form.id.trim() || !this.form.display_name.trim()) {
            notify('Provider ID and display name are required.', 'error'); return;
        }
        const validation = this.validateEditorGroups();
        if (validation) { notify(validation, 'error'); return; }
        const payload = {id:this.form.id,display_name:this.form.display_name,
            provider_type:this.form.provider_type,is_enabled:this.form.is_enabled,
            settings:{...this.form.settings}};
        const url = this.form.original_id
            ? '/api/admin/identity-providers/'+encodeURIComponent(this.form.original_id)
            : '/api/admin/identity-providers';
        this.saving = true;
        try {
            const response = await fetch(url,{method:this.form.original_id?'PUT':'POST',
                headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
            if (!response.ok) throw new Error('Provider configuration HTTP '+response.status);
            // The new provider exists even if a subsequent group operation fails.
            this.form.original_id = this.form.id;
            if (this.editorCanMap()) await this.syncEditorGroups(
                '/api/admin/oidc-role-mappings',this.editorMappings,
                this.storedMappings,this.form.id,true);
            if (this.editorCanProvision()) await this.syncEditorGroups(
                '/api/admin/idp-provisioning-groups',this.editorProvisioningGroups,
                this.storedProvisioningGroups,this.form.id,false);
            notify('Identity provider and group settings saved.');
            this.editing = false;
            await this.fetchAll();
            window.dispatchEvent(new Event('domain-updated'));
        } catch (error) {
            // Previous successful row operations remain reflected in the local
            // snapshot, and the dialog stays open for a safe retry.
            notify('Could not complete provider save: '+error.message+
                '. Some earlier operations may have succeeded; review before retrying.', 'error');
        } finally { this.saving = false; }
    },
    async testProvider(provider) {
        const response=await fetch('/api/admin/identity-providers/'+encodeURIComponent(provider.id)+'/test',{method:'POST'});
        if(response.ok) notify('Identity provider connection successful.');
        else notify('Connection test failed. Check the configuration and application logs.','error');
    },
    async deleteProvider(provider) {
        if (!await oswAskConfirmation({
            title:'Delete identity provider?',
            message:'Delete '+provider.display_name+'? This removes the shared provider from BOTH sections. Unassign it from all domains first.'
        })) return;
        const response=await fetch('/api/admin/identity-providers/'+encodeURIComponent(provider.id),{method:'DELETE'});
        if(!response.ok) { notify('Could not delete identity provider. Unassign it from all domains first.', 'error'); return; }
        notify('Identity provider deleted.');
        await this.fetchAll();
        window.dispatchEvent(new Event('domain-updated'));
    }
} }
        function signatureManager() {
            return {
                init() { portalTabData.register("signatures", this, "fetchAll"); },
                signatures: [], domains: [], searchQuery: '', statusFilter: 'all', domainFilter: 'all', imageImportUrl: '', imageImportOpen: false, imageImportBusy: false, imageImportController: null, versions: [], selectedVersionId: '', loadedVersionHtml: '', loadedEditorHtml: '', versionRequestToken: 0, editorLoading: false, editing: false,
                form: { id: null, name: '', domain_ids: [], is_active: true, html_content: '' },
                get currentVersion() { return this.versions.find(version => version.is_current) || this.versions[0] || null; },
                get selectedVersion() { return this.versions.find(version => version.id === this.selectedVersionId) || null; },
                get isViewingHistoricalVersion() {
                    return Boolean(this.currentVersion && this.selectedVersion && this.currentVersion.id !== this.selectedVersion.id);
                },
                get filteredSignatures() {
                    const query = (this.searchQuery || '').trim().toLocaleLowerCase();
                    return this.signatures.filter(signature => {
                        if (this.statusFilter === 'active' && !signature.is_active) return false;
                        if (this.statusFilter === 'inactive' && signature.is_active) return false;
                        const domainIds = (signature.domain_ids || (signature.domain_id == null ? [] : [signature.domain_id])).map(Number);
                        if (this.domainFilter === 'global' && domainIds.length) return false;
                        if (this.domainFilter.startsWith('domain:') &&
                            !domainIds.includes(Number(this.domainFilter.slice(7)))) return false;
                        const matchable = [signature.name, this.domainNames(signature), signature.marker_code || '',
                            this.formatSignatureMarker(signature)].join(' ').toLocaleLowerCase();
                        return !query || matchable.includes(query);
                    });
                },
                get signatureResultLabel() {
                    return 'Showing ' + this.filteredSignatures.length + ' of ' + this.signatures.length + ' signatures';
                },
                signatureToggleLabel(signature) {
                    return (signature.is_active ? 'Disable ' : 'Enable ') + 'signature ' + signature.name;
                },
                async toggleSignatureStatus(signature) {
                    const nextActive = !signature.is_active;
                    if (!await oswAskConfirmation({
                        title: nextActive ? 'Enable signature?' : 'Disable signature?',
                        message: (nextActive ? 'Enable ' : 'Disable ') + 'signature "' + signature.name + '"?'
                    })) return;
                    try {
                        const domainIds = (signature.domain_ids ||
                            (signature.domain_id == null ? [] : [signature.domain_id])).map(Number);
                        const response = await fetch('/api/admin/signatures/' + encodeURIComponent(signature.id), {
                            method: 'PUT', headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({ name: signature.name, domain_ids: domainIds, is_active: nextActive })
                        });
                        if (!response.ok) throw new Error(await response.text());
                        await this.fetchAll();
                        window.dispatchEvent(new window.Event('signature-catalog-updated'));
                        notify('Signature status updated.');
                    } catch (error) {
                        notify('Could not update signature status: ' + error.message, 'error');
                    }
                },
                async copySignatureMarker(signature) {
                    const marker = this.formatSignatureMarker(signature);
                    try {
                        if (!navigator.clipboard || !navigator.clipboard.writeText) {
                            throw new Error('Clipboard unavailable');
                        }
                        await navigator.clipboard.writeText(marker);
                        notify('Signature marker copied.');
                    } catch (_error) {
                        notify('Could not copy signature marker. Check clipboard permissions.', 'error');
                    }
                },
                async deleteSignature(signature) {
                    const url = '/api/admin/signatures/' + encodeURIComponent(signature.id);
                    let impact;
                    try {
                        const response = await fetch(url + '/deletion-impact', { cache: 'no-store' });
                        if (!response.ok) throw new Error('Could not check signature references.');
                        impact = await response.json();
                    } catch (_error) {
                        notify('Could not inspect signature references. Deletion cancelled.', 'error');
                        return;
                    }
                    const summarize = (items) => items.length
                        ? items.slice(0, 3).map(item => item.name).join(', ')
                            + (items.length > 3 ? ' and ' + (items.length - 3) + ' more' : '')
                        : 'none';
                    const consequences = [
                        'Delete signature "' + impact.name + '" and all its HTML versions?',
                        'Groups: ' + impact.groups.length + ' (' + summarize(impact.groups) + ').',
                        'Affected rules: ' + impact.rules.length + ' (' + summarize(impact.rules) + ').',
                        'Affected schedules: ' + impact.schedules.length + ' (' + summarize(impact.schedules) + ').',
                        'Groups with no eligible signatures and affected rules will be disabled.',
                        'Legacy schedules targeting this signature will be removed.',
                        'Exact markers will be removed from ' + impact.personal_override_count + ' personal overrides.'
                    ];
                    if (impact.mandatory_domains.length) {
                        consequences.push('WARNING: Signatures are mandatory for potentially affected domains: '
                            + summarize(impact.mandatory_domains)
                            + '. Verify their remaining rules before deletion.');
                    }
                    if (!await oswAskConfirmation({
                        title: 'Delete signature?',
                        message: consequences.join(' ')
                    })) return;
                    try {
                        const response = await fetch(url, { method: 'DELETE' });
                        if (!response.ok) {
                            const problem = await response.json().catch(() => ({}));
                            throw new Error(problem.detail || 'HTTP ' + response.status);
                        }
                        const result = await response.json();
                        this.signatures = this.signatures.filter(item => item.id !== signature.id);
                        notify(result.files_cleanup_pending
                            ? 'Signature deleted. Residual files are queued for cleanup.'
                            : 'Signature and its references deleted.');
                        await this.fetchAll();
                        window.dispatchEvent(new window.Event('signature-catalog-updated'));
                        window.dispatchEvent(new window.Event('signature-groups-updated'));
                        window.dispatchEvent(new window.Event('osw-live-rules'));
                        window.dispatchEvent(new window.Event('osw-live-overrides'));
                    } catch (error) {
                        notify('Could not delete signature: ' + error.message, 'error');
                    }
                },
                async previewSignature(signature) {
                    try {
                        const response = await fetch('/api/admin/signatures/' +
                            encodeURIComponent(signature.id) + '/preview', { cache: 'no-store' });
                        if (!response.ok) throw new Error(await response.text());
                        const rendered = await response.json();
                        window.dispatchEvent(new CustomEvent('open-preview', {
                            detail: { html: rendered.html || '', rendered: true }
                        }));
                    } catch (error) {
                        notify('Could not preview signature: ' + error.message, 'error');
                    }
                },
                openImageImportDialog() {
                    if (!this.editing || this.isViewingHistoricalVersion || this.imageImportOpen) return;
                    // Save the CKEditor model range for both desktop toolbar and mobile action.
                    // The native toolbar also captures it, but the mobile action is external.
                    if (signatureRichEditor) signatureRichEditor.saveImageImportSelection();
                    this.imageImportUrl = '';
                    this.imageImportOpen = true;
                },
                closeImageImportDialog() {
                    if (this.imageImportController) this.imageImportController.abort();
                    this.imageImportController = null;
                    this.imageImportOpen = false;
                    this.imageImportBusy = false;
                    this.imageImportUrl = '';
                    if (signatureRichEditor) signatureRichEditor.clearImageImportSelection();
                },
                async importImageFromUrl() {
                    if (!this.imageImportOpen || !this.editing || this.isViewingHistoricalVersion || this.imageImportBusy) return;
                    const sourceUrl = (this.imageImportUrl || '').trim();
                    let source;
                    try { source = new URL(sourceUrl); }
                    catch (_) { notify('Enter a valid HTTPS image URL.', 'error'); return; }
                    if (source.protocol !== 'https:' || !source.hostname || source.username || source.password) {
                        notify('Enter a valid HTTPS image URL without credentials.', 'error');
                        return;
                    }
                    if (!signatureRichEditor) {
                        notify('Open the signature editor before importing an image.', 'error');
                        return;
                    }
                    const controller = new AbortController();
                    this.imageImportController = controller;
                    this.imageImportBusy = true;
                    try {
                        const response = await fetch('/api/admin/signature-assets/import-url', {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({url: sourceUrl}),
                            signal: controller.signal
                        });
                        const data = await response.json();
                        if (controller.signal.aborted || !this.imageImportOpen || !this.editing || this.isViewingHistoricalVersion) return;
                        if (!response.ok || !data.url) {
                            throw new Error(data.detail || 'The image could not be imported.');
                        }
                        const localImageUrl = new URL(data.url, window.location.origin);
                        if (localImageUrl.origin !== window.location.origin ||
                            !/^\/signature-assets\/[a-f0-9]{64}\.(?:png|jpg|webp|gif)$/.test(localImageUrl.pathname) ||
                            localImageUrl.search || localImageUrl.hash) {
                            throw new Error('The image server returned an invalid asset URL.');
                        }
                        signatureRichEditor.insertImage(localImageUrl.href);
                        this.form.html_content = signatureRichEditor.getData();
                        this.closeImageImportDialog();
                        notify('Image added to the signature.');
                    } catch (error) {
                        if (!controller.signal.aborted) {
                            notify(error && error.message ? error.message : 'Could not import image.', 'error');
                        }
                    } finally {
                        if (this.imageImportController === controller) {
                            this.imageImportController = null;
                            this.imageImportBusy = false;
                        }
                    }
                },
                toggleDomain(domainId, checked) {
                    const id = Number(domainId);
                    this.form.domain_ids = checked ? [...new Set([...this.form.domain_ids.map(Number), id])] : this.form.domain_ids.filter(item => Number(item) !== id);
                },
                domainNames(signature) {
                    const ids = signature.domain_ids || (signature.domain_id == null ? [] : [signature.domain_id]);
                    if (!ids.length) return 'Global';
                    return ids.map(id => { const match = this.domains.find(domain => Number(domain.id) === Number(id)); return match ? match.domain_name : ('Domain #' + id); }).join(', ');
                },
                formatSignatureMarker(signature) {
                    return '<---[' + signature.name + ']--[' + signature.marker_code + ']--->';
                },
                async fetchAll() {
                    try {
                        const [signaturesResponse, domainsResponse] = await Promise.all([
                            fetch('/api/admin/signatures'), fetch('/api/admin/signature-domains')
                        ]);
                        if (!signaturesResponse.ok || !domainsResponse.ok) throw new Error('Could not load signature catalog');
                        [this.signatures, this.domains] = await Promise.all([
                            signaturesResponse.json(), domainsResponse.json()
                        ]);
                        return true;
                    } catch (error) { notify(error.message, 'error'); return false; }
                },
                newSignature() {
                    this.closeImageImportDialog();
                    this.form = { id: null, name: '', domain_ids: [], is_active: true, html_content: '' };
                    this.versions = [];
                    this.selectedVersionId = '';
                    this.loadedVersionHtml = '';
                    this.loadedEditorHtml = '';
                    ++this.versionRequestToken;
                    this.editorLoading = true;
                    this.editing = true;
                    this.$nextTick(() => initSignatureRichEditor(this));
                },
                async editSignature(signature) {
                    this.closeImageImportDialog();
                    this.form = { id: signature.id, name: signature.name,
                        domain_ids: Array.isArray(signature.domain_ids) ? signature.domain_ids.map(Number) : (signature.domain_id == null ? [] : [Number(signature.domain_id)]),
                        is_active: signature.is_active, html_content: '' };
                    this.versions = [];
                    this.selectedVersionId = '';
                    this.loadedVersionHtml = '';
                    this.loadedEditorHtml = '';
                    ++this.versionRequestToken;
                    this.editorLoading = true;
                    this.editing = true;
                    await this.loadVersions(signature.id);
                    this.$nextTick(() => initSignatureRichEditor(this));
                },
                versionLabel(version) {
                    const created = version.created_at ? new Date(version.created_at).toLocaleString() : '';
                    return 'v' + version.version_number + (version.is_current ? ' · Current' : '') + (created ? ' · ' + created : '') + (version.created_by ? ' · ' + version.created_by : '');
                },
                async loadVersions(signatureId) {
                    const response = await fetch('/api/admin/signatures/' + encodeURIComponent(signatureId) + '/versions');
                    if (!response.ok) { notify('Could not load signature versions.', 'error'); return; }
                    const versions = await response.json();
                    if (this.form.id !== signatureId || !this.editing) return;
                    this.versions = versions;
                    if (this.versions.length) {
                        this.selectedVersionId = (this.currentVersion || this.versions[0]).id;
                        await this.loadVersion(this.selectedVersionId);
                    }
                },
                async loadVersion(versionId) {
                    if (!this.form.id || !versionId) return;
                    const signatureId = this.form.id;
                    const requestToken = ++this.versionRequestToken;
                    const response = await fetch('/api/admin/signatures/' + encodeURIComponent(signatureId) + '/versions/' + encodeURIComponent(versionId));
                    if (this.form.id !== signatureId || requestToken !== this.versionRequestToken || !this.editing) return;
                    if (!response.ok) { notify('Could not load signature version.', 'error'); return; }
                    const version = await response.json();
                    if (this.form.id !== signatureId || requestToken !== this.versionRequestToken || !this.editing) return;
                    this.selectedVersionId = version.id;
                    this.loadedVersionHtml = version.html_content || '';
                    this.form.html_content = this.loadedVersionHtml;
                    const source = document.getElementById('signature-html-source');
                    if (source) source.value = this.form.html_content;
                    if (signatureRichEditor) {
                        signatureRichEditor.setData(this.form.html_content);
                        signatureRichEditor.setReadOnly(this.isViewingHistoricalVersion);
                        this.loadedEditorHtml = signatureRichEditor.getData();
                    } else {
                        this.loadedEditorHtml = this.loadedVersionHtml;
                    }
                },
                async restoreSelectedVersion() {
                    if (!this.form.id || !this.selectedVersionId || !this.isViewingHistoricalVersion) return;
                    const response = await fetch(
                        '/api/admin/signatures/' + encodeURIComponent(this.form.id)
                        + '/versions/' + encodeURIComponent(this.selectedVersionId) + '/restore',
                        { method: 'POST' }
                    );
                    if (!response.ok) { notify('Could not restore signature version: ' + (await response.text()), 'error'); return; }
                    notify('Selected version restored as a new current version.');
                    await this.loadVersions(this.form.id);
                    await this.fetchAll();
                },
                async saveSignature() {
                    // An earlier editor instance must never overwrite a new form
                    // while the requested signature is still loading.
                    if (this.editorLoading) {
                        notify('Wait until the signature editor has finished loading.', 'error');
                        return;
                    }
                    const editorHtml = signatureRichEditor ? signatureRichEditor.getData() : this.form.html_content;
                    // Never turn a read-only historical preview or CKEditor's load-time
                    // HTML normalization into an accidental new current version.
                    const hasContentChanges = Boolean(this.form.id && !this.isViewingHistoricalVersion
                        && editorHtml !== this.loadedEditorHtml);
                    if (!this.isViewingHistoricalVersion) this.form.html_content = editorHtml;
                    if (!this.form.name.trim()) { notify('Please enter a signature name.', 'error'); return; }
                    const domainIds = [...new Set(this.form.domain_ids.map(Number))];
                    if (!this.form.id && !this.form.html_content.trim()) { notify('HTML template is required.', 'error'); return; }
                    let response;
                    if (!this.form.id) {
                        response = await fetch('/api/admin/signatures', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ name: this.form.name, domain_ids: domainIds,
                                is_active: this.form.is_active, html_content: this.form.html_content }) });
                    } else {
                        response = await fetch('/api/admin/signatures/' + encodeURIComponent(this.form.id), { method: 'PUT', headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ name: this.form.name, domain_ids: domainIds, is_active: this.form.is_active }) });
                        if (response.ok && hasContentChanges && this.form.html_content.trim()) {
                            response = await fetch('/api/admin/signatures/' + encodeURIComponent(this.form.id) + '/versions',
                                { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ html_content: this.form.html_content }) });
                        }
                    }
                    if (!response.ok) { notify('Could not save signature: ' + (await response.text()), 'error'); return; }
                    notify('Signature saved.');
                    this.editing = false;
                    await this.fetchAll();
                    window.dispatchEvent(new window.Event('signature-catalog-updated'));
                }
            };
        }

        function signatureGroupManager() {
            return {
                init() { portalTabData.register("signature-groups", this, "fetchAll"); },
                groups: [], signatures: [], domains: [], editing: false, memberEditor: false, previewPickerOpen: false, previewPickerGroup: null, previewPickerDomainId: '',
                form: { id: null, name: '', slug: '', domain_ids: [], is_active: true },
                memberForm: { group_id: '', signature_id: '', weight: 1 },
                async fetchAll() {
                    try {
                        const responses = await Promise.all([
                            fetch('/api/admin/signature-groups'), fetch('/api/admin/signatures'), fetch('/api/admin/signature-domains')
                        ]);
                        if (responses.some(response => !response.ok)) throw new Error('Could not load signature group data');
                        [this.groups, this.signatures, this.domains] = await Promise.all(responses.map(response => response.json()));
                        return true;
                    } catch (error) { notify(error.message, 'error'); return false; }
                },
                signatureName(id) {
                    const item = this.signatures.find(signature => signature.id === id);
                    return item ? item.name : 'Missing signature';
                },
                toggleDomain(id, checked) {
                    const value = Number(id);
                    this.form.domain_ids = checked
                        ? [...new Set([...this.form.domain_ids.map(Number), value])]
                        : this.form.domain_ids.filter(item => Number(item) !== value);
                },
                openMemberEditor(groupId) {
                    this.memberForm = { group_id: groupId ? String(groupId) : '', signature_id: '', weight: 1 };
                    this.memberEditor = true;
                },
                newGroup() {
                    this.form = { id: null, name: '', slug: '', domain_ids: [], is_active: true };
                    this.editing = true;
                },
                editGroup(group) {
                    this.form = { id: group.id, name: group.name, slug: group.slug,
                        domain_ids: (group.domain_ids || []).map(Number), is_active: group.is_active };
                    this.editing = true;
                },
                async saveGroup() {
                    if (!this.form.name.trim()) { notify('Please enter a group name.', 'error'); return; }
                    const payload = { name: this.form.name.trim(), slug: this.form.slug.trim() || null,
                        domain_ids: this.form.domain_ids.map(Number), is_active: this.form.is_active };
                    const response = await fetch(this.form.id
                        ? '/api/admin/signature-groups/' + encodeURIComponent(this.form.id)
                        : '/api/admin/signature-groups', {
                        method: this.form.id ? 'PUT' : 'POST',
                        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
                    });
                    if (!response.ok) { notify('Could not save group: ' + (await response.text()), 'error'); return; }
                    this.editing = false; notify('Signature group saved.'); await this.fetchAll();
                    window.dispatchEvent(new window.Event('signature-groups-updated'));
                },
                async addMember() {
                    if (!this.memberForm.group_id || !this.memberForm.signature_id) { notify('Select a group and signature.', 'error'); return; }
                    const response = await fetch('/api/admin/signature-groups/' + encodeURIComponent(this.memberForm.group_id) + '/members', {
                        method: 'POST', headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ signature_id: this.memberForm.signature_id, weight: Number(this.memberForm.weight), is_enabled: true })
                    });
                    if (!response.ok) { notify('Could not add signature: ' + (await response.text()), 'error'); return; }
                    this.memberEditor = false;
                    this.memberForm = { group_id: '', signature_id: '', weight: 1 };
                    notify('Signature added to group.'); await this.fetchAll();
                },
                async saveMember(group, member) {
                    const response = await fetch('/api/admin/signature-groups/' + encodeURIComponent(group.id) + '/members/' + encodeURIComponent(member.signature_id), {
                        method: 'PUT', headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ signature_id: member.signature_id, weight: Number(member.weight), is_enabled: member.is_enabled })
                    });
                    if (!response.ok) notify('Could not update group member: ' + (await response.text()), 'error');
                    else notify('Group member updated.');
                },
                async removeMember(group, member) {
                    if (!await oswAskConfirmation({ title: 'Remove signature?', message: 'Remove this signature from the group?' })) return;
                    const response = await fetch('/api/admin/signature-groups/' + encodeURIComponent(group.id) + '/members/' + encodeURIComponent(member.signature_id), { method: 'DELETE' });
                    if (!response.ok) { notify('Could not remove group member.', 'error'); return; }
                    await this.fetchAll();
                },
                previewDomainsForGroup(group) {
                    if (!group || !group.is_active) return [];
                    const groupDomainIds = (group.domain_ids || []).map(Number);
                    const enabledMemberIds = new Set((group.members || []).filter(member =>
                        member.is_enabled && Number(member.weight) > 0).map(member => member.signature_id));
                    const activeMembers = this.signatures.filter(signature =>
                        signature.is_active && enabledMemberIds.has(signature.id));
                    return this.domains.filter(domain => {
                        if (!domain.is_active) return false;
                        const id = Number(domain.id);
                        if (groupDomainIds.length && !groupDomainIds.includes(id)) return false;
                        return activeMembers.some(signature => {
                            const ids = signature.domain_ids ||
                                (signature.domain_id == null ? [] : [signature.domain_id]);
                            return !ids.length || ids.map(Number).includes(id);
                        });
                    });
                },
                get previewPickerDomains() { return this.previewDomainsForGroup(this.previewPickerGroup); },
                openGroupPreview(group) {
                    const eligible = this.previewDomainsForGroup(group);
                    if (!eligible.length) {
                        notify('No active domain has an eligible signature for this group.', 'error');
                        return;
                    }
                    if (eligible.length === 1) {
                        void this.previewGroup(group, eligible[0].id);
                        return;
                    }
                    this.previewPickerGroup = group;
                    this.previewPickerDomainId = String(eligible[0].id);
                    this.previewPickerOpen = true;
                },
                async previewSelectedGroup() {
                    if (this.previewPickerGroup && this.previewPickerDomainId) {
                        await this.previewGroup(this.previewPickerGroup, this.previewPickerDomainId);
                    }
                },
                async previewGroup(group, domainId = null) {
                    const eligible = this.previewDomainsForGroup(group);
                    const domain = domainId === null ? eligible[0] :
                        eligible.find(item => Number(item.id) === Number(domainId));
                    if (!domain) {
                        notify('No active domain has an eligible signature for this group.', 'error');
                        return false;
                    }
                    const url = '/api/admin/signature-groups/' + encodeURIComponent(group.id)
                        + '/preview?domain_id=' + encodeURIComponent(domain.id);
                    const response = await fetch(url, { headers: { 'Accept': 'application/json' } });
                    if (!response.ok) { notify('Could not render group preview: ' + (await response.text()), 'error'); return false; }
                    const result = await response.json();
                    if (result.rotation_state_changed !== false) {
                        notify('Group preview did not confirm rotation safety.', 'error');
                        return false;
                    }
                    this.previewPickerOpen = false;
                    window.dispatchEvent(new CustomEvent('open-preview', { detail: { html: result.html, rendered: true } }));
                    notify('Preview for ' + domain.domain_name + ' does not change rotation history.');
                    return true;
                },
                async deleteGroup(group) {
                    if (!await oswAskConfirmation({ title: 'Delete signature group?', message: 'Delete signature group "' + group.name + '"?' })) return;
                    const response = await fetch('/api/admin/signature-groups/' + encodeURIComponent(group.id), { method: 'DELETE' });
                    if (!response.ok) { notify('Could not delete group: ' + (await response.text()), 'error'); return; }
                    notify('Group deleted.'); await this.fetchAll();
                    window.dispatchEvent(new window.Event('signature-groups-updated'));
                }
            };
        }

        function ruleManager() {
            return {
                rules: [], legacySchedules: [], domains: [], signatures: [], groups: [], editing: false,
                loadSequence: 0,
                form: { id: null, name: '', priority: 0, action_mode: 'SIGNATURE', signature_id: '', group_id: '', is_enabled: true, conditions: [], time_limited: false, starts_local: '', ends_local: '', legacy_schedule_id: null },
                get combinedRules() {
                    const ordinary = this.rules.map(rule => ({...rule, source: 'rule'}));
                    const schedules = this.legacySchedules.map(item => {
                        const domain = this.domains.find(row => Number(row.id) === Number(item.domain_id));
                        return { id: item.id, source: 'schedule', name: item.name,
                            priority: item.priority, action_mode: item.target_type,
                            signature_id: item.signature_id, group_id: item.group_id,
                            is_enabled: item.is_enabled, starts_at: item.starts_at, ends_at: item.ends_at,
                            conditions: domain ? [{ kind: 'domain_equals', key: '', value: domain.domain_name }] : [] };
                    });
                    return [...ordinary, ...schedules].sort((left, right) =>
                        Number(this.isActiveTimedRule(right)) - Number(this.isActiveTimedRule(left)) ||
                        right.priority - left.priority || left.name.localeCompare(right.name));
                },
                ruleWindow(rule) {
                    if (rule.source === 'schedule') return { start: rule.starts_at, end: rule.ends_at };
                    const condition = (rule.conditions || []).find(item => item.kind === 'time_window');
                    return condition ? { start: condition.key, end: condition.value } : null;
                },
                isActiveTimedRule(rule) {
                    const window = this.ruleWindow(rule);
                    return !!window && Date.parse(window.start) <= Date.now() && Date.now() < Date.parse(window.end);
                },
                formatLocal(value) {
                    const d = new Date(value);
                    return Number.isNaN(d.getTime()) ? 'Invalid date' :
                        new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(d);
                },
                formatWindow(rule) {
                    const window = this.ruleWindow(rule);
                    return window ? this.formatLocal(window.start) + ' – ' + this.formatLocal(window.end) : 'Always active';
                },
                toInputValue(value) {
                    const date = value instanceof Date ? value : new Date(value);
                    return Number.isNaN(date.getTime()) ? '' :
                        new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
                },
                defaultWindow() {
                    const now = new Date();
                    return { starts_local: this.toInputValue(now),
                        ends_local: this.toInputValue(new Date(now.getTime() + 7 * 86400000)) };
                },
                validScheduleLocalTime(value) {
                    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value || '')) return false;
                    const date = new Date(value);
                    if (Number.isNaN(date.getTime()) || this.toInputValue(date) !== value) return false;
                    for (const minutes of [-180,-120,-90,-60,-30,30,60,90,120,180]) {
                        if (this.toInputValue(new Date(date.getTime() + minutes * 60000)) === value) return false;
                    }
                    return true;
                },
                formatConditions(rule) {
                    const names = {
                        sender_equals: 'Sender equals', sender_not_equals: 'Sender not equal to',
                        domain_equals: 'Domain equals', domain_not_equals: 'Domain not equal to',
                        group_contains: 'Group contains',
                        attribute_equals: 'Attribute equals', attribute_not_equals: 'Attribute not equal to',
                        claim_equals: 'Claim equals', claim_not_equals: 'Claim not equal to'
                    };
                    const conditions = (rule.conditions || []).filter(item => item.kind !== 'time_window');
                    return conditions.length
                        ? conditions.map(condition => (names[condition.kind] || condition.kind)
                            + ': ' + (condition.key ? condition.key + ' = ' : '') + condition.value).join(' AND ')
                        : 'Always matches';
                },
                get matchingSignatures() { return this.signatures.filter(item => item.is_active); },
                ruleActionLabel(rule) {
                    if (rule.action_mode === 'GROUP') return 'Signature group';
                    if (rule.action_mode === 'NONE') return 'No signature';
                    if (rule.action_mode === 'SIGNATURE' || rule.signature_id) return 'Signature';
                    return 'Legacy rotation';
                },
                init() { portalTabData.register("rules", this, "fetchAll"); },
                async fetchAll() {
                    // Several refreshes can overlap when a rule is saved, a section is
                    // reopened, or a signature group changes. A slow, older GET must not
                    // overwrite the data loaded by a newer refresh after the save.
                    const sequence = ++this.loadSequence;
                    try {
                        const responses = await Promise.all([
                            fetch('/api/admin/rules'), fetch('/api/admin/signatures'), fetch('/api/admin/signature-groups'),
                            fetch('/api/admin/schedules'), fetch('/api/admin/signature-domains')
                        ]);
                        if (responses.some(response => !response.ok)) throw new Error('Could not load rule data');
                        const data = await Promise.all(responses.map(response => response.json()));
                        if (sequence !== this.loadSequence) return;
                        [this.rules, this.signatures, this.groups, this.legacySchedules, this.domains] = data;
                        return true;
                    } catch (error) {
                        if (sequence === this.loadSequence) notify(error.message, 'error');
                        return false;
                    }
                },
                newRule() {
                    this.form = { id: null, name: '', priority: 0, action_mode: 'SIGNATURE', signature_id: '', group_id: '', is_enabled: true, conditions: [], time_limited: false, legacy_schedule_id: null, ...this.defaultWindow() };
                    this.editing = true;
                },
                editRule(rule) {
                    const window = this.ruleWindow(rule);
                    this.form = {
                        id: rule.source === 'schedule' ? null : rule.id,
                        legacy_schedule_id: rule.source === 'schedule' ? rule.id : null,
                        name: rule.name, priority: rule.priority,
                        action_mode: ['GROUP', 'NONE'].includes(rule.action_mode) ? rule.action_mode : 'SIGNATURE',
                        signature_id: rule.signature_id || '', group_id: rule.group_id || '',
                        is_enabled: rule.is_enabled,
                        conditions: (rule.conditions || []).filter(item => item.kind !== 'time_window').map(item => ({...item})),
                        time_limited: !!window,
                        ...(window ? {starts_local: this.toInputValue(window.start), ends_local: this.toInputValue(window.end)} : this.defaultWindow())
                    };
                    this.editing = true;
                },
                changeAction(event) {
                    // Alpine CSP accepts a method reference and passes the change event.
                    // Read the selected value directly to avoid model update ordering races.
                    if (event && event.target && event.target.value) {
                        this.form.action_mode = event.target.value;
                    }
                    this.form.signature_id = '';
                    this.form.group_id = '';
                },
                addCondition() { this.form.conditions.push({ kind: 'sender_equals', key: '', value: '' }); },
                requiresConditionKey(kind) {
                    return kind === 'attribute_equals' || kind === 'attribute_not_equals'
                        || kind === 'claim_equals' || kind === 'claim_not_equals';
                },
                changeConditionKind(condition, event) {
                    if (event?.target?.value) condition.kind = event.target.value;
                    // Never submit a stale key from a previously selected attribute condition.
                    if (!this.requiresConditionKey(condition.kind)) condition.key = '';
                },
                async saveRule() {
                    if (!this.form.name.trim()) { notify('Please enter a rule name.', 'error'); return; }
                    if (this.form.conditions.some(condition => !String(condition.value || '').trim())) { notify('Every condition needs a value.', 'error'); return; }
                    if (this.form.conditions.some(condition => this.requiresConditionKey(condition.kind) && !String(condition.key || '').trim())) {
                        notify('Attribute and claim conditions require a key.', 'error');
                        return;
                    }
                    if (this.form.action_mode === 'SIGNATURE' && !this.form.signature_id) { notify('Select a signature.', 'error'); return; }
                    if (this.form.action_mode === 'GROUP' && !this.form.group_id) { notify('Select a signature group.', 'error'); return; }
                    const conditions = this.form.conditions.map(condition => ({
                        ...condition, key: this.requiresConditionKey(condition.kind) ? String(condition.key).trim() : ''
                    }));
                    if (this.form.time_limited) {
                        if (!this.validScheduleLocalTime(this.form.starts_local) ||
                            !this.validScheduleLocalTime(this.form.ends_local)) {
                            notify('Choose existing and unambiguous local dates (check daylight saving time).', 'error'); return;
                        }
                        const start = new Date(this.form.starts_local);
                        const end = new Date(this.form.ends_local);
                        if (start >= end) { notify('End must be after start.', 'error'); return; }
                        conditions.push({kind: 'time_window', key: start.toISOString(), value: end.toISOString()});
                    }
                    if (this.form.legacy_schedule_id && !this.form.time_limited) {
                        notify('A converted schedule must retain its time window.', 'error'); return;
                    }
                    const payload = { ...this.form,
                        conditions,
                        signature_id: this.form.action_mode === 'SIGNATURE' ? (this.form.signature_id || null) : null,
                        group_id: this.form.action_mode === 'GROUP' ? (this.form.group_id || null) : null };
                    const url = this.form.legacy_schedule_id
                        ? '/api/admin/schedules/' + encodeURIComponent(this.form.legacy_schedule_id) + '/convert-rule'
                        : this.form.id ? '/api/admin/rules/' + encodeURIComponent(this.form.id) : '/api/admin/rules';
                    const response = await fetch(url, { method: this.form.legacy_schedule_id ? 'POST' : this.form.id ? 'PUT' : 'POST',
                        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
                    if (!response.ok) { notify('Could not save rule: ' + (await response.text()), 'error'); return; }
                    notify('Signature rule saved.'); this.editing = false; await this.fetchAll();
                },
                async deleteRule(rule) {
                    if (!await oswAskConfirmation({ title: 'Delete signature rule?', message: 'Delete rule "' + rule.name + '"?' })) return;
                    const url = rule.source === 'schedule'
                        ? '/api/admin/schedules/' + encodeURIComponent(rule.id)
                        : '/api/admin/rules/' + encodeURIComponent(rule.id);
                    const response = await fetch(url, { method: 'DELETE' });
                    if (!response.ok) { notify('Could not delete rule.', 'error'); return; }
                    notify('Signature rule deleted.'); await this.fetchAll();
                }
            };
        }


        function scheduleManager() {
            return {
                schedules: [], signatures: [], groups: [], domains: [], editing: false,
                search: '', statusFilter: 'all', togglingId: null,
                get filteredSchedules() {
                    const query = this.search.trim().toLowerCase();
                    return this.schedules.filter(schedule => {
                        if (this.statusFilter === 'enabled' && !schedule.is_enabled) return false;
                        if (this.statusFilter === 'disabled' && schedule.is_enabled) return false;
                        return !query || [schedule.name, this.targetLabel(schedule), this.domainLabel(schedule.domain_id)]
                            .some(value => String(value || '').toLowerCase().includes(query));
                    });
                },
                form: { id: null, name: '', target_type: 'SIGNATURE', signature_id: '', group_id: '', domain_id: '', starts_local: '', ends_local: '', priority: 0, is_enabled: true },
                init() {
                    window.addEventListener('signature-catalog-updated', () => this.fetchAll());
                    window.addEventListener('signature-groups-updated', () => this.fetchAll());
                    window.addEventListener('domain-updated', () => this.fetchAll());
                    this.fetchAll();
                },
                async fetchAll() {
                    try {
                        const responses = await Promise.all([
                            fetch('/api/admin/schedules'), fetch('/api/admin/signatures'),
                            fetch('/api/admin/signature-groups'), fetch('/api/admin/signature-domains')
                        ]);
                        if (responses.some(response => !response.ok)) throw new Error('Could not load scheduling data');
                        [this.schedules, this.signatures, this.groups, this.domains] = await Promise.all(responses.map(response => response.json()));
                    } catch (error) { notify(error.message, 'error'); }
                },
                activeSignatures() { return this.signatures.filter(item => item.is_active); },
                activeGroups() { return this.groups.filter(item => item.is_active); },
                targetLabel(schedule) {
                    if (schedule.target_type === 'GROUP') {
                        const group = this.groups.find(item => item.id === schedule.group_id);
                        return 'Group: ' + (group ? group.name : 'Missing group');
                    }
                    const signature = this.signatures.find(item => item.id === schedule.signature_id);
                    return 'Signature: ' + (signature ? signature.name : 'Missing signature');
                },
                domainLabel(id) {
                    if (id == null) return 'All domains';
                    const domain = this.domains.find(item => Number(item.id) === Number(id));
                    return domain ? domain.domain_name : 'Missing domain';
                },
                toInputValue(value) {
                    const date = value instanceof Date ? value : new Date(value);
                    if (Number.isNaN(date.getTime())) return '';
                    const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
                    return local.toISOString().slice(0, 16);
                },
                formatLocal(value) {
                    const date = new Date(value);
                    if (Number.isNaN(date.getTime())) return 'Invalid date';
                    return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date);
                },
                newSchedule() {
                    const start = new Date();
                    start.setSeconds(0, 0);
                    const end = new Date(start.getTime() + 7 * 24 * 60 * 60 * 1000);
                    this.form = { id: null, name: '', target_type: 'SIGNATURE', signature_id: '', group_id: '', domain_id: '',
                        starts_local: this.toInputValue(start), ends_local: this.toInputValue(end), priority: 0, is_enabled: true };
                    this.editing = true;
                },
                editSchedule(schedule) {
                    this.form = { id: schedule.id, name: schedule.name, target_type: schedule.target_type,
                        signature_id: schedule.signature_id || '', group_id: schedule.group_id || '',
                        domain_id: schedule.domain_id == null ? '' : String(schedule.domain_id),
                        starts_local: this.toInputValue(schedule.starts_at), ends_local: this.toInputValue(schedule.ends_at),
                        priority: schedule.priority, is_enabled: schedule.is_enabled };
                    this.editing = true;
                },
                changeTargetType(event) {
                    // Keep the selected target in sync even when Alpine processes change before x-model.
                    if (event && event.target && event.target.value) this.form.target_type = event.target.value;
                    if (this.form.target_type === 'GROUP') this.form.signature_id = '';
                    else this.form.group_id = '';
                },
                validScheduleLocalTime(value) {
                    // Reject nonexistent clock times and the repeated hour at a DST fallback.
                    // datetime-local has no UTC offset, so guessing would silently shift campaigns.
                    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value || '')) return false;
                    const date = new Date(value);
                    if (Number.isNaN(date.getTime()) || this.toInputValue(date) !== value) return false;
                    for (const minutes of [-180, -120, -90, -60, -30, 30, 60, 90, 120, 180]) {
                        if (this.toInputValue(new Date(date.getTime() + minutes * 60000)) === value) return false;
                    }
                    return true;
                },
                async saveSchedule() {
                    if (!this.form.name.trim()) { notify('Please enter a schedule name.', 'error'); return; }
                    if (this.form.target_type === 'SIGNATURE' && !this.form.signature_id) { notify('Select a signature.', 'error'); return; }
                    if (this.form.target_type === 'GROUP' && !this.form.group_id) { notify('Select a signature group.', 'error'); return; }
                    if (!this.validScheduleLocalTime(this.form.starts_local) || !this.validScheduleLocalTime(this.form.ends_local)) {
                        notify('Select an existing, unambiguous local time (check daylight saving time changes).', 'error'); return;
                    }
                    const start = new Date(this.form.starts_local);
                    const end = new Date(this.form.ends_local);
                    if (start >= end) {
                        notify('End time must be after start time.', 'error'); return;
                    }
                    if (!Number.isInteger(Number(this.form.priority)) || Number(this.form.priority) < -100000 || Number(this.form.priority) > 100000) {
                        notify('Priority must be a whole number between -100000 and 100000.', 'error'); return;
                    }
                    const payload = {
                        name: this.form.name.trim(), target_type: this.form.target_type,
                        signature_id: this.form.target_type === 'SIGNATURE' ? this.form.signature_id : null,
                        group_id: this.form.target_type === 'GROUP' ? this.form.group_id : null,
                        domain_id: this.form.domain_id === '' ? null : Number(this.form.domain_id),
                        starts_at: start.toISOString(), ends_at: end.toISOString(),
                        priority: Number(this.form.priority), is_enabled: this.form.is_enabled
                    };
                    if (!await this.persistSchedule(this.form.id, payload)) return;
                    notify('Schedule saved.');
                    this.editing = false;
                    await this.fetchAll();
                },
                async persistSchedule(id, payload) {
                    const url = id ? '/api/admin/schedules/' + encodeURIComponent(id) : '/api/admin/schedules';
                    try {
                        const response = await fetch(url, { method: id ? 'PUT' : 'POST',
                            headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
                        if (!response.ok) {
                            const problem = await response.json().catch(() => ({}));
                            notify('Could not save schedule: ' + (problem.detail || response.statusText), 'error');
                            return false;
                        }
                        return true;
                    } catch (error) {
                        notify('Could not save schedule: ' + error.message, 'error');
                        return false;
                    }
                },
                async toggleSchedule(schedule) {
                    if (this.togglingId !== null) return;
                    this.togglingId = schedule.id;
                    try {
                        // Preserve raw UTC window and target values: a status change must not
                        // reinterpret a saved time window through the browser time zone.
                        const payload = {
                            name: schedule.name, target_type: schedule.target_type,
                            signature_id: schedule.signature_id, group_id: schedule.group_id,
                            domain_id: schedule.domain_id, starts_at: schedule.starts_at,
                            ends_at: schedule.ends_at, priority: schedule.priority,
                            is_enabled: !schedule.is_enabled
                        };
                        if (!await this.persistSchedule(schedule.id, payload)) return;
                        notify(payload.is_enabled ? 'Schedule enabled.' : 'Schedule disabled.');
                        await this.fetchAll();
                    } finally {
                        this.togglingId = null;
                    }
                },
                async deleteSchedule(schedule) {
                    if (!await oswAskConfirmation({ title: 'Delete schedule?', message: 'Delete schedule "' + schedule.name + '"?' })) return;
                    const response = await fetch('/api/admin/schedules/' + encodeURIComponent(schedule.id), { method: 'DELETE' });
                    if (!response.ok) { notify('Could not delete schedule.', 'error'); return; }
                    notify('Schedule deleted.');
                    await this.fetchAll();
                }
            };
        }

        function brandingManager() {
            return {
                init() { portalTabData.register("branding", this, "fetchSettings"); },
                settings: { app_name: 'OpenSigWeave', app_color: '#ff7043', logo_url: '/branding/logo.png', dark_logo_url: '/branding/logo-dark.png', has_custom_dark_logo: false, favicon_url: '/branding/favicon' },
                logoDataUrl: null, darkLogoDataUrl: null, faviconDataUrl: null, logoFileName: '', darkLogoFileName: '', faviconFileName: '', resetLogo: false, resetDarkLogo: false, resetFavicon: false, cacheKey: Date.now(), saving: false,
                async fetchSettings() {
                    try {
                        const response = await fetch('/api/admin/branding', { cache: 'no-store' });
                        if (!response.ok) throw new Error('HTTP ' + response.status);
                        this.settings = await response.json();
                        this.cacheKey = Date.now();
                        return true;
                    } catch (error) {
                        notify('Could not load branding settings: ' + error.message, 'error');
                        return false;
                    }
                },
                logoPreview() {
                    return this.resetLogo ? '/branding/builtin/logo.png' : this.logoDataUrl || this.settings.logo_url + '?v=' + this.cacheKey;
                },
                darkLogoPreview() {
                    if (this.darkLogoDataUrl) return this.darkLogoDataUrl;
                    if (this.resetDarkLogo || !this.settings.has_custom_dark_logo) return this.logoPreview();
                    return this.settings.dark_logo_url + '?v=' + this.cacheKey;
                },
                faviconPreview() {
                    return this.resetFavicon ? '/branding/builtin/favicon' : this.faviconDataUrl || this.settings.favicon_url + '?v=' + this.cacheKey;
                },
                readFile(file, mime) {
                    return new Promise((resolve, reject) => {
                        const reader = new FileReader();
                        reader.onerror = () => reject(new Error('Could not read selected file'));
                        reader.onload = () => {
                            const value = String(reader.result || '');
                            const separator = value.indexOf(',');
                            if (!value.startsWith('data:') || separator < 0 || !value.slice(0, separator).endsWith(';base64')) {
                                reject(new Error('Selected file cannot be encoded as an image'));
                                return;
                            }
                            // A .ico file may be reported as application/octet-stream by the OS.
                            // The server still validates the actual ICO structure before accepting it.
                            resolve('data:' + mime + ';base64,' + value.slice(separator + 1));
                        };
                        reader.readAsDataURL(file);
                    });
                },
                imageUploadLimitBytes() { return (this.settings.large_image_uploads ? 12 : 6) * 1024 * 1024; },
                openBrandingPicker(event) {
                    const input = event.currentTarget?.nextElementSibling;
                    if (input?.type === 'file') input.click();
                },
                async chooseLogo(event) {
                    const file = event.target.files && event.target.files[0];
                    if (!file) return;
                    this.logoDataUrl = null;
                    this.logoFileName = '';
                    if (!file.size || file.size > this.imageUploadLimitBytes() || file.type !== 'image/png') {
                        notify('Logo must be a PNG up to ' + (this.settings.large_image_uploads ? 12 : 6) + ' MiB.', 'error');
                        event.target.value = '';
                        return;
                    }
                    try { this.logoDataUrl = await this.readFile(file, 'image/png'); this.logoFileName = file.name + ' · ' + (file.size / 1048576).toFixed(2) + ' MiB'; this.resetLogo = false; }
                    catch (error) { notify(error.message, 'error'); event.target.value = ''; }
                },
                async chooseDarkLogo(event) {
                    const file = event.target.files && event.target.files[0];
                    if (!file) return;
                    this.darkLogoDataUrl = null;
                    this.darkLogoFileName = '';
                    if (!file.size || file.size > this.imageUploadLimitBytes() || file.type !== 'image/png') {
                        notify('Dark mode logo must be a PNG up to ' + (this.settings.large_image_uploads ? 12 : 6) + ' MiB.', 'error');
                        event.target.value = '';
                        return;
                    }
                    try { this.darkLogoDataUrl = await this.readFile(file, 'image/png'); this.darkLogoFileName = file.name + ' · ' + (file.size / 1048576).toFixed(2) + ' MiB'; this.resetDarkLogo = false; }
                    catch (error) { notify(error.message, 'error'); event.target.value = ''; }
                },
                async chooseFavicon(event) {
                    const file = event.target.files && event.target.files[0];
                    if (!file) return;
                    this.faviconDataUrl = null;
                    this.faviconFileName = '';
                    const ico = file.name.toLowerCase().endsWith('.ico');
                    if (!file.size || file.size > this.imageUploadLimitBytes() || (!ico && file.type !== 'image/png')) {
                        notify('Favicon must be PNG or ICO up to ' + (this.settings.large_image_uploads ? 12 : 6) + ' MiB.', 'error');
                        event.target.value = '';
                        return;
                    }
                    try { this.faviconDataUrl = await this.readFile(file, ico ? 'image/x-icon' : 'image/png'); this.faviconFileName = file.name + ' · ' + (file.size / 1048576).toFixed(2) + ' MiB'; this.resetFavicon = false; }
                    catch (error) { notify(error.message, 'error'); event.target.value = ''; }
                },
                restoreLogo() { portalTabData.markDraft("branding"); this.logoDataUrl = null; this.logoFileName = ''; this.resetLogo = true; },
                restoreDarkLogo() { portalTabData.markDraft("branding"); this.darkLogoDataUrl = null; this.darkLogoFileName = ''; this.resetDarkLogo = true; },
                restoreFavicon() { portalTabData.markDraft("branding"); this.faviconDataUrl = null; this.faviconFileName = ''; this.resetFavicon = true; },
                async resetAll() {
                    if (this.saving) return;
                    const confirmed = await oswAskConfirmation({
                        title: 'Reset Branding to Default?',
                        message: 'This will reset the application name, accent color, light and dark mode logos, and favicon to the OpenSigWeave defaults. Domains, signatures, rules, users, and your theme preference will not change.'
                    });
                    if (!confirmed || this.saving) return;
                    this.saving = true;
                    try {
                        const response = await fetch('/api/admin/branding/reset', { method: 'POST' });
                        if (!response.ok) {
                            const problem = await response.json().catch(() => ({}));
                            throw new Error(problem.detail || response.statusText);
                        }
                        const defaults = await response.json();
                        this.settings = defaults;
                        this.logoDataUrl = null;
                        this.darkLogoDataUrl = null;
                        this.faviconDataUrl = null;
                        this.logoFileName = '';
                        this.darkLogoFileName = '';
                        this.faviconFileName = '';
                        this.resetLogo = false;
                        this.resetDarkLogo = false;
                        this.resetFavicon = false;
                        portalTabData.markClean("branding");
                        this.cacheKey = Date.now();
                        document.querySelectorAll('[x-data="brandingManager"] input[type="file"]').forEach(input => { input.value = ''; });
                        document.querySelectorAll('.app-brand').forEach(element => { element.textContent = defaults.app_name; });
                        document.title = defaults.app_name + ' Admin';
                        document.querySelectorAll('link[rel="icon"]').forEach(icon => {
                            icon.setAttribute('href', defaults.favicon_url + '?v=' + this.cacheKey);
                        });
                        window.dispatchEvent(new CustomEvent('opensigweave-branding-change', {
                            detail: { app_color: defaults.app_color, version: this.cacheKey }
                        }));
                        notify('Branding reset to default settings.');
                    } catch (error) {
                        notify('Could not reset branding: ' + error.message, 'error');
                    } finally {
                        this.saving = false;
                    }
                },
                async save() {
                    if (this.saving) return;
                    if (!this.settings.app_name || !this.settings.app_name.trim()) { notify('Application name is required.', 'error'); return; }
                    if (!/^#[0-9a-fA-F]{6}$/.test(this.settings.app_color || '')) { notify('Accent color must be a six-digit hex value.', 'error'); return; }
                    const tooBig = [this.logoDataUrl, this.darkLogoDataUrl, this.faviconDataUrl].some(data => data && (data.length - data.indexOf(',') - 1) * .75 > this.imageUploadLimitBytes() + 2);
                    if (tooBig) { notify('A selected image exceeds the currently enabled upload limit.', 'error'); return; }
                    this.saving = true;
                    try {
                        const response = await fetch('/api/admin/branding', {
                            method: 'PUT', headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                app_name: this.settings.app_name.trim(), app_color: this.settings.app_color,
                                logo_data_url: this.logoDataUrl, dark_logo_data_url: this.darkLogoDataUrl, favicon_data_url: this.faviconDataUrl,
                                reset_logo: this.resetLogo, reset_dark_logo: this.resetDarkLogo, reset_favicon: this.resetFavicon,
                                large_image_uploads: this.settings.large_image_uploads
                            })
                        });
                        if (!response.ok) {
                            const problem = await response.json().catch(() => ({}));
                            throw new Error(problem.detail || response.statusText);
                        }
                        window.location.reload();
                    } catch (error) {
                        notify('Could not save branding: ' + error.message, 'error');
                        this.saving = false;
                    }
                }
            };
        }

        function domainSettingsModal() {
            return {
                show: false, domain: null, allowOverrides: true, injectOnReplies: false, trimWhitespace: true, stripDeviceSignatures: false, signatureRequired: false, modalTab: 'settings', userOverrides: [], newOverrideEmail: '', editingUserEmail: '', editingUserDisabled: false,
                selectedOverrideIds: [], overrideQuery: '', overridePage: 1, overridesLoading: false, overridesError: '', deletingOverrides: false,
                providers: [], identityProviderId: '', authenticationProviderId: '', providerLoading: false, providerError: '', providerRequestId: 0, saving: false,
                fallbackValues: {},
                users: [], userQuery: '', userSource: 'all', userPage: 1, userTotal: 0,
                userLoading: false, userError: '', userWarning: '', userRequestId: 0,
                profileProviders() { return this.providers.filter(eligibleProfileProvider); },
                loginProviders() { return this.providers.filter(eligibleLoginProvider); },
                providerLabel(providerId, kind) { return domainProviderLabel(this.providers, providerId, kind); },
                selectedProfileUnavailable() {
                    return !!this.identityProviderId && !this.profileProviders().some(item => item.id === this.identityProviderId);
                },
                selectedLoginUnavailable() {
                    return !!this.authenticationProviderId && !this.loginProviders().some(item => item.id === this.authenticationProviderId);
                },
                async fetchProviders() {
                    const requestId = ++this.providerRequestId;
                    this.providerLoading = true;
                    this.providerError = '';
                    try {
                        const response = await fetch('/api/admin/identity-providers');
                        if (!response.ok) throw new Error('HTTP ' + response.status);
                        const providers = await response.json();
                        if (requestId === this.providerRequestId) this.providers = providers;
                    } catch (error) {
                        if (requestId === this.providerRequestId) {
                            this.providerError = 'Could not load available providers. Close and reopen Domain Management to retry.';
                            notify(this.providerError, 'error');
                        }
                    } finally {
                        if (requestId === this.providerRequestId) this.providerLoading = false;
                    }
                },
                async open(domainData) {
                    this.show = true;
                    this.domain = domainData;
                    this.allowOverrides = domainData.allow_overrides;
                    this.injectOnReplies = domainData.inject_on_replies;
                    this.trimWhitespace = domainData.trim_whitespace;
                    this.stripDeviceSignatures = domainData.strip_device_signatures;
                    this.signatureRequired = !!domainData.signature_required;
                    this.identityProviderId = domainData.identity_provider_id || '';
                    this.authenticationProviderId = domainData.authentication_provider_id || '';
                    this.fallbackValues = {
                        first_name: '', last_name: '', title: '', phone: '',
                        company: '', department: '', location: '', mobile: '', website: '',
                        ...(domainData.fallback_values || {})
                    };
                    this.providers = [];
                    this.saving = false;
                    this.modalTab = 'settings';
                    this.editingUserEmail = '';
                    this.selectedOverrideIds = [];
                    this.overrideQuery = '';
                    this.overridePage = 1;
                    await this.$nextTick();
                    await this.fetchProviders();
                },
                async openUsers() {
                    this.modalTab = 'users';
                    this.userPage = 1;
                    await Promise.all([this.fetchOverrides(), this.fetchUsers()]);
                },
                async fetchUsers() {
                    if (!this.domain) return;
                    const requestId = ++this.userRequestId;
                    this.userLoading = true;
                    this.userError = "";
                    try {
                        const params = new URLSearchParams({
                            q: this.userQuery, source: this.userSource,
                            page: String(this.userPage), page_size: "20"
                        });
                        const response = await fetch("/api/admin/domains/" + this.domain.id + "/users?" + params);
                        const data = await response.json().catch(() => ({}));
                        if (!response.ok) throw new Error(data.detail || "User directory request failed");
                        if (requestId !== this.userRequestId) return;
                        this.users = data.items || [];
                        this.userTotal = data.total || 0;
                        this.userWarning = data.warning || "";
                    } catch (error) {
                        if (requestId !== this.userRequestId) return;
                        this.users = [];
                        this.userTotal = 0;
                        this.userError = "Could not load domain users: " + (error instanceof Error ? error.message : "Unknown error");
                    } finally {
                        if (requestId === this.userRequestId) this.userLoading = false;
                    }
                },
                fetchUsersFirstPage() { this.userPage = 1; this.fetchUsers(); },
                previousUsersPage() { if (this.userPage > 1) { this.userPage--; this.fetchUsers(); } },
                nextUsersPage() { if (this.userPage * 20 < this.userTotal) { this.userPage++; this.fetchUsers(); } },

                async saveSettings() {
                    if (!this.domain || this.saving || this.providerLoading || this.providerError) return;
                    const profileChanged = this.identityProviderId !== (this.domain.identity_provider_id || '');
                    const loginChanged = this.authenticationProviderId !== (this.domain.authentication_provider_id || '');
                    if (profileChanged && this.selectedProfileUnavailable()) {
                        notify('Select an available identity provider or choose no provider.', 'error');
                        return;
                    }
                    if (loginChanged && this.selectedLoginUnavailable()) {
                        notify('Select an available login provider or choose local sign-in.', 'error');
                        return;
                    }
                    // Omit unchanged assignments. This preserves legacy, removed or
                    // disabled provider references while editing unrelated settings.
                    const payload = {
                        is_active: this.domain.is_active,
                        allow_overrides: this.allowOverrides,
                        inject_on_replies: this.injectOnReplies,
                        trim_whitespace: this.trimWhitespace,
                        strip_device_signatures: this.stripDeviceSignatures,
                        signature_required: this.signatureRequired,
                        fallback_values: { ...this.fallbackValues }
                    };
                    if (profileChanged) payload.identity_provider_id = this.identityProviderId || null;
                    if (loginChanged) payload.authentication_provider_id = this.authenticationProviderId || null;
                    const requirementChanged = this.signatureRequired !== !!this.domain.signature_required;
                    const becomingRequired = requirementChanged && this.signatureRequired;
                    this.saving = true;
                    try {
                        const response = await fetch('/domains/' + this.domain.id, {
                            method: 'PUT', headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify(payload)
                        });
                        if (!response.ok) {
                            const error = await response.json().catch(() => ({}));
                            throw new Error(typeof error.detail === 'string' ? error.detail : 'HTTP ' + response.status);
                        }
                        this.show = false;
                        if (becomingRequired) {
                            notify('WARNING: Signature required is saved, but NOT yet enforced on Mailcow. Synchronize and acknowledge the policy version on every host.', 'error');
                        } else if (requirementChanged) {
                            notify('Domain saved. Offline-policy changes are pending until mailserver synchronization is acknowledged.');
                        } else {
                            notify('Domain settings saved.');
                        }
                        window.dispatchEvent(new CustomEvent('domain-updated'));
                    } catch (error) {
                        notify('Could not save domain settings: ' + error.message, 'error');
                    } finally {
                        this.saving = false;
                    }
                },
                refreshDomainUsers() { this.fetchOverrides(); this.fetchUsers(); },
                filteredOverrides() {
                    const q=this.overrideQuery.trim().toLowerCase();
                    return q ? this.userOverrides.filter(item=>(item.user_email || '').toLowerCase().includes(q))
                        : this.userOverrides;
                },
                displayedOverrides() {
                    return this.filteredOverrides().slice((this.overridePage - 1) * 20, this.overridePage * 20);
                },
                overridePageCount() { return Math.max(1, Math.ceil(this.filteredOverrides().length / 20)); },
                selectedOverrideCount() { return this.selectedOverrideIds.length; },
                allOverridesSelected() {
                    const selected=new Set(this.selectedOverrideIds);
                    return this.userOverrides.length > 0 && selected.size === this.userOverrides.length &&
                        this.userOverrides.every(item=>selected.has(item.id));
                },
                toggleAllOverrides(checked) {
                    // Select ALL domain overrides across every page and search,
                    // not merely the 20 visible rows.
                    this.selectedOverrideIds=checked ? this.userOverrides.map(item=>item.id) : [];
                },
                toggleOverrideSelected(id, checked) {
                    if(!this.userOverrides.some(item=>item.id===id)) return;
                    this.selectedOverrideIds=checked
                        ? [...new Set([...this.selectedOverrideIds,id])]
                        : this.selectedOverrideIds.filter(value=>value!==id);
                },
                previousOverridesPage() { if(this.overridePage>1) this.overridePage--; },
                nextOverridesPage() { if(this.overridePage<this.overridePageCount()) this.overridePage++; },
                async fetchOverrides() {
                    if(!this.domain) return;
                    const domainName=this.domain.domain_name;
                    this.overridesLoading=true;
                    this.overridesError='';
                    try {
                        const res=await fetch('/api/admin/overrides/'+encodeURIComponent(domainName),{cache:'no-store'});
                        if(!res.ok) throw new Error('HTTP '+res.status);
                        const data=await res.json();
                        if(!this.domain || this.domain.domain_name!==domainName) return;
                        this.userOverrides=data;
                        const validIds=new Set(data.map(item=>item.id));
                        this.selectedOverrideIds=this.selectedOverrideIds.filter(id=>validIds.has(id));
                        this.overridePage=Math.min(this.overridePage,this.overridePageCount());
                    } catch (_error) {
                        this.overridesError='Could not load user overrides. Retry before deleting.';
                        notify(this.overridesError,'error');
                    } finally { if(this.domain?.domain_name===domainName) this.overridesLoading=false; }
                },
                async deleteSingleOverride(id) { return this.removeOverrides([id]); },
                async deleteSelectedOverrides() { return this.removeOverrides([...this.selectedOverrideIds]); },
                async removeOverrides(ids) {
                    if(!this.domain || this.deletingOverrides || this.overridesLoading || this.overridesError) return;
                    const current=new Set(this.userOverrides.map(item=>item.id));
                    const selected=[...new Set(ids)].filter(id=>current.has(id)).sort((a,b)=>a-b);
                    if(!selected.length) return;
                    const domainName=this.domain.domain_name;
                    if(!await oswAskConfirmation({
                        title: 'Remove '+selected.length+' user override(s)?',
                        message: 'Remove exactly '+selected.length+' selected override(s) in '+domainName+
                            '? Only the personal overrides will be deleted. User accounts and directory identities are preserved.'
                    })) return;
                    if(!this.domain || this.domain.domain_name!==domainName) return;
                    this.deletingOverrides=true;
                    const deleted=[], missing=[], outOfScope=[];
                    let failedCount=0;
                    try {
                        // Each server request is bounded, but Select all still covers
                        // every domain override even when there are >5,000 records.
                        // A single confirmation covers the immutable snapshot.
                        for(let offset=0;offset<selected.length;offset+=5000) {
                            const batch=selected.slice(offset,offset+5000);
                            try {
                                const res=await fetch('/api/admin/overrides/bulk-delete',{
                                    method:'POST',headers:{'Content-Type':'application/json'},
                                    body:JSON.stringify({domain_name:domainName,ids:batch})
                                });
                                if(!res.ok) throw new Error('HTTP '+res.status);
                                const outcome=await res.json();
                                const done=Array.isArray(outcome.deleted_ids)?outcome.deleted_ids:[];
                                const absent=Array.isArray(outcome.not_found_ids)?outcome.not_found_ids:[];
                                const outside=Array.isArray(outcome.out_of_scope_ids)?outcome.out_of_scope_ids:[];
                                // Never trust a response as evidence of deletion for
                                // IDs absent from this explicit confirmed batch.
                                const allowed=new Set(batch);
                                deleted.push(...done.filter(id=>allowed.has(id)));
                                missing.push(...absent.filter(id=>allowed.has(id)));
                                outOfScope.push(...outside.filter(id=>allowed.has(id)));
                                const accounted=new Set([...done,...absent,...outside]);
                                failedCount+=batch.filter(id=>!accounted.has(id)).length;
                            } catch (_error) {
                                // Stop after an unknown result so we never retry a
                                // possibly-completed transaction without refreshing.
                                failedCount+=selected.length-offset;
                                break;
                            }
                        }
                        const handled=new Set([...deleted,...missing]);
                        this.selectedOverrideIds=this.selectedOverrideIds.filter(id=>!handled.has(id));
                        if(deleted.length) {
                            notify(deleted.length+' user override(s) removed. Normal signature rules apply.');
                            const deletedSet=new Set(deleted);
                            const removedEmails=new Set(this.userOverrides.filter(item=>deletedSet.has(item.id))
                                .map(item=>item.user_email));
                            if(removedEmails.has(this.editingUserEmail)) this.editingUserEmail='';
                        }
                        if(missing.length || outOfScope.length || failedCount)
                            notify('Not removed: '+missing.length+' missing, '+outOfScope.length+
                                ' outside this domain, '+failedCount+' not verified. IDs: '+
                                [...missing,...outOfScope].join(', '),'error');
                    } finally {
                        this.deletingOverrides=false;
                        if(this.domain?.domain_name===domainName)
                            await Promise.all([this.fetchOverrides(),this.fetchUsers()]);
                    }
                },
                async loadAdminEditor(email, directHtml = null, isDisabled = false) {
                    if(!email || !email.includes('@')) { notify("Please enter a valid email address.", "error"); return; }
                    const request = this.adminEditorLoadToken = (this.adminEditorLoadToken || 0) + 1;
                    this.adminEditorLoading = true;
                    this.editingUserEmail = email; 
                    
                    if (directHtml !== null) { 
                        document.getElementById('admin-raw-html-editor').value = directHtml;
                        if (adminRichEditor) adminRichEditor.setData(directHtml); 
                        this.editingUserDisabled = isDisabled;
                    } else {
                        const existingUser = this.userOverrides.find(u => u.user_email === email);
                        let content = existingUser ? existingUser.html_content : '';
                        if (!existingUser) {
                            try {
                                const res = await fetch('/api/admin/users/' +
                                    encodeURIComponent(email) + '/effective-signature', { cache: 'no-store' });
                                if (!res.ok) throw new Error('HTTP ' + res.status);
                                content = (await res.json()).html_content || '';
                            } catch (error) {
                                notify('Could not load active rule for this user: ' + error.message, 'error');
                            }
                        }
                        // A previous user's response must not overwrite a newer draft.
                        if (request !== this.adminEditorLoadToken || this.editingUserEmail !== email) return;
                        document.getElementById('admin-raw-html-editor').value = content;
                        if (adminRichEditor) adminRichEditor.setData(content);
                        this.editingUserDisabled = existingUser ? existingUser.is_disabled : false;
                    }
                    if (request !== this.adminEditorLoadToken || this.editingUserEmail !== email) return;
                    await this.$nextTick();
                    adminRichEditor = await mountRichEditor('admin-rich-editor', 'admin-raw-html-editor', {
                        imageUpload: true,
                        uploadUrl: "/api/admin/signature-assets",
                        csrfToken: opensigweaveCsrfToken,
                        onImportImageFromUrl: () => window.dispatchEvent(new CustomEvent("osw-open-override-image-import", { detail: { target: "admin" } }))
                    });
                    if (request !== this.adminEditorLoadToken || this.editingUserEmail !== email) return;
                    if (adminRichEditor) adminRichEditor.setData(document.getElementById('admin-raw-html-editor').value);
                    this.adminEditorLoading = false;
                    checkAllLocks();
                },
                async saveAdminOverride() {
                    if (this.adminEditorLoading) {
                        notify('Wait until the user signature editor has finished loading.', 'error');
                        return;
                    }
                    const finalHtml = document.getElementById('admin-raw-html-editor').value;
                    const res = await fetch('/api/admin/overrides', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ user_email: this.editingUserEmail, html_content: finalHtml, is_disabled: this.editingUserDisabled }) });
                    if(res.ok) { notify(`User override saved for ${this.editingUserEmail}`); document.getElementById('admin-raw-html-editor').dispatchEvent(new CustomEvent('osw-dialog-saved', { bubbles: true })); this.editingUserEmail = ''; this.fetchOverrides(); this.fetchUsers(); }
                }
            }
        }

        window.addEventListener('submit-new-domain', async (e) => {
            const res = await fetch('/domains/', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain_name: e.detail, is_active: true }) });
            if (res.ok) { notify("Domain added."); window.dispatchEvent(new CustomEvent('domain-updated')); } else notify("Could not add domain.", "error");
        });
        window.addEventListener('confirm-action', async (e) => {
            const { domain, action, targetId } = e.detail;
            if (action === 'toggle') {
                const res = await fetch(`/domains/${domain.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ is_active: !domain.is_active, allow_overrides: domain.allow_overrides, inject_on_replies: domain.inject_on_replies, trim_whitespace: domain.trim_whitespace, strip_device_signatures: domain.strip_device_signatures }) });
                if (res.ok) { notify("Status updated."); window.dispatchEvent(new CustomEvent('domain-updated')); window.location.reload(); }
            } else if (action === 'delete') {
                const res = await fetch(`/domains/${domain.id}`, { method: 'DELETE' });
                if (res.ok) { notify("Domain deleted."); window.dispatchEvent(new CustomEvent('domain-updated')); window.location.reload(); }
            } else if (action === 'clear-user') {
                const res = await fetch('/api/my-signature', { method: 'DELETE' });
                if(res.ok) {
                    try {
                        await reloadPersonalEffective();
                        notify("Override cleared. The active rule is now shown.");
                    } catch (error) { notify(error.message, "error"); }
                } else { notify("Failed to clear signature.", "error"); }
            } else if (action === 'clear-admin') {
                const res = await fetch(`/api/admin/overrides/${targetId}`, { method: 'DELETE' });
                if(res.ok) { notify("User override deleted."); window.dispatchEvent(new CustomEvent('refresh-admin-overrides')); }
            }
        });


function toastManager() {
    return {
        toasts: [],
        add(event) {
            const detail = event.detail || {};
            this.toasts.push({ id: Date.now(), msg: detail.msg, type: detail.type || 'success' });
            window.setTimeout(() => this.toasts.shift(), 2900);
        }
    };
}

function sanitizerModal() {
    return {
        show: false,
        rawInput: '',
        targetEditor: '',
        open(event) {
            this.show = true;
            this.targetEditor = event.detail;
            this.rawInput = '';
            window.setTimeout(() => this.$refs.sanitizerInput.focus(), 100);
        },
        apply() {
            window.dispatchEvent(new CustomEvent('sanitize-html', {
                detail: { html: this.rawInput, target: this.targetEditor }
            }));
            this.show = false;
        }
    };
}

// One authoritative CSS file serves the editor and the sandboxed iframe.
// The iframe has an opaque origin: loading the stylesheet from inside it
// would violate our CORP same-origin policy. Fetch it on the parent origin,
// then embed only that trusted static CSS into srcdoc. Never disable sandbox
// or relax Content-Security-Policy / Cross-Origin-Resource-Policy headers.
let signatureCanvasStylesPromise = null;
function signatureCanvasStyles() {
    if (!signatureCanvasStylesPromise) {
        signatureCanvasStylesPromise = fetch(
            "/static/css/email-canvas.css?v=fluid-zoom-20261129",
            { credentials: "same-origin", cache: "force-cache" }
        ).then(response => {
            if (!response.ok) throw new Error("Email canvas stylesheet unavailable");
            return response.text();
        }).catch(error => {
            signatureCanvasStylesPromise = null;
            throw error;
        });
    }
    return signatureCanvasStylesPromise;
}
// The stored HTML and SMTP output never include these screen-only styles.
async function setSignaturePreviewHtml(frame, html, isCurrent) {
    const styles = await signatureCanvasStyles();
    if (!isCurrent()) return;
    // The sandboxed srcdoc has no same-origin access to the parent document.
    // Pass only a validated numeric ratio; never add scripts or widen sandbox.
    const factor = window.OpenSigWeaveEmailZoom?.factor() || 1;
    const prefix = '<!doctype html><html><head><meta charset="utf-8">'
        + '<meta name="viewport" content="width=device-width, initial-scale=1">'
        + '<meta name="color-scheme" content="light">'
        + '<style>' + styles + '</style>'
        + '</head><body class="osw-email-canvas" style="--osw-email-content-zoom:'
        + factor + '">';
    frame.srcdoc = prefix + String(html || "") + '</body></html>';
}

function previewModal() {
    return {
        show: false,
        requestToken: 0,
        lastHtml: null,
        refreshZoom() {
            if (!this.show || this.lastHtml === null) return;
            const token = this.requestToken;
            const frame = document.getElementById('signature-preview-frame');
            if (!frame) return;
            void setSignaturePreviewHtml(frame, this.lastHtml,
                () => token === this.requestToken && this.show)
                .catch(error => notify("Could not update signature preview size: " + error.message, "error"));
        },
        async open(event) {
            this.show = true;
            this.lastHtml = null;
            const token = ++this.requestToken;
            const detail = event.detail || {};
            const frame = document.getElementById('signature-preview-frame');
            if (!frame) return;
            if (detail.rendered === true) {
                try {
                    this.lastHtml = String(detail.html || "");
                    await setSignaturePreviewHtml(frame, this.lastHtml,
                        () => token === this.requestToken && this.show);
                } catch (error) {
                    notify("Could not render signature preview: " + error.message, "error");
                }
                return;
            }
            // Render with the backend's identity, fallback and group logic.
            // Never interpolate user-controlled HTML with regex in the browser.
            frame.srcdoc = "";
            try {
                const isAdminPreview = Boolean(detail.previewEmail);
                const endpoint = isAdminPreview
                    ? "/api/admin/signature-preview" : "/api/my-signature/preview";
                const body = isAdminPreview
                    ? { user_email: detail.previewEmail, html_content: detail.html || "" }
                    : { html_content: detail.html || "" };
                const response = await fetch(endpoint, {
                    method: "POST", credentials: "same-origin", cache: "no-store",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(body)
                });
                if (!response.ok) throw new Error("HTTP " + response.status);
                const data = await response.json();
                if (token !== this.requestToken || !this.show) return;
                this.lastHtml = String(data.html || "");
                await setSignaturePreviewHtml(frame, this.lastHtml,
                    () => token === this.requestToken && this.show);
            } catch (error) {
                notify("Could not render signature preview: " + error.message, "error");
            }
        }
    };
}

function addDomainModal() {
    return {
        show: false,
        domainName: '',
        open() {
            this.show = true;
            this.domainName = '';
            window.setTimeout(() => this.$refs.domainInput.focus(), 100);
        },
        submit() {
            window.dispatchEvent(new CustomEvent('submit-new-domain', { detail: this.domainName }));
            this.show = false;
        }
    };
}

function confirmModal() {
    return {
        show: false, pendingResolver: null,
        close() {
            this.show = false;
            const resolve = this.pendingResolver;
            this.pendingResolver = null;
            if (resolve) resolve(false);
        },
        domain: null,
        action: '',
        title: '',
        message: '',
        targetId: null,
        open(event) {
            const detail = event.detail || {};
            this.show = true;
            this.action = detail.action;
            this.domain = detail.domain || null;
            this.targetId = detail.targetId || null;
            if (this.action === 'resolve') {
                this.title = String(detail.title || 'Please confirm');
                this.message = String(detail.message || '');
                this.pendingResolver = typeof detail.resolve === 'function' ? detail.resolve : null;
                return;
            }
            if (this.action === 'toggle') {
                this.title = (this.domain.is_active ? 'Disable' : 'Enable') + ' Domain?';
                this.message = 'Are you sure you want to ' + (this.domain.is_active ? 'disable' : 'enable') + ' ' + this.domain.domain_name + '?';
            } else if (this.action === 'delete') {
                this.title = 'Delete Domain?';
                this.message = 'CRITICAL WARNING: Delete ' + this.domain.domain_name + ' permanently?';
            } else if (this.action === 'clear-user') {
                this.title = 'Clear Custom Signature?';
                this.message = "Are you sure you want to clear your custom signature? Your emails will revert to the domain's default template.";
            } else if (this.action === 'clear-admin') {
                this.title = 'Clear User Override?';
                this.message = "Are you sure you want to permanently delete this user's custom signature?";
            }
        },
        confirm() {
            if (this.action === 'resolve') {
                const resolve = this.pendingResolver;
                this.pendingResolver = null;
                this.show = false;
                if (resolve) resolve(true);
                return;
            }
            window.dispatchEvent(new CustomEvent('confirm-action', {
                detail: { domain: this.domain, action: this.action, targetId: this.targetId }
            }));
            this.show = false;
        }
    };
}

function adminExportManager() {
    return {
        selected: document.body.dataset.canImportPrivileged === "true"
            ? ["signatures", "domains", "rules", "groups", "identity_providers",
               "oidc_role_mappings", "idp_provisioning_groups"]
            : ["signatures", "rules", "groups"],
        busy: false,
        error: "",
        async download() {
            if (this.busy || this.selected.length === 0) return;
            this.busy = true;
            this.error = "";
            try {
                const query = new URLSearchParams({ components: this.selected.join(",") });
                const response = await fetch("/api/admin/exports?" + query.toString(), {
                    headers: { "Accept": "application/zip" },
                    credentials: "same-origin"
                });
                if (!response.ok) {
                    const problem = await response.json().catch(() => ({}));
                    throw new Error(problem.detail || "Export could not be generated.");
                }
                const blob = await response.blob();
                const objectUrl = URL.createObjectURL(blob);
                const link = document.createElement("a");
                link.href = objectUrl;
                link.download = "opensigweave-component-export.zip";
                link.hidden = true;
                document.body.appendChild(link);
                link.click();
                link.remove();
                URL.revokeObjectURL(objectUrl);
            } catch (error) {
                this.error = error instanceof Error ? error.message : "Export failed.";
            } finally {
                this.busy = false;
            }
        }
    };
}

function adminImportManager() {
    return {
        file: null,
        fileName: "",
        fileSize: "",
        busy: false,
        error: "",
        hasPreview: false,
        preview: { can_apply: false, components: [], additions: {}, reusable: {}, conflicts: [], excluded: [] },
        importComplete: false,
        resultComponents: "",
        openFilePicker() {
            if (!this.busy) document.getElementById("admin-import-file")?.click();
        },
        componentLabels: {
            signatures: "Signatures",
            domains: "Domains",
            groups: "Signature groups",
            rules: "Rules",
            identity_providers: "Identity providers",
            oidc_role_mappings: "Web role group mappings",
            idp_provisioning_groups: "Mail provisioning groups"
        },
        selectFile(event) {
            this.file = event.target.files && event.target.files[0] ? event.target.files[0] : null;
            this.fileName = this.file ? this.file.name : "";
            this.fileSize = this.file ? (this.file.size / 1024 / 1024).toFixed(2) : "";
            this.hasPreview = false;
            this.preview = { can_apply: false, components: [], additions: {}, reusable: {}, conflicts: [], excluded: [] };
            this.importComplete = false;
            this.resultComponents = "";
            this.error = "";
        },
        async submit(path) {
            if (!this.file) throw new Error("Select an OpenSigWeave ZIP export first.");
            if (this.file.size > 20 * 1024 * 1024) throw new Error("The archive exceeds the 20 MiB limit.");
            const response = await fetch(path, {
                method: "POST",
                headers: { "Content-Type": "application/zip", "Accept": "application/json" },
                credentials: "same-origin",
                body: await this.file.arrayBuffer()
            });
            const result = await response.json().catch(() => ({}));
            if (!response.ok) throw new Error(result.detail || "Import request failed.");
            return result;
        },
        async previewImport() {
            if (this.busy || !this.file) return;
            this.busy = true;
            this.error = "";
            this.importComplete = false;
            try {
                this.preview = await this.submit("/api/admin/imports/preview");
                this.hasPreview = true;
            } catch (error) {
                this.hasPreview = false;
                this.error = error instanceof Error ? error.message : "Import preview failed.";
            } finally {
                this.busy = false;
            }
        },
        async applyImport() {
            if (this.busy || !this.file || !this.hasPreview || !this.preview.can_apply) return;
            if (!await oswAskConfirmation({ title: 'Import configuration?', message: 'Import the reviewed configuration now? Existing records will never be overwritten.' })) return;
            this.busy = true;
            this.error = "";
            try {
                const result = await this.submit("/api/admin/imports/apply");
                this.resultComponents = result.components.join(", ");
                this.importComplete = true;
                this.hasPreview = false;
                this.file = null;
                this.fileName = "";
                this.fileSize = "";
                const input = document.getElementById("admin-import-file");
                if (input) input.value = "";
                notify("Configuration import completed.", "success");
            } catch (error) {
                this.error = error instanceof Error ? error.message : "Import failed.";
            } finally {
                this.busy = false;
            }
        }
    };
}


function backupManager() {
    const endpoint = "/api/admin/backups";
    return {
        busy: false, loading: false, error: "", message: "",
        locations: [], locationModal: false, locationSaving: false, locationTesting: "",
        locationEditingId: null, locationTestResult: "",
        locationForm: { name: "", type: "local", enabled: true, server: "", share: "",
                        directory: "", username: "", password: "", domain: "" },
        locationDescription(item) {
            if (item.type === "local") return item.local_path;
            const path = item.directory ? "\\" + item.directory.replaceAll("/", "\\") : "";
            return "\\\\" + item.server + "\\" + item.share + path;
        },
        renderDestination(element, item) {
            // Text nodes keep the source path and clipboard value unchanged.
            // <wbr> only introduces a visual break opportunity after a separator.
            const path = this.locationDescription(item) || "—";
            if (element.textContent === path) return;
            const fragment = document.createDocumentFragment();
            for (const part of path.match(/[^\\/]*[\\/]|[^\\/]+$/g) || []) {
                fragment.appendChild(document.createTextNode(part));
                if (/[\\/]$/.test(part)) fragment.appendChild(document.createElement("wbr"));
            }
            element.replaceChildren(fragment);
        },
        async fetchLocations() {
            try {
                const response = await fetch(endpoint + "/locations", { credentials: "same-origin", cache: "no-store" });
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(data.detail || "Could not load backup locations.");
                this.locations = data;
            } catch (error) {
                this.error = error.message || "Could not load backup locations.";
            }
        },
        openLocation(item = null) {
            this.locationEditingId = item ? item.id : null;
            this.locationForm = item
                ? { name: item.name, type: item.type, enabled: item.enabled,
                    server: item.server || "", share: item.share || "",
                    directory: item.directory || "", username: item.username || "",
                    password: "", domain: item.domain || "" }
                : { name: "", type: "local", enabled: true, server: "",
                    share: "", directory: "", username: "", password: "", domain: "" };
            this.locationTestResult = "";
            this.locationModal = true;
        },
        closeLocation() {
            if (this.locationSaving) return;
            this.locationModal = false;
            this.locationForm.password = "";
        },
        async saveLocation() {
            if (this.locationSaving) return;
            this.locationSaving = true;
            this.error = "";
            try {
                const path = this.locationEditingId ? "/locations/" + encodeURIComponent(this.locationEditingId) : "/locations";
                const response = await fetch(endpoint + path, {
                    method: this.locationEditingId ? "PUT" : "POST",
                    credentials: "same-origin",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(this.locationForm)
                });
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Could not save backup location.");
                this.locationModal = false;
                this.locationForm.password = "";
                await this.fetchLocations();
                notify("Backup location saved.");
            } catch (error) {
                this.error = error.message || "Could not save backup location.";
            } finally {
                this.locationSaving = false;
            }
        },
        async toggleLocation(item) {
            const response = await fetch(endpoint + "/locations/" + encodeURIComponent(item.id), {
                method: "PUT", credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ name: item.name, type: item.type, enabled: !item.enabled,
                    server: item.server, share: item.share, directory: item.directory,
                    username: item.username, domain: item.domain, password: "" })
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) { this.error = typeof data.detail === "string" ? data.detail : "Could not update status."; return; }
            await this.fetchLocations();
        },
        async deleteLocation(item) {
            if (!await oswAskConfirmation({
                title: "Delete backup location?",
                message: "Delete " + item.name + " from the location registry? Existing backup files will not be removed."
            })) return;
            const response = await fetch(endpoint + "/locations/" + encodeURIComponent(item.id), {
                method: "DELETE", credentials: "same-origin"
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) { this.error = typeof data.detail === "string" ? data.detail : "Could not delete backup location."; return; }
            await this.fetchLocations();
            notify("Backup location deleted.");
        },
        async testLocation(item) {
            if (this.locationTesting) return;
            this.locationTesting = item.id;
            this.locationTestResult = "";
            try {
                const response = await fetch(endpoint + "/locations/" + encodeURIComponent(item.id) + "/test", {
                    method: "POST", credentials: "same-origin"
                });
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Connection test failed");
                this.locationTestResult = item.name + ": " + data.detail;
                notify("Backup location connection test succeeded.");
            } catch (error) {
                this.locationTestResult = item.name + ": " + (error.message || "Connection test failed");
                notify(this.locationTestResult, "error");
            } finally {
                this.locationTesting = "";
            }
        },


        rules: [], history: [], ruleModal: false, ruleEditingId: null, ruleSaving: false,
        ruleFilter: "", historyStatus: "", historyRule: "", historyOrder: "newest", historyDetail: null,
        historyPage: 1, historyPageSize: 7, historyTotal: 0, historyRequestId: 0,
        ruleForm: { name: "", description: "", enabled: true, location_id: "", content: "full",
            schedule_kind: "daily", hour: 2, minute: 0, weekday: 0, monthday: 1,
            interval_minutes: 1440, timezone: "UTC", retention_count: 14, retention_days: null },
        init() { portalTabData.register("backups", this, "fetchAll"); },
        get hasEnabledLocations() {
            return this.locations.some(item => item.enabled);
        },
        get canDownloadHistory() {
            return !!this.historyDetail && this.historyDetail.status === "success" && !!this.historyDetail.is_retained;
        },
        get hasHistoryError() {
            return !!this.historyDetail && !!this.historyDetail.error_detail;
        },
        get historyDownloadUrl() {
            return this.canDownloadHistory ? endpoint + "/history/" + encodeURIComponent(this.historyDetail.id) + "/download" : "#";
        },
        detailValue(key) {
            const value = this.historyDetail && this.historyDetail[key];
            return value === undefined || value === null || value === "" ? "—" : value;
        },
        detailDate(key) {
            const value = this.historyDetail && this.historyDetail[key];
            return value ? this.formatDate(value) : "—";
        },
        detailDuration() {
            const seconds = this.historyDetail?.duration_seconds;
            return typeof seconds === "number" && Number.isFinite(seconds) && seconds >= 0
                ? seconds + " s" : "—";
        },
        detailVerification() {
            const level = this.historyDetail?.verification_level;
            if (level === "encrypted-archive-verified")
                return "Encrypted archive verified (restore not proven)";
            if (level === "not-verified") return "Not verified";
            return "Unknown";
        },
        detailRestoreProof() {
            const tested = this.historyDetail?.full_restore_tested;
            return tested === true ? "Tested" : tested === false ? "Not tested" : "Unknown";
        },
        detailSize() {
            return this.formatSize(this.historyDetail && this.historyDetail.size_bytes);
        },
        detailRetained() {
            return this.historyDetail && this.historyDetail.is_retained ? "Yes" : "No";
        },
        get filteredRules() {
            const text = this.ruleFilter.trim().toLowerCase();
            return this.rules.filter(item => !text || (item.name + " " + item.location_name).toLowerCase().includes(text));
        },
        ruleRetentionText(item) {
            const limits = [];
            if (item.retention_count !== null && item.retention_count !== undefined) {
                limits.push("Keep " + item.retention_count);
            }
            if (item.retention_days !== null && item.retention_days !== undefined) {
                limits.push("Max " + item.retention_days + " days");
            }
            return limits.join(" · ") || "—";
        },
        get filteredHistory() {
            // Filters and ordering are applied by the server before pagination.
            return this.history;
        },
        get historyPageCount() {
            return Math.max(1, Math.ceil(this.historyTotal / this.historyPageSize));
        },
        refreshHistoryFirstPage() {
            this.historyPage = 1;
            return this.fetchHistory();
        },
        previousHistoryPage() {
            if (this.historyPage > 1) {
                this.historyPage--;
                return this.fetchHistory();
            }
        },
        nextHistoryPage() {
            if (this.historyPage < this.historyPageCount) {
                this.historyPage++;
                return this.fetchHistory();
            }
        },
        async fetchRules() {
            try {
                const response = await fetch(endpoint + "/rules", { credentials: "same-origin", cache: "no-store" });
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(data.detail || "Could not load backup rules.");
                this.rules = Array.isArray(data) ? data : [];
            } catch (error) {
                this.error = error.message || "Could not load backup rules.";
            }
        },
        async fetchHistory() {
            const requestId = ++this.historyRequestId;
            const params = new URLSearchParams({
                page: String(this.historyPage),
                page_size: String(this.historyPageSize),
                order: this.historyOrder
            });
            if (this.historyStatus) params.set("status", this.historyStatus);
            if (this.historyRule) params.set("rule_id", this.historyRule);
            try {
                const response = await fetch(endpoint + "/history?" + params, {
                    credentials: "same-origin", cache: "no-store"
                });
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(data.detail || "Could not load backup history.");
                if (requestId !== this.historyRequestId) return;
                if (!Array.isArray(data.items) || !Number.isSafeInteger(data.total) || data.total < 0)
                    throw new Error("Invalid backup history response.");
                this.historyTotal = data.total;
                const lastPage = this.historyPageCount;
                if (this.historyPage > lastPage) {
                    this.historyPage = lastPage;
                    return await this.fetchHistory();
                }
                this.history = data.items;
            } catch (error) {
                if (requestId === this.historyRequestId)
                    this.error = error.message || "Could not load backup history.";
            }
        },
        defaultRule() {
            return { name: "", description: "", enabled: true,
                location_id: this.locations.find(item => item.enabled)?.id || "",
                content: "full", schedule_kind: "daily", hour: 2, minute: 0, weekday: 0,
                monthday: 1, interval_minutes: 1440, timezone: "UTC",
                retention_count: 14, retention_days: null };
        },
        openRule(item = null) {
            this.error = "";
            this.ruleEditingId = item?.id || null;
            this.ruleForm = item ? { ...this.defaultRule(), ...item } : this.defaultRule();
            this.ruleModal = true;
        },
        closeRule() {
            if (!this.ruleSaving) this.ruleModal = false;
        },
        rulePayload(item) {
            return {
                name: item.name, description: item.description || "", enabled: !!item.enabled,
                location_id: item.location_id, content: item.content, schedule_kind: item.schedule_kind,
                hour: Number(item.hour), minute: Number(item.minute), weekday: Number(item.weekday),
                monthday: Number(item.monthday), interval_minutes: Number(item.interval_minutes),
                timezone: "UTC",
                retention_count: item.retention_count === null || item.retention_count === "" ? null : Number(item.retention_count),
                retention_days: item.retention_days === null || item.retention_days === "" ? null : Number(item.retention_days)
            };
        },
        async saveRule() {
            if (this.ruleSaving) return;
            this.ruleSaving = true;
            this.error = "";
            try {
                const path = this.ruleEditingId ? "/rules/" + encodeURIComponent(this.ruleEditingId) : "/rules";
                const response = await fetch(endpoint + path, {
                    method: this.ruleEditingId ? "PUT" : "POST", credentials: "same-origin",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(this.rulePayload(this.ruleForm))
                });
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(data.detail || "Could not save backup rule.");
                this.ruleModal = false;
                await this.fetchRules();
                notify("Backup rule saved.");
            } catch (error) {
                this.error = error.message || "Could not save backup rule.";
            } finally {
                this.ruleSaving = false;
            }
        },
        async toggleRule(item) {
            const response = await fetch(endpoint + "/rules/" + encodeURIComponent(item.id), {
                method: "PUT", credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(this.rulePayload({ ...item, enabled: !item.enabled }))
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) { this.error = data.detail || "Could not update backup rule."; return; }
            await this.fetchRules();
        },
        async deleteRule(item) {
            if (!await oswAskConfirmation({
                title: "Delete backup rule?",
                message: "Delete " + item.name + "? Run history and existing encrypted backups are preserved."
            })) return;
            const response = await fetch(endpoint + "/rules/" + encodeURIComponent(item.id), {
                method: "DELETE", credentials: "same-origin"
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) { this.error = data.detail || "Could not delete backup rule."; return; }
            await this.fetchRules();
            await this.fetchHistory();
            notify("Backup rule deleted.");
        },
        async runRule(item) {
            const result = await this.action("/rules/" + encodeURIComponent(item.id) + "/run");
            await this.fetchHistory();
            if (result) {
                if (result.status === "failed") {
                    this.error = result.error_detail || "Could not start backup.";
                    notify(this.error, "error");
                } else {
                    notify("Backup queued. The application may briefly disconnect during the snapshot.");
                }
            }
        },
        openHistoryDetails(item) {
            this.historyDetail = item;
        },
        // Backup status/history refreshes are driven by WebSocket invalidations.
        destroy() {},

        async fetchAll() {
            if (this.loading) return;
            this.loading = true;
            this.error = "";
            try {
                await this.fetchLocations();
                await this.fetchRules();
                await this.fetchHistory();
            } finally {
                this.loading = false;
            }
        },
        async action(path, method = "POST", body = null) {
            if (this.busy) return null;
            this.busy = true;
            this.error = "";
            this.message = "";
            try {
                const response = await fetch(endpoint + path, {
                    method, credentials: "same-origin",
                    headers: { "Content-Type": "application/json" },
                    body: body === null ? undefined : JSON.stringify(body)
                });
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(data.detail || "Backup operation failed.");
                await this.fetchAll();
                return data;
            } catch (error) {
                this.error = error instanceof Error ? error.message : "Backup operation failed.";
                return null;
            } finally {
                this.busy = false;
            }
        },
        formatSize(bytes) {
            return typeof bytes === "number" ? (bytes / 1024 / 1024).toFixed(2) + " MiB" : "—";
        },
        formatDate(value) {
            const date = new Date(value);
            return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
        }
    };
}


function systemStatusManager() {
    const labels = {
        domains: "Domains", identity_providers: "Identity providers",
        signatures: "Signatures", groups: "Groups",
        rules: "Rules", schedules: "Schedules", overrides: "User overrides"
    };
    return {
        loading: false, error: "", state: "Not checked",
        checkedAt: "—", database: "Unknown", storage: "Unknown",
        assets: "Unknown", localAdmin: "Unknown", managementApi: "Unknown",
        alertStatus: "Not configured", alertPending: 0, alertActive: 0,
        alertLastUpdate: "—", alertIncidents: [],
        engineEvidence: "Unknown", identityEvidence: "Unknown",
        backupEvidence: "Not checked", policyDesiredVersion: "Unavailable",
        policyHostState: "Unknown", policyHostAction: "",
        policyHostLastSync: "Unknown", moduleEvidence: "Unknown",
        moduleAction: "", manualProbeId: "", manualProbeCode: "",
        records: [],
        loadingAdapterSettings: false, savingAdapterSettings: false,
        adapterFieldErrors: {}, adapterSaved: false,
        adapterSettingsError: "", adapterSetupCompleted: false, adapterReconfigureOpen: false,
        mailServer: "unconfigured", failurePolicy: "enabled", monitoringEnabled: false,
        monitoringInterval: 300, controllerUrl: "", engineUrl: "",
        bootstrap: { root: "", action: "auto", adopt_unmanaged: false, switch_channel: false },
        releaseSelection: {}, nextReleaseRefresh: Infinity, savedAdapterForm: "",
        hostReport: {}, resetHostBinding: false,
        get adapterConfigurationStatus() {
            if (!this.savedAdapterForm) return this.loadingAdapterSettings ? "Loading configuration…" : "Configuration unavailable";
            if (this.adapterSettingsDirty) return "Unsaved changes";
            if (this.mailServer === "unconfigured") return "Select a mail server";
            return this.adapterSaved ? "Configuration saved successfully." : "Configuration saved";
        },
        get adapterConnection() {
            if (this.mailServer !== "mailcow_rspamd" || this.mailServerStatus === "Error") return this.mailServerStatus;
            if (this.hostReport.status === "reported") return "Host connected";
            if (this.hostReport.status === "stale") return "Host contact overdue";
            return this.lastAuthenticatedAt ? this.mailServerStatus : "Awaiting connection";
        },
        get adapterInstallation() {
            const report = this.hostReport;
            if (report.status === "stale") return "Status outdated. Check the policy timer and Engine connection.";
            if (report.status !== "reported") return report.status === "not_reported" || !report.status
                ? "Adapter has not reported its status yet." : this.hostReportStatus;
            if (report.integrity !== "verified") return "Integrity issue reported. Check the installation locally.";
            return report.installation_state === "managed" ? "Installed (host report)" : this.hostReportStatus;
        },
        get adapterUpdate() {
            if (this.adapterSettingsDirty) return "Save changes to check compatibility.";
            if (this.releaseSelection.manifest_verified) return "Engine source verified; host lifecycle migration pending.";
            if (this.releaseSelection.status === "manifest_unavailable") return "Engine build manifest unavailable.";
            if (this.releaseSelection.status === "no_compatible_release") return "No compatible signed release for this configuration.";
            if (!this.releaseSelection.signature_verified || this.releaseSelection.valid_until * 1000 <= this.statusClock)
                return "Update check pending.";
            if (this.hostReport.status !== "reported") return "Waiting for a current host report.";
            if (!this.hostReport.update_status) return "Waiting for release information.";
            if (this.hostReport.update_status === "approved_update_candidate") return "Adapter update is available. Verify compatibility on the host.";
            if (this.hostReport.update_status === "approved_version_matches") return "Reported version is up to date.";
            return this.hostReport.update_status === "unknown" ? "Waiting for release and version information." : this.hostUpdateStatus;
        },
        adapterInvalid(field) { return !!this.adapterFieldErrors[field]; },
        adapterFailure(response, data) {
            const errors = Array.isArray(data.errors) ? data.errors : [];
            this.adapterFieldErrors = Object.fromEntries(errors.map(item => [item.field, item.message]));
            if (this.adapterFieldErrors.bootstrap) this.adapterFieldErrors["bootstrap.action"] = true;
            if (errors.length) {
                this.adapterReconfigureOpen = true;
                this.$nextTick(() => {
                    const first = this.$root.querySelector('[aria-invalid="true"]');
                    if (first) {
                        const details = first.closest("details");
                        if (details) details.open = true;
                        first.focus();
                    }
                });
            }
            return typeof data.detail === "string" ? data.detail : ({
                401: "Sign in again to manage the mail server.",
                403: "Administrator access and a current security token are required.",
                413: "Settings are too large. Shorten the addresses or directory.",
                422: "Review the mail server fields and try again."
            })[response.status] || "Server unavailable. Retry shortly.";
        },
        get hostReportStatus() {
            return ({ reported: "Reported by host", stale: "Outdated report",
                host_conflict: "Conflicting installations", configuration_changed: "Configuration changed",
                invalid_evidence: "Invalid report", not_reported: "Not yet reported" })[this.hostReport.status] || "Not yet reported";
        },
        get hostUpdateStatus() {
            return ({ approved_update_candidate: "Newer approved release — local compatibility check required",
                approved_version_matches: "Installed version matches approved release",
                approved_release_older: "Approved release is older — do not downgrade",
                channel_mismatch: "Release channels differ — explicit switch required",
                publisher_mismatch: "Publisher differs — review trust rotation",
                local_review_required: "Inspect local installation before updating",
                unknown: "Not verified" })[this.hostReport.update_status] || "Not verified";
        },
        get hostPolicyComparison() {
            if (this.hostReport.status !== "reported" || !this.hostReport.policy_version ||
                    !/^[a-f0-9]{64}$/.test(this.policyDesiredVersion)) return "Unknown";
            return this.hostReport.policy_version === this.policyDesiredVersion
                ? "Reported version matches desired policy" : "Reported version differs from desired policy";
        },
        hostReportTime(value) {
            return Number.isInteger(value) && value > 0 ? new Date(value * 1000).toLocaleString() : "Unknown";
        },
        get hostContactDisplay() { return this.hostReportTime(this.hostReport.last_contact_at); },
        get hostSyncDisplay() { return this.hostReportTime(this.hostReport.last_successful_sync_at); },
        get hostObservedDisplay() { return this.hostReportTime(this.hostReport.reported_at); },
        get hostCandidateStatus() {
            const status = this.hostReport.candidate_check_status;
            if (status === "verified") return this.hostReport.candidate_scope === "latest"
                ? "Newest release checked locally" : "Exact release checked locally";
            return ({ failed: "Local release check failed", stale: "Outdated check",
                not_checked: "Not checked" })[status] || "Not checked";
        },
        get hostCandidateAvailability() {
            if (this.hostReport.candidate_check_status !== "verified") return "Unknown";
            if (this.hostReport.candidate_update_available === true)
                return "Newer signed candidate — local preflight required";
            if (this.hostReport.candidate_update_available === false)
                return "Checked candidate is not newer";
            return "Installed version unknown";
        },
        get hostCompatibilityDisplay() {
            return this.hostReport.compatibility === "host_reported_candidate_compatible"
                ? "Approved candidate checked compatible by host (self-report)"
                : "Recheck on host before update";
        },
        get hostCandidateCheckedDisplay() { return this.hostReportTime(this.hostReport.candidate_checked_at); },
        get hostCheckCommand() {
            // Fixed local command; no remote execution or secret interpolation.
            return this.hostReport.status === "reported" && this.hostReport.integrity === "verified"
                && this.hostReport.installed_adapter_version
                ? "sudo /usr/local/bin/osw-adapter check --report-status --json" : "";
        },
        async copyHostCheck() {
            if (!this.hostCheckCommand || this.adapterSettingsDirty || this.adapterSettingsBusy) return false;
            try {
                await navigator.clipboard.writeText(this.hostCheckCommand);
                notify("Local signed update check with status reporting copied.");
                return true;
            } catch (_error) {
                notify("Clipboard unavailable; copy the command manually.", "error");
                return false;
            }
        },
        get adapterSettingsBusy() { return this.loadingAdapterSettings || this.savingAdapterSettings; },
        get selectedEngineVersion() { return this.releaseSelection.engine_version || "Unavailable"; },
        get selectedAdapterVersion() { return this.releaseSelection.source_commit || this.releaseSelection.version || "Unavailable"; },
        get selectedAdapterChannel() { return this.releaseSelection.channel || "Unavailable"; },
        get selectedAdapterVerification() {
            if (this.releaseSelection.manifest_verified) return "Build manifest verified";
            return this.releaseSelection.signature_verified && Number(this.releaseSelection.valid_until || 0) * 1000 > Math.max(this.statusClock, Date.now())
                ? "Signature verified" : "Not currently verified";
        },
        get selectedCompatibilityScope() {
            return this.releaseSelection.compatibility_scope === "host_reported_profile"
                ? "Matches Engine and fresh host-reported profile; local preflight required"
                : "Engine version matched; exact host compatibility requires local preflight";
        },
        adapterFormPayload() {
            const payload = {
                mail_server: this.mailServer, failure_policy: this.failurePolicy,
                monitoring_enabled: this.monitoringEnabled,
                monitoring_interval: Number(this.monitoringInterval),
                controller_url: this.controllerUrl, engine_url: this.engineUrl
            };
            if (this.mailServer === "mailcow_rspamd") {
                payload.bootstrap = {
                    root: this.bootstrap.root, action: this.bootstrap.action,
                    adopt_unmanaged: this.bootstrap.adopt_unmanaged, switch_channel: this.bootstrap.switch_channel
                };
            }
            return payload;
        },
        get adapterSettingsDirty() {
            return JSON.stringify(this.adapterFormPayload()) !== this.savedAdapterForm;
        },
        get adapterCommandsReady() {
            return !this.adapterSettingsBusy && !this.adapterSettingsDirty && !this.resetHostBinding &&
                this.releaseSelection.signature_verified === true &&
                Number(this.adapterInstructions.valid_until || 0) * 1000 > Math.max(this.statusClock, Date.now()) &&
                typeof this.adapterInstructions.commands === "string" && Boolean(this.adapterInstructions.commands);
        },
        applyAdapterConfiguration(data) {
            this.adapterFieldErrors = Object.fromEntries((data.review_fields || []).map(field => [field, true]));
            this.mailServer = data.mail_server;
            this.failurePolicy = data.failure_policy || "enabled";
            this.engineUrl = data.engine_url || (!this.adapterFieldErrors.engine_url && window.location.protocol === "https:"
                ? window.location.origin + "/api/v1/engine/signatures/" : "");
            this.monitoringEnabled = !!data.monitoring_enabled;
            this.monitoringInterval = data.monitoring_interval;
            this.controllerUrl = data.controller_url || "";
            const boot = data.bootstrap || {};
            this.bootstrap = {
                root: boot.root || "", action: boot.action || "auto", adopt_unmanaged: !!boot.adopt_unmanaged,
                switch_channel: !!boot.switch_channel
            };
            this.releaseSelection = data.release_selection || {};
            this.nextReleaseRefresh = Number(this.releaseSelection.valid_until || 0) * 1000 ||
                Date.now() + (this.releaseSelection.status === "checking" ? 30000 : 300000);
            this.resetHostBinding = false;
            this.hostReport = data.host_report || {};
            this.savedAdapterForm = JSON.stringify(this.adapterFormPayload());
            this.adapterInstructions = data.instructions || {};
            this.setAdapterMonitorState(data);
        },
        lastAuthenticatedAt: null, lastMonitorStatus: "not_checked", lastMonitorAt: null,
        statusClock: Date.now(), relativeClockTimer: null,
        get mailServerDisplayName() {
            return ({
                mailcow_rspamd: "Mailcow / Rspamd", rspamd: "Rspamd",
                stalwart: "Stalwart", other: "Other HTTP adapter",
                unconfigured: "No mail server configured"
            })[this.mailServer] || "Mail server";
        },
        get mailServerStatus() {
            const now = this.statusClock;
            const checked = this.lastMonitorAt ? Date.parse(this.lastMonitorAt) : NaN;
            if (this.monitoringEnabled && this.lastMonitorStatus === "missing"
                    && Number.isFinite(checked) && now >= checked
                    && now - checked <= (Number(this.monitoringInterval) * 2 + 15) * 1000) {
                return "Error";
            }
            const connected = this.lastAuthenticatedAt ? Date.parse(this.lastAuthenticatedAt) : NaN;
            if (!Number.isFinite(connected)) return "Unverified";
            const elapsed = Math.max(0, (now - connected) / 1000);
            if (elapsed <= 120) return "Active";
            if (elapsed < 3600) return "Active " + Math.floor(elapsed / 60) + "m";
            if (elapsed <= 28800) {
                const hours = Math.floor(elapsed / 3600);
                const minutes = Math.floor(elapsed % 3600 / 60);
                return "Active " + hours + "h" + (minutes ? " " + minutes + "m" : "");
            }
            return "Unverified";
        },
        get lastAuthenticatedDisplay() {
            const value = this.lastAuthenticatedAt ? new Date(this.lastAuthenticatedAt) : null;
            return value && Number.isFinite(value.getTime())
                ? "Last authenticated: " + value.toLocaleString()
                : "No authenticated adapter connection recorded";
        },
        adapterMonitorStatus: "Not checked", adapterMonitorDetail: "",
        adapterMonitorCheckedAt: "—", adapterChecking: false,
        adapterInstructions: {},
        setAdapterMonitorState(adapter) {
            if (!adapter || typeof adapter !== "object") return;
            const firstVerified = !this.adapterSetupCompleted && !!adapter.setup_completed;
            this.adapterSetupCompleted = !!adapter.setup_completed;
            this.lastAuthenticatedAt = adapter.last_authenticated_at || null;
            this.statusClock = Date.now();
            this.lastMonitorStatus = adapter.last_monitor_status || "not_checked";
            this.lastMonitorAt = adapter.last_monitored_at || null;
            const module = adapter.evidence?.module || {};
            this.moduleEvidence = ({
                module_registered: "Registered symbol only (no SMTP proof)",
                module_missing: "Required injector missing",
                stale: "Outdated module check (not outage proof)",
                disabled: "Optional monitoring disabled",
                not_configured: "Not configured", not_supported: "Not supported",
                unknown: "Unknown"
            })[module.state] || "Unknown";
            this.moduleAction = module.action || "";
            if (adapter.diagnostic_probe) {
                this.manualProbeId = adapter.diagnostic_probe.probe_id || "";
                this.manualProbeCode = adapter.diagnostic_probe.code || "";
            }
            if (firstVerified) this.adapterReconfigureOpen = false;
            const statuses = {
                configured: "Registered (not a mail test)", missing: "Modules missing",
                auth_required: "Authentication required", unknown: "Unknown",
                unsupported: "Not supported", unconfigured: "Not configured",
                not_checked: "Not checked"
            };
            const lastCheck = adapter.last_monitored_at ? new Date(adapter.last_monitored_at) : null;
            const interval = Math.max(30, Number(adapter.monitoring_interval) || 300);
            const stale = Boolean(adapter.monitoring_enabled && lastCheck &&
                Date.now() - lastCheck.getTime() > (interval * 2 + 15) * 1000);
            this.adapterMonitorStatus = stale ? "Outdated" :
                (statuses[adapter.last_monitor_status] || "Not checked");
            this.adapterMonitorDetail = stale ? "The latest adapter check is too old." :
                (adapter.last_monitor_detail || "");
            this.adapterMonitorCheckedAt = lastCheck && !Number.isNaN(lastCheck.getTime())
                ? lastCheck.toLocaleString() : "Never";
        },
        connection: "Connecting", statusListener: null, statusErrorListener: null,
        connectionListener: null,
        init() { this.start(); },
        start() {
            portalTabData.register("system", this,
                document.body.dataset.canManageSystem === "true"
                    ? "loadAdapterSettings" : "readOnlySystemStatus");
            // Update labels locally; no HTTP polling, full page refresh or extra service.
            const updateRelativeLabels = () => {
                this.statusClock = Date.now();
                if (this.mailServer === "mailcow_rspamd" && !this.adapterSettingsDirty &&
                        !this.resetHostBinding && !this.adapterSettingsError && !document.hidden &&
                        this.statusClock >= this.nextReleaseRefresh) void this.loadAdapterSettings();
                this.relativeClockTimer = setTimeout(updateRelativeLabels, 30000);
            };
            this.relativeClockTimer = setTimeout(updateRelativeLabels, 30000);
            this.statusListener = event => this.applyStatus(event.detail);
            this.statusErrorListener = event => {
                this.loading = false;
                this.error = String(event.detail || "System status unavailable");
                this.state = "Unavailable";
            };
            this.connectionListener = event => {
                const state = event.detail;
                this.connection = ({
                    connected: "Connected", connecting: "Connecting",
                    disconnected: "Reconnecting", unavailable: "Unavailable"
                })[state] || "Unavailable";
                if (state === "disconnected" || state === "unavailable") this.loading = false;
            };
            window.addEventListener("osw-realtime-status", this.statusListener);
            window.addEventListener("osw-realtime-status-error", this.statusErrorListener);
            window.addEventListener("osw-realtime-connection", this.connectionListener);
        },
        destroy() {
            if (this.statusListener) window.removeEventListener("osw-realtime-status", this.statusListener);
            if (this.statusErrorListener) window.removeEventListener("osw-realtime-status-error", this.statusErrorListener);
            if (this.connectionListener) window.removeEventListener("osw-realtime-connection", this.connectionListener);
            if (this.relativeClockTimer !== null) clearTimeout(this.relativeClockTimer);
            this.relativeClockTimer = null;
        },
        readOnlySystemStatus() {
            portalRealtime.refreshStatus();
            return true;
        },
        async loadAdapterSettings() {
            if (this.loadingAdapterSettings || this.savingAdapterSettings ||
                    (this.savedAdapterForm && this.adapterSettingsDirty)) return;
            this.loadingAdapterSettings = true;
            try {
                const response = await fetch("/api/admin/mail-adapter-setup", {
                    headers: { Accept: "application/json" },
                    credentials: "same-origin", cache: "no-store"
                });
                const data = await response.json().catch(() => ({}));
                if (!response.ok || !data.mail_server) throw new Error(this.adapterFailure(response, data));
                this.applyAdapterConfiguration(data);
                this.adapterSettingsError = data.review_fields?.length
                    ? "Invalid saved address removed from the form. Review the highlighted fields before saving." : "";
                if (this.adapterSettingsError) this.adapterReconfigureOpen = true;
                return true;
            } catch (error) {
                this.adapterInstructions = {};
                this.adapterSettingsError = error instanceof TypeError
                    ? "Network error. Retry loading the saved settings." : error.message;
                return false;
            } finally {
                this.loadingAdapterSettings = false;
            }
        },
        async saveAdapterSettings() {
            if (this.adapterSettingsBusy) return;
            const payload = this.adapterFormPayload();
            if (this.resetHostBinding) payload.reset_adapter_status = true;
            this.adapterSaved = false;
            this.savingAdapterSettings = true;
            try {
                const response = await fetch("/api/admin/mail-adapter-setup", {
                    method: "PUT", headers: { "Content-Type": "application/json" },
                    credentials: "same-origin", cache: "no-store",
                    body: JSON.stringify(payload)
                });
                const data = await response.json().catch(() => ({}));
                if (!response.ok || !data.mail_server) throw new Error(this.adapterFailure(response, data));
                this.adapterSaved = true;
                this.applyAdapterConfiguration(data);
                this.adapterSettingsError = "";
                if (this.releaseSelection.status === "not_checked") {
                    notify("Configuration saved successfully. Checking compatible releases.");
                    this.savingAdapterSettings = false;
                    await this.loadAdapterSettings();
                } else if (this.adapterInstructions.commands) {
                    notify("Mail-server settings saved in OpenSigWeave. Apply the generated server steps; SMTP signing is not yet verified.");
                } else {
                    notify("Mail-server settings saved in OpenSigWeave. No approved host command is available; SMTP signing is not yet verified.");
                }
                return true;
            } catch (error) {
                this.adapterInstructions = {};
                this.adapterSettingsError = error instanceof TypeError
                    ? "Network error. Check your connection and retry." : error.message;
                notify("Mail-server settings were not saved.", "error");
                return false;
            } finally {
                this.savingAdapterSettings = false;
            }
        },
        async checkAdapterNow() {
            if (this.adapterChecking || this.savingAdapterSettings) return;
            this.adapterChecking = true;
            this.adapterSettingsError = "";
            try {
                const response = await fetch("/api/admin/mail-adapter-check", {
                    method: "POST", credentials: "same-origin", cache: "no-store",
                    headers: { Accept: "application/json" }
                });
                const data = await response.json().catch(() => ({}));
                if (!response.ok) throw new Error(typeof data.detail === "string" ?
                    data.detail : "Adapter health check failed");
                this.setAdapterMonitorState(data);
                notify("Adapter check completed.");
                void this.refresh();
            } catch (error) {
                this.adapterSettingsError = error instanceof Error ? error.message : "Adapter check failed";
                notify("Adapter check failed.", "error");
            } finally {
                this.adapterChecking = false;
            }
        },
        async copyAdapterCommands() {
            if (!this.adapterCommandsReady) return false;
            const savedForm = this.savedAdapterForm;
            const savedCommand = this.adapterInstructions.commands;
            // Revalidate the server-side selection and saved configuration before copying.
            if (!await this.loadAdapterSettings() || this.savedAdapterForm !== savedForm ||
                    this.adapterInstructions.commands !== savedCommand || !this.adapterCommandsReady) {
                notify("Release or settings changed. Review the refreshed command before copying.", "error");
                return false;
            }
            const command = this.adapterInstructions.commands;
            try {
                await navigator.clipboard.writeText(command);
                notify("Verified host command copied.");
                return true;
            } catch (_error) {
                notify("Clipboard unavailable; select and copy the command manually.", "error");
                return false;
            }
        },
        refresh() {
            this.error = "";
            this.loading = portalRealtime.refreshStatus();
            if (!this.loading) this.error = "Live WebSocket connection unavailable; status is not refreshed.";
        },
        applyStatus(data) {
            if (!data || typeof data !== "object") return;
            this.loading = false;
            this.error = "";
            this.state = data.status === "healthy" ? "Healthy" : "Degraded";
            this.checkedAt = data.checked_at ? new Date(data.checked_at).toLocaleString() : "Unknown";
            this.database = data.database?.status === "ok" ? "OK" : "Unavailable";
            this.storage = data.storage?.signature_files === true ? "Accessible" : "Unavailable";
            this.assets = data.storage?.image_assets === true ? "Accessible" : "Unavailable";
            this.localAdmin = data.configuration?.local_admin_enabled ? "Configured" : "Unavailable";
            this.managementApi = data.configuration?.management_api_enabled ? "Enabled" : "Disabled";
            this.engineEvidence = data.engine?.status === "application_responding"
                ? "Application responding locally (SMTP not verified)" : "Unknown";
            this.identityEvidence = ({
                not_configured: "Not configured", not_probed: "Configured but not probed",
                unknown: "Unknown"
            })[data.identity_providers?.status] || "Unknown";
            this.backupEvidence = data.backup?.status === "not_checked"
                ? "Not checked (review backup history and restore tests)" : "Unknown";
            const policy = data.policy_sync || {};
            this.policyDesiredVersion = /^[a-f0-9]{64}$/.test(policy.desired_version || "")
                ? policy.desired_version : "Unavailable";
            this.policyHostState = policy.status === "host_unverified"
                ? "Host-installed version not verified" : "Unknown";
            this.policyHostAction = policy.action || "";
            this.policyHostLastSync = policy.last_successful_sync_at || "Unknown (not reported by host)";
            const alerts = data.support_alerts || {};
            this.alertStatus = ({
                ok: "Healthy", active: "Active failures", stale: "Status outdated",
                unavailable: "Status unavailable", not_configured: "Not configured"
            })[alerts.status] || "Unknown";
            this.alertPending = Number.isInteger(alerts.pending_count) ? alerts.pending_count : 0;
            this.alertActive = Number.isInteger(alerts.active_count) ? alerts.active_count : 0;
            this.alertLastUpdate = Number.isInteger(alerts.generated_at)
                ? new Date(alerts.generated_at * 1000).toLocaleString() : "—";
            this.alertIncidents = Array.isArray(alerts.incidents) ? alerts.incidents : [];
            const adapter = data.mail_adapter || {};
            this.hostReport = data.adapter_host_report || {};
            if (adapter.mail_server && this.mailServer !== adapter.mail_server &&
                    document.body.dataset.canManageSystem === "true" && !this.adapterSettingsBusy) {
                // A concurrent administrator may have changed the configuration.
                // Do not discard unsaved fields or leave a stale copy action enabled.
                if (this.adapterSettingsDirty) {
                    this.adapterInstructions = {};
                } else {
                    void this.loadAdapterSettings();
                }
            }
            this.setAdapterMonitorState(adapter);
            this.records = Object.entries(data.counts || {}).filter(([key]) => key !== "versions").map(([key, count]) => ({
                key, label: labels[key] || key, count
            }));
        }
    };
}

document.addEventListener("alpine:init", () => {
    Alpine.data("portalShell", portalShell);
    Alpine.data("htmlEditorToggle", htmlEditorToggle);
    Alpine.data("domainManager", domainManager);
    Alpine.data("identityProviderManager", identityProviderManager);
    Alpine.data("domainSettingsModal", domainSettingsModal);
    Alpine.data("signatureManager", signatureManager);
    Alpine.data("signatureGroupManager", signatureGroupManager);
    Alpine.data("ruleManager", ruleManager);
    Alpine.data("scheduleManager", scheduleManager);
    Alpine.data("brandingManager", brandingManager);
    Alpine.data("adminExportManager", adminExportManager);
    Alpine.data("adminImportManager", adminImportManager);
    Alpine.data("backupManager", backupManager);
    Alpine.data("systemStatusManager", systemStatusManager);
    Alpine.data("toastManager", toastManager);
    Alpine.data("sanitizerModal", sanitizerModal);
    Alpine.data("overrideImageImporter", overrideImageImporter);
    Alpine.data("previewModal", previewModal);
    Alpine.data("addDomainModal", addDomainModal);
    Alpine.data("confirmModal", confirmModal);
});


function oswAskConfirmation({ title, message }) {
    return new Promise(resolve => window.dispatchEvent(new CustomEvent('open-confirm', {
        detail: { action: 'resolve', title, message, resolve }
    })));
}

// The sole modal coordinator tracks Alpine dialog visibility, focus and unsaved input.
function initOswDialogs() {
    const selector = '.osw-modal-shell[role="dialog"], .osw-modal-shell[role="alertdialog"]';
    const states = new Map();
    let stack = [];
    const visible = el => !!el && el.getClientRects().length > 0
        && getComputedStyle(el).visibility !== 'hidden' && getComputedStyle(el).display !== 'none';
    const top = () => stack[stack.length - 1] || null;
    const focusables = dialog => [...dialog.querySelectorAll(
        'button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [contenteditable="true"], [tabindex]:not([tabindex="-1"])'
    )].filter(el => visible(el) && !el.closest('[inert]'));
    const focus = dialog => {
        if (!visible(dialog) || top() !== dialog) return;
        // A delayed initial-focus callback must never steal focus from an input
        // the user or a browser automation already selected in this dialog.
        // In particular, OIDC provider field updates re-render Alpine markup
        // while Playwright fills adjacent inputs in quick succession.
        if (dialog.contains(document.activeElement) && visible(document.activeElement)) return;
        const el = focusables(dialog).find(item => item.matches('input:not([type="hidden"]):not([type="checkbox"]), textarea, select')) || focusables(dialog)[0];
        if (el) el.focus({ preventScroll: true });
        else { dialog.tabIndex = -1; dialog.focus({ preventScroll: true }); }
    };
    const refresh = () => {
        const shown = [...document.querySelectorAll(selector)].filter(visible);
        for (const dialog of shown) {
            if (states.has(dialog)) continue;
            states.set(dialog, { trigger: document.activeElement, dirty: false });
            stack.push(dialog);
            requestAnimationFrame(() => focus(dialog));
        }
        for (const dialog of [...stack]) {
            if (shown.includes(dialog)) continue;
            const record = states.get(dialog);
            states.delete(dialog);
            stack = stack.filter(item => item !== dialog);
            // Reset the covered state so reopening a dialog starts clean.
            dialog.classList.remove('osw-modal-underlay');
            dialog.inert = false;
            requestAnimationFrame(() => {
                if (top()) focus(top());
                else if (record?.trigger?.isConnected && visible(record.trigger))
                    record.trigger.focus({ preventScroll: true });
            });
        }
        // A confirmation or secondary dialog must obscure the previously open
        // dialog too, not only the page behind the shared backdrop.
        // Keep only the uppermost dialog focusable and interactive.
        const foreground = top();
        for (const dialog of stack) {
            const obscured = dialog !== foreground;
            dialog.classList.toggle('osw-modal-underlay', obscured);
            dialog.inert = obscured;
        }
        document.body.classList.toggle('osw-overlay-open', stack.length > 0);
    };
    const close = dialog => {
        const data = window.Alpine && Alpine.$data(dialog);
        if (!data) return;
        if (dialog.closest('[x-data="confirmModal"]')) data.close();
        else if (dialog.getAttribute('x-show') === 'imageImportOpen') data.closeImageImportDialog();
        else if (dialog.getAttribute('x-show') === 'memberEditor') data.memberEditor = false;
        else if (dialog.getAttribute('x-show') === 'previewPickerOpen') data.previewPickerOpen = false;
        else if (dialog.classList.contains('form-dialog')) data.editing = false;
        else data.show = false;
    };
    const requestClose = dialog => {
        const record = states.get(dialog);
        if (record?.dirty && !dialog.closest('[x-data="confirmModal"]') && !dialog.classList.contains('osw-group-preview-dialog')) {
            oswAskConfirmation({
                title: 'Discard unsaved changes?',
                message: 'This dialog contains unsaved changes. Discard them and close?'
            }).then(ok => { if (ok && visible(dialog)) close(dialog); });
        } else close(dialog);
    };
    document.addEventListener('osw-dialog-dirty', event => {
        const dialog = event.target.closest && event.target.closest(selector);
        if (states.has(dialog)) states.get(dialog).dirty = true;
    }, true);
    document.addEventListener('osw-dialog-saved', event => {
        const dialog = event.target.closest && event.target.closest(selector);
        if (states.has(dialog)) states.get(dialog).dirty = false;
    }, true);
    for (const type of ['input', 'change']) {
        document.addEventListener(type, event => {
            if (!event.isTrusted) return;
            if (type === 'change' && event.target.matches &&
                event.target.matches('[x-model="selectedVersionId"]')) return;
            const dialog = event.target.closest && event.target.closest(selector);
            if (states.has(dialog)) states.get(dialog).dirty = true;
        }, true);
    }
    document.addEventListener('click', event => {
        const control = event.target.closest && event.target.closest('[data-osw-dialog-close]');
        if (!control) return;
        const dialog = control.closest(selector);
        if (!dialog) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        requestClose(dialog);
    }, true);
    document.addEventListener('keydown', event => {
        const dialog = top();
        if (!dialog) return;
        if (event.key === 'Escape') {
            // CKEditor's native popovers and OpenSigWeave's font listbox
            // consume Escape themselves; do not close the parent modal.
            if ([...document.querySelectorAll('.ck-dropdown__panel-visible, .osw-font-listbox:not([hidden])')].some(visible)) return;
            event.preventDefault();
            event.stopImmediatePropagation();
            requestClose(dialog);
        } else if (event.key === 'Tab') {
            const items = focusables(dialog);
            if (!items.length) { event.preventDefault(); focus(dialog); return; }
            const first = items[0], last = items[items.length - 1];
            if (event.shiftKey && (document.activeElement === first || !dialog.contains(document.activeElement))) {
                event.preventDefault(); last.focus();
            } else if (!event.shiftKey && (document.activeElement === last || !dialog.contains(document.activeElement))) {
                event.preventDefault(); first.focus();
            }
        }
    }, true);
    new MutationObserver(refresh).observe(document.body, {
        subtree: true, attributes: true, attributeFilter: ['style', 'class', 'hidden']
    });
    refresh();
}

document.addEventListener("DOMContentLoaded", () => {
    initOswDialogs();
    const logoutButton = document.getElementById("logout-button");
    if (logoutButton) {
        logoutButton.addEventListener("click", () => {
            fetch("/logout", { method: "POST" })
                .then(response => response.json())
                .then(data => window.location.assign(data.logout_url))
                .catch(() => window.location.assign("/login"));
        });
    }
    const saveButton = document.getElementById("save-user-signature");
    if (saveButton) saveButton.addEventListener("click", saveUserSignature);

});


// A read-only view must not display mutating controls. The server independently
// enforces every Capability on each request; UI hiding never grants permission.
document.addEventListener('DOMContentLoaded', () => {
    const intent = /(?:new|edit|delete|remove|save|toggleSignature|toggleSchedule|addMember|openMemberEditor|restore|upload|import|activate|deactivate|create|bulkDelete|clearOverride)/i;
    for (const root of document.querySelectorAll('[data-rbac-readonly="true"]')) {
        const enforce = () => {
            for (const element of root.querySelectorAll('button,input,textarea,select')) {
                const actions = Array.from(element.attributes)
                    .filter(attribute => /(?:^@(?:click|change|submit)|^x-on:)/.test(attribute.name))
                    .map(attribute => attribute.value).join(' ');
                const isMutating = intent.test(actions) ||
                    (element.matches('input[type="number"],input[type="checkbox"],input[type="file"],textarea')
                     && !element.matches('input[type="search"]'));
                if (!isMutating) continue;
                if (element.tagName === 'BUTTON') element.hidden = true;
                else element.disabled = true;
            }
        };
        enforce();
        new MutationObserver(enforce).observe(root, {childList:true,subtree:true});
    }
});
