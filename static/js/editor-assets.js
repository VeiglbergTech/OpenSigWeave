// Load CKEditor only when a visual signature editor is requested.
// All three same-origin assets share their in-flight promises across editor instances.
(function () {
    "use strict";

    const timeoutMs = 45000;
    function versioned(path) {
        const revision = document.body && document.body.dataset && document.body.dataset.staticVersion;
        return /^[a-f0-9]{16}$/.test(revision || "") ? path + "?v=" + revision : path;
    }
    const resources = {
        css: { tag: "link", url: "/static/vendor/ckeditor5/49.2.1/ckeditor5.css", loaded: false, flight: null },
        core: { tag: "script", url: "/static/vendor/ckeditor5/49.2.1/ckeditor5.js", loaded: false, flight: null },
        adapter: { tag: "script", url: "/static/js/rich-editor.js", loaded: false, flight: null }
    };
    let loadFlight = null;

    function loadOnce(resource) {
        if (resource.loaded) return Promise.resolve();
        if (resource.flight) return resource.flight;

        resource.flight = new Promise((resolve, reject) => {
            const node = document.createElement(resource.tag);
            if (resource.tag === "link") {
                node.rel = "stylesheet";
                node.href = versioned(resource.url);
            } else {
                node.src = versioned(resource.url);
                node.async = false;
            }
            node.setAttribute("data-osw-editor-asset", resource.tag);
            let settled = false;
            let watchdog;
            const complete = error => {
                if (settled) return;
                settled = true;
                clearTimeout(watchdog);
                node.onload = null;
                node.onerror = null;
                if (error) {
                    node.remove();
                    reject(error);
                } else {
                    resource.loaded = true;
                    resolve();
                }
            };
            node.onload = () => complete(null);
            node.onerror = () => complete(new Error("Could not load visual editor resource: " + resource.url));
            watchdog = setTimeout(() => complete(new Error("Visual editor resource timed out: " + resource.url)), timeoutMs);
            document.head.appendChild(node);
        }).catch(error => {
            // Keep successfully loaded assets; only the failed resource is retried.
            resource.flight = null;
            throw error;
        });
        return resource.flight;
    }

    function load() {
        if (loadFlight) return loadFlight;
        loadFlight = (async () => {
            // CSS can download in parallel with the large JavaScript bundle.
            await Promise.all([loadOnce(resources.css), loadOnce(resources.core)]);
            await loadOnce(resources.adapter);
            if (!window.CKEDITOR || !window.CKEDITOR.ClassicEditor ||
                !window.OpenSigWeaveEditor || typeof window.OpenSigWeaveEditor.create !== "function") {
                throw new Error("The visual editor loaded without its required API.");
            }
        })().catch(error => {
            // Rejecting a load never permanently poisons the next user retry.
            loadFlight = null;
            throw error;
        });
        return loadFlight;
    }

    window.OpenSigWeaveEditorAssets = Object.freeze({ load });
})();
