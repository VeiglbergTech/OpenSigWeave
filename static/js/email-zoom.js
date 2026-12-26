/* Preserve the visual size of signature content while the browser page
 * zoom changes. This does not affect the surrounding user interface or
 * outgoing email HTML.
 *
 * Desktop browsers expose DPR = OS scale * browser page zoom. There is no
 * reliable API to split the two, so users calibrate a 100% reference once.
 * Without calibration the current session's DPR is the neutral reference.
 */
(function () {
    "use strict";
    const KEY = "opensigweave.email-canvas-reference-dpr.v1";
    const validDpr = value => Number.isFinite(value) && value >= 0.25 && value <= 8;
    const dpr = () => {
        const value = Number(window.devicePixelRatio);
        return validDpr(value) ? value : 1;
    };
    let saved = null;
    try {
        const value = Number(window.localStorage.getItem(KEY));
        if (validDpr(value)) saved = value;
    } catch (_) {
        // Privacy/storage restrictions must never disable the signature editor.
    }
    let reference = saved ?? dpr();
    let lastFactor = null;
    let dprMedia = null;
    let onDprChange = null;
    function factor() {
        return Math.max(0.25, Math.min(4, reference / dpr()));
    }
    function refresh(force = false) {
        const current = factor();
        if (force || lastFactor === null || Math.abs(lastFactor - current) > 0.0001) {
            lastFactor = current;
            document.documentElement.style.setProperty("--osw-email-content-zoom", String(current));
            window.dispatchEvent(new CustomEvent("osw-email-zoom-change", {
                detail: { factor: current }
            }));
        }
    }
    function observeResolution() {
        if (dprMedia && onDprChange) {
            dprMedia.removeEventListener("change", onDprChange);
        }
        if (typeof window.matchMedia !== "function") return;
        dprMedia = window.matchMedia("(resolution: " + dpr() + "dppx)");
        onDprChange = () => {
            observeResolution();
            refresh();
        };
        dprMedia.addEventListener("change", onDprChange);
    }
    function calibrate() {
        reference = dpr();
        try { window.localStorage.setItem(KEY, String(reference)); } catch (_) {}
        refresh(true);
        window.dispatchEvent(new CustomEvent("notify", {
            detail: {
                msg: "100% signature-size reference saved for this browser. The email content now compensates for browser zoom.",
                type: "success"
            }
        }));
    }
    // Event delegation works in dynamically displayed Alpine dialogs.
    document.addEventListener("click", event => {
        if (event.target.closest("[data-osw-email-zoom-calibrate]")) calibrate();
    });
    window.addEventListener("resize", () => refresh(), { passive: true });
    observeResolution();
    window.OpenSigWeaveEmailZoom = { factor, calibrate };
    refresh(true);
})();
