document.addEventListener("DOMContentLoaded", () => {
    const root = document.documentElement;
    const colorPattern = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i;
    const toRgb = hex => {
        const value = hex.length === 3 ? hex.split("").map(part => part + part).join("") : hex;
        return [0, 2, 4].map(index => parseInt(value.slice(index, index + 2), 16));
    };
    const luminance = channels => channels.reduce((sum, channel, index) => {
        const scaled = channel / 255;
        const linear = scaled <= 0.04045 ? scaled / 12.92 : ((scaled + 0.055) / 1.055) ** 2.4;
        return sum + linear * [0.2126, 0.7152, 0.0722][index];
    }, 0);
    const toHex = channels => "#" + channels.map(channel =>
        Math.round(channel).toString(16).padStart(2, "0")).join("");
    const shadeFor = (rgb, background, direction) => {
        const against = luminance(background);
        for (let step = 0; step <= 100; step++) {
            const ratio = step / 100;
            const candidate = rgb.map(channel => Math.round(channel * (1 - ratio) + direction * ratio));
            const light = luminance(candidate);
            if ((Math.max(light, against) + 0.05) / (Math.min(light, against) + 0.05) >= 4.5) {
                return candidate;
            }
        }
        return [direction, direction, direction];
    };
    const applyBrandingColor = () => {
        const styles = getComputedStyle(root);
        const fallback = styles.getPropertyValue("--osw-accent").trim();
        const color = colorPattern.test(document.body.dataset.appColor) ? document.body.dataset.appColor : fallback;
        if (!colorPattern.test(color)) return;
        const rgb = toRgb(color.slice(1));
        root.style.setProperty("--osw-brand-chosen", color);
        const action = shadeFor(rgb, [255, 255, 255], 0);
        root.style.setProperty("--osw-action-accent", toHex(action));
        root.style.setProperty("--osw-action-hover", toHex(action.map(channel => channel * 0.84)));
        // An editor can use either raised panel regardless of portal mode.
        root.style.setProperty("--osw-editor-dark-accent", toHex(shadeFor(rgb, [41, 41, 47], 255)));
        root.style.setProperty("--osw-editor-light-accent", toHex(shadeFor(rgb, [233, 238, 245], 0)));
        const surface = styles.getPropertyValue("--osw-surface-raised").trim();
        if (colorPattern.test(surface)) {
            const towards = root.dataset.theme === "light" ? 0 : 255;
            root.style.setProperty("--osw-button-accent", toHex(shadeFor(rgb, toRgb(surface.slice(1)), towards)));
        }
    };
    applyBrandingColor();
    window.addEventListener("opensigweave-theme-change", applyBrandingColor);
    window.addEventListener("opensigweave-branding-change", event => {
        document.body.dataset.appColor = String(event.detail?.app_color || "");
        applyBrandingColor();
    });
});
