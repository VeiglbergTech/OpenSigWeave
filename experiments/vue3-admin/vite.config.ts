import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// Experiment only. Never publish this dev server or proxy production traffic.
const backend = "http://127.0.0.1:8085";
const proxy = {
  "/api/admin/signatures": { target: backend, changeOrigin: false },
  "/domains/": { target: backend, changeOrigin: false }
};
export default defineConfig({
  plugins: [vue(), {
    name: "opensigweave-experiment-read-only",
    configureServer(server) {
      // The proxy must not be used for writes, even by custom browser code.
      server.middlewares.use((req, res, next) => {
        const path = (req.url || "").split("?")[0];
        if ((path.startsWith("/api/admin/signatures") || path === "/domains/") &&
            req.method !== "GET") {
          res.writeHead(405, { Allow: "GET", "Content-Type": "text/plain" });
          res.end("This isolated experiment is read-only.");
          return;
        }
        next();
      });
    },
    configurePreviewServer(server) {
      // Preview serves the production Vite build to the comparison harness.
      server.middlewares.use((req, res, next) => {
        const path = (req.url || "").split("?")[0];
        if ((path.startsWith("/api/admin/signatures") || path === "/domains/") &&
            req.method !== "GET") {
          res.writeHead(405, { Allow: "GET", "Content-Type": "text/plain" });
          res.end("This isolated experiment is read-only.");
          return;
        }
        next();
      });
    }
  }],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy
  },
  preview: { host: "127.0.0.1", port: 4173, strictPort: true, proxy },
  build: { outDir: "dist", emptyOutDir: true, sourcemap: false }
});
