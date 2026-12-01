import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// Experiment only. Never publish this dev server or proxy production traffic.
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
    }
  }],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api/admin/signatures": { target: "http://127.0.0.1:8085", changeOrigin: false },
      "/domains/": { target: "http://127.0.0.1:8085", changeOrigin: false }
    }
  },
  build: { outDir: "dist", emptyOutDir: true, sourcemap: false }
});
