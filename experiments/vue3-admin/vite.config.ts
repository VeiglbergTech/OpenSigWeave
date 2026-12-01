import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// Experiment only. Never publish this dev server or proxy production traffic.
export default defineConfig({
  plugins: [vue()],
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
