import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Dev server proxies /api to the local API (scripts/dev.ps1 starts it on 8031).
// DEV_API_TARGET overrides the target (e.g. a containerised API).
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: { "/api": { target: process.env.DEV_API_TARGET || "http://127.0.0.1:8031", changeOrigin: false } },
  },
  build: { outDir: "dist", sourcemap: false, chunkSizeWarningLimit: 1200 },
});
