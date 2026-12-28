import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { resolve } from "node:path";

export default defineConfig({
  plugins: [react(), {
    name: "offline-master-preview",
    configurePreviewServer(server) {
      // Do not forward test requests or return the SPA as a successful webhook.
      server.middlewares.use("/api", (_request, response) => {
        response.writeHead(503, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        response.end(JSON.stringify({ error: { code: "preview.offline" } }));
      });
    },
  }],
  preview: { host: "127.0.0.1", proxy: {}, strictPort: true },
  server: { proxy: { "/api": { target: "http://127.0.0.1:8000", changeOrigin: false } } },
  build: {
    outDir: process.env.VS_MASTER_STATIC_DIR ? resolve(process.env.VS_MASTER_STATIC_DIR) : "dist",
    rollupOptions: { output: { manualChunks: { react: ["react", "react-dom", "react-router-dom"], mui: ["@mui/material", "@emotion/react", "@emotion/styled"] } } },
  },
  test: { environment: "jsdom", setupFiles: ["./setup.ts"], clearMocks: true },
});
