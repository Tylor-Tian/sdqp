import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "0.0.0.0",
    port: 4173,
    proxy: {
      "/auth": "http://127.0.0.1:8080",
      // ws: true forwards the WebSocket upgrade for task progress streaming
      // (/v1/tasks/:id/ws). Without it the query stays stuck on "running"
      // because the browser never receives completion updates.
      "/v1": { target: "http://127.0.0.1:8080", ws: true },
      "/healthz": "http://127.0.0.1:8080",
      "/readyz": "http://127.0.0.1:8080"
    }
  },
  test: {
    environment: "jsdom",
    setupFiles: "./src/test/setup.ts",
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
    exclude: ["e2e/**", "playwright.config.ts", "node_modules/**"]
  }
});
