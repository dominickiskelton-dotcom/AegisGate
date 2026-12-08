import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dashboard never holds the operator key in browser code: the dev proxy injects it server-side.
// Generate it with `. ./scripts/dev-env.ps1` (exports AEGIS_DASHBOARD_KEY and the gateway's matching key).
const dashboardKey = process.env.AEGIS_DASHBOARD_KEY ?? "";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": {
        target: "http://localhost:5080",
        changeOrigin: true,
        headers: { "X-Aegis-Admin-Key": dashboardKey }
      }
    }
  }
});
