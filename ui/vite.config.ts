import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// FastAPI sert ui/dist sur / : base relative, et proxy /api vers le backend en dev.
export default defineConfig({
  // base absolue : une URL profonde comme /cve/CVE-xxxx doit charger /assets/…
  base: "/",
  plugins: [react()],
  build: { outDir: "dist", emptyOutDir: true },
  server: {
    port: 5173,
    proxy: {
      "/technos": "http://127.0.0.1:8080",
      "/alerts": "http://127.0.0.1:8080",
      "/runs": "http://127.0.0.1:8080",
      "/inventory": "http://127.0.0.1:8080",
      "/notify": "http://127.0.0.1:8080",
      "/health": "http://127.0.0.1:8080",
      "/cve": "http://127.0.0.1:8080",
    },
  },
});
