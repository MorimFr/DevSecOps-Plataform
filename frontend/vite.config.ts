import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    sourcemap: false,
    // No inline assets: the CSP allows only same-origin scripts, styles and images.
    assetsInlineLimit: 0,
  },
});
