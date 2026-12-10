import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // The main chunk is dominated by the BLS12-381 pairing code, which every page needs.
  build: { target: "es2022", chunkSizeWarningLimit: 700 },
});
