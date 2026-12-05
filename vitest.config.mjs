import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    // Same "@/..." import alias that Next.js reads from jsconfig.json.
    alias: { "@": import.meta.dirname },
  },
});
