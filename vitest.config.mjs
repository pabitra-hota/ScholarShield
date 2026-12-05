import { defineConfig } from "vitest/config";
import { transformWithEsbuild } from "vite";

// Next.js keeps JSX inside .js files; transform app/ and components/ for Vitest.
function nextJsxPlugin() {
  return {
    name: "next-jsx-in-js",
    enforce: "pre",
    async transform(code, id) {
      if (!/\/(app|components)\/.*\.js$/.test(id)) return null;
      return transformWithEsbuild(code, id, { loader: "jsx", jsx: "automatic" });
    },
  };
}

export default defineConfig({
  plugins: [nextJsxPlugin()],
  resolve: {
    // Same "@/..." import alias that Next.js reads from jsconfig.json.
    alias: { "@": import.meta.dirname },
  },
});
