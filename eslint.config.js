import js from "@eslint/js";
import tseslint from "typescript-eslint";
import globals from "globals";

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/dist-cli/**",
      "**/node_modules/**",
      "**/.venv/**",
      "**/.next/**",
      "**/coverage/**",
      "data/**",
      ".worktrees/**",
      ".claude/**",
      "**/src/openapi.ts",
      "**/src/generated/**",
      "testing/harness/reports/**",
      "testing/harness/.venv/**",
      "testing/harness/.browsers/**",
      "testing/harness/.cache/**",
      "sensor/wasm/**", // AssemblyScript source, not TypeScript
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    languageOptions: { globals: { ...globals.node } },
    rules: {
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", varsIgnorePattern: "^_" },
      ],
    },
  },
  {
    // Standalone .mjs drivers/scripts: they ship snippets to page.evaluate, so browser globals are legitimate.
    files: ["**/*.mjs"],
    languageOptions: { globals: { ...globals.node, ...globals.browser, page: "readonly" } },
    rules: {
      "@typescript-eslint/no-unused-expressions": ["error", { allowShortCircuit: true, allowTernary: true }],
      "@typescript-eslint/no-unused-vars": "warn",
    },
  },
);
