import { defineConfig } from "vitest/config";
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 60000,
    hookTimeout: 120000,
    // Browser tests launch real browsers and share the machine: run files serially.
    fileParallelism: false,
  },
});
