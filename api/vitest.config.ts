import { defineConfig } from "vitest/config";
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // T-010 integration tests share one Postgres database (per run: ab_t014b_<id>) and Redis DB 12.
    globalSetup: ["test/global-setup.ts"],
    fileParallelism: false,
    // autoload imports module files dynamically; inline it so vite resolves `./x.js` -> `./x.ts`.
    server: { deps: { inline: ["@fastify/autoload"] } },
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
});
