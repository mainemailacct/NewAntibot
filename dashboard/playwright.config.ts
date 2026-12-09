import { defineConfig } from "@playwright/test";

const webPort = Number(process.env.PW_WEB_PORT ?? 3187);
const apiPort = Number(process.env.PW_API_PORT ?? 4187);

export default defineConfig({
  testDir: "./e2e",
  timeout: 120_000,
  expect: { timeout: 40_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: `http://localhost:${webPort}`, trace: "retain-on-failure", headless: true },
  webServer: {
    command: "node mock/dev-mock.mjs",
    url: `http://localhost:${webPort}/login`,
    reuseExistingServer: false,
    timeout: 180_000,
    env: { PORT: String(webPort), MOCK_PORT: String(apiPort) },
  },
});
