import { expect, test } from "@playwright/test";

async function login(page: import("@playwright/test").Page) {
  await page.goto("/login");
  await page.getByLabel("Email").fill("alice@example.com");
  await page.getByLabel("Password").fill("correct-horse-battery");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}

test("login, overview, create link, link detail, live feed", async ({ page }) => {
  // unauthenticated access is redirected to login
  await page.goto("/links");
  await expect(page).toHaveURL(/\/login$/);

  // wrong password shows an error, then succeed
  await page.getByLabel("Email").fill("alice@example.com");
  await page.getByLabel("Password").fill("wrong-password-1");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("Wrong email or password")).toBeVisible();
  await expect(page.locator("form [role=alert]")).toContainText("Wrong email or password");
  await login(page);

  // overview renders KPI tiles and charts
  await expect(page.getByTestId("kpi-Clicks")).not.toHaveText("");
  await expect(page.locator(".recharts-area").first()).toBeVisible();
  await expect(page.getByText("Bots by category")).toBeVisible();
  await expect(page.getByText("Top countries")).toBeVisible();

  // live feed receives events from the SSE mock
  await expect.poll(async () => page.getByTestId("feed-item").count(), { timeout: 15_000 }).toBeGreaterThanOrEqual(3);
  const pause = page.getByRole("button", { name: "Pause" });
  await pause.click();
  const frozen = await page.getByTestId("feed-item").count();
  await page.waitForTimeout(2500);
  expect(await page.getByTestId("feed-item").count()).toBe(frozen);
  await page.getByRole("button", { name: "Resume" }).click();
  await expect.poll(async () => page.getByTestId("feed-item").count()).toBeGreaterThan(frozen);

  // links list + create dialog validation then success
  await page.getByRole("link", { name: "Links", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Links" })).toBeVisible();
  await expect(page.getByRole("link", { name: "/spring-sale" })).toBeVisible();
  await page.getByRole("button", { name: "Create link" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Create link" }).click();
  await expect(dialog.getByText("Required")).toBeVisible();
  await dialog.getByLabel("Destination URL").fill("not-a-url");
  await dialog.getByLabel("Slug").fill("a!");
  await dialog.getByRole("button", { name: "Create link" }).click();
  await expect(dialog.getByText(/full URL/)).toBeVisible();
  await expect(dialog.getByText(/3-64 characters/)).toBeVisible();
  await dialog.getByLabel("Destination URL").fill("https://shop.example.com/e2e?aff=77");
  await dialog.getByLabel("Slug").fill("spring-sale");
  await dialog.getByRole("button", { name: "Create link" }).click();
  await expect(dialog.getByText("This slug is already taken")).toBeVisible();
  await dialog.getByLabel("Slug").fill("e2e-link");
  await dialog.getByLabel("Title").fill("E2E link");
  await dialog.getByRole("button", { name: "Create link" }).click();

  // link detail
  await expect(page).toHaveURL(/\/links\/[^/]+$/);
  await expect(page.getByRole("heading", { name: "E2E link" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Targeting rules" })).toBeVisible();
  await page.getByLabel("When a bot is detected").selectOption("block");
  await expect(page.getByText(/not recommended for marketing links/)).toBeVisible();
  await page.getByLabel("When a bot is detected").selectOption("decoy");
  await page.getByLabel("Title").fill("E2E link renamed");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "E2E link renamed" })).toBeVisible();
  await expect(page.getByRole("img", { name: /QR code/ })).toBeVisible();
});

test("decision log Why? view, whitelist and domains", async ({ page }) => {
  await login(page);
  await page.goto("/links");
  await page.getByRole("link", { name: "/spring-sale" }).click();
  await expect(page.getByRole("heading", { name: "Decision log" })).toBeVisible();
  await page.getByRole("button", { name: "Why?" }).first().click();
  await expect(page.getByTestId("decision-why")).toBeVisible();
  await expect(page.getByText("Layer totals")).toBeVisible();

  await page.goto("/whitelist");
  await expect(page.getByText("Changes take effect at the edge within 30 s.")).toBeVisible();
  await page.getByLabel("IP address or CIDR").fill("999.1.1.1");
  await page.getByRole("button", { name: "Add to whitelist" }).click();
  await expect(page.getByText("Octets must be 0-255")).toBeVisible();
  await page.getByLabel("IP address or CIDR").fill("192.0.2.0/24");
  await page.getByRole("button", { name: "Add to whitelist" }).click();
  await expect(page.getByRole("cell", { name: "192.0.2.0/24", exact: true })).toBeVisible();

  await page.goto("/domains");
  await expect(page.getByText("_antibot-verify.link.studio.example").first()).toBeVisible();
  await page.getByRole("button", { name: "Verify" }).first().click();

  await page.goto("/abuse");
  await expect(page.getByRole("heading", { name: "Abuse reports" })).toBeVisible();
  await expect(page.getByText("https://go.example.test/affiliate-9")).toBeVisible();
});
