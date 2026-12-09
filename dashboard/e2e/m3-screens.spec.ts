import { expect, test, type Page } from "@playwright/test";

// One screenshot per new M3 page (headless Chromium), written to test/screenshots/m3/.
const out = "test/screenshots/m3";
const PASSWORD = "correct-horse-battery";

test.use({ viewport: { width: 1360, height: 900 } });

async function login(page: Page, email: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}
async function theme(page: Page, t: "light" | "dark") {
  await page.evaluate((v) => {
    document.documentElement.dataset.theme = v;
  }, t);
  await page.waitForTimeout(250);
}

test("capture M3 screenshots @screens", async ({ page }) => {
  test.setTimeout(240_000);
  await login(page, "alice@example.com");
  await theme(page, "light");

  // overview with the M3 KPIs
  await expect(page.getByTestId("kpi-Click quality")).toBeVisible();
  await page.locator(".recharts-area").first().waitFor();
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${out}/overview-m3-kpis.png`, fullPage: true });

  // link form: protection (challenge type), tracking with the beacon snippet, canary warning
  await page.goto("/links");
  await page.getByRole("link", { name: "/spring-sale" }).click();
  await expect(page.getByTestId("tracking-section")).toBeVisible();
  await page.getByLabel("Challenge type").selectOption("interactive");
  await page.getByLabel("Canary link").check();
  await page.getByTestId("tracking-section").scrollIntoViewIfNeeded();
  await page.waitForTimeout(300);
  await page.screenshot({ path: `${out}/link-form-tracking-canary.png` });

  // why: challenge phase, beacon, shadow model
  await page.goto("/links");
  await page.getByRole("link", { name: "/launch-event" }).click();
  const rows = page.locator("tbody tr").filter({ has: page.getByRole("button", { name: "Why?" }) });
  await expect(rows).toHaveCount(3);
  await rows.nth(2).getByRole("button", { name: "Why?" }).click();
  const why = page.getByTestId("decision-why");
  await expect(why.getByTestId("phase-challenge")).toBeVisible();
  await page.getByRole("heading", { name: "Decision log" }).scrollIntoViewIfNeeded();
  await page.waitForTimeout(300);
  await page.screenshot({ path: `${out}/decision-log-why-m3.png`, fullPage: true });

  // signals with layers 6-8 and challenge phase
  await page.goto("/signals");
  await expect(page.getByTestId("signal-row").first()).toBeVisible();
  await page.getByLabel("Layer").selectOption("6");
  await page.waitForTimeout(250);
  await page.screenshot({ path: `${out}/signals-l6.png` });

  // conversions
  await page.goto("/conversions");
  await expect(page.getByTestId("bot-conversion").first()).toBeVisible();
  await page.screenshot({ path: `${out}/conversions.png`, fullPage: true });

  // alerts (with a test-send result)
  await page.goto("/alerts");
  await expect(page.getByTestId("rule-row")).toHaveCount(3);
  await page.getByRole("button", { name: "Send test to On-call Telegram" }).click();
  await expect(page.getByTestId("test-result")).toBeVisible();
  await page.screenshot({ path: `${out}/alerts.png`, fullPage: true });
  await page.getByRole("button", { name: "New rule" }).first().click();
  await page.getByRole("dialog").getByLabel("Type").selectOption("traffic_spike");
  await page.getByRole("dialog").screenshot({ path: `${out}/alerts-rule-form.png` });
  await page.keyboard.press("Escape");

  // credential abuse
  await page.goto("/credential-abuse");
  await expect(page.getByTestId("flag-row").first()).toBeVisible();
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${out}/credential-abuse.png`, fullPage: true });
  await theme(page, "dark");
  await page.screenshot({ path: `${out}/credential-abuse-dark.png`, fullPage: true });

  // alerts read-only for a viewer
  await page.getByRole("button", { name: "Sign out" }).click();
  await login(page, "erin@example.com");
  await page.goto("/alerts");
  await expect(page.getByText("You have read-only access")).toBeVisible();
  await page.screenshot({ path: `${out}/alerts-viewer-readonly.png` });

  // models (platform admin)
  await page.getByRole("button", { name: "Sign out" }).click();
  await login(page, "admin@example.com");
  await theme(page, "light");
  await page.goto("/admin/models");
  const card = page.getByTestId("model-card").first();
  await expect(card).toBeVisible();
  await card.getByRole("button", { name: /Load shadow metrics/ }).click();
  await expect(card.getByTestId("shadow-metrics")).toBeVisible();
  await page.screenshot({ path: `${out}/models.png`, fullPage: true });
  await card.getByRole("button", { name: /^Activate/ }).click();
  const d = page.getByRole("dialog");
  await d.getByRole("radio", { name: "Active" }).click();
  await d.getByLabel("Organisations").fill("org-1");
  await d.getByRole("button", { name: "Continue" }).click();
  await expect(d.getByTestId("activate-confirm")).toBeVisible();
  await d.screenshot({ path: `${out}/models-activate-confirm.png` });
});
