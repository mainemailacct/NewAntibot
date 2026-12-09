import { expect, test, type Page } from "@playwright/test";

const out = "docs/screenshots";
const PASSWORD = "correct-horse-battery";

test.use({ viewport: { width: 1360, height: 900 } });

async function login(page: Page, email: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
}
async function theme(page: Page, t: "light" | "dark") {
  await page.evaluate((v) => {
    document.documentElement.dataset.theme = v;
  }, t);
  await page.waitForTimeout(250);
}

test("capture screenshots @screens", async ({ page }) => {
  test.setTimeout(240_000);
  await login(page, "alice@example.com");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect.poll(async () => page.getByTestId("feed-item").count(), { timeout: 20_000 }).toBeGreaterThanOrEqual(6);
  await expect.poll(async () => page.getByTestId("feed-phases").filter({ hasText: "→" }).count(), { timeout: 40_000 }).toBeGreaterThanOrEqual(2);
  await page.locator(".recharts-area").first().waitFor();
  await page.waitForTimeout(500);

  // 1 overview: KPIs (incl. Unresolved), export, categories, grouped live feed
  await theme(page, "light");
  await page.screenshot({ path: `${out}/overview-light.png`, fullPage: true });
  await theme(page, "dark");
  await page.screenshot({ path: `${out}/overview-dark.png`, fullPage: true });
  await page.getByRole("button", { name: "About Unresolved" }).focus();
  await page.waitForTimeout(200);
  await page.screenshot({ path: `${out}/overview-kpi-tooltip.png`, clip: { x: 0, y: 60, width: 1360, height: 300 } });
  const feed = page.getByLabel("Live threat feed");
  await feed.scrollIntoViewIfNeeded();
  await feed.screenshot({ path: `${out}/live-feed-dark.png` });
  await theme(page, "light");
  await feed.screenshot({ path: `${out}/live-feed-light.png` });

  // 2 link detail: sensor + overrides, per-link analytics, two-phase Why?
  await page.goto("/links");
  await page.getByRole("link", { name: "/affiliate-9" }).click();
  await expect(page.getByTestId("overrides-editor")).toBeVisible();
  await page.getByTestId("overrides-editor").getByLabel("Search signals").fill("webdriver");
  await expect(page.getByRole("list", { name: "Matching signals" })).toBeVisible();
  await page.getByTestId("sensor-section").scrollIntoViewIfNeeded();
  await page.screenshot({ path: `${out}/link-sensor-overrides.png` });
  await page.getByLabel("Challenge type").selectOption("none");
  await page.getByTestId("sensor-section").screenshot({ path: `${out}/link-sensor-none-note.png` });

  await page.goto("/links");
  await page.getByRole("link", { name: "/spring-sale" }).click();
  await expect(page.getByRole("heading", { name: "Decision log" })).toBeVisible();
  await page.getByRole("heading", { name: "Link analytics" }).scrollIntoViewIfNeeded();
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${out}/link-analytics-unresolved.png` });
  const row = page.locator("tbody tr", { has: page.getByLabel("then") }).first();
  await row.getByRole("button", { name: "Why?" }).click();
  const why = page.getByTestId("decision-why");
  await expect(why.getByTestId("phase-sensor").getByTestId("device-hash")).toBeVisible();
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${out}/link-detail-why-light.png`, fullPage: true });
  await why.scrollIntoViewIfNeeded();
  await page.screenshot({ path: `${out}/link-detail-why-viewport.png` });
  await why.getByRole("radio", { name: "Bot" }).click();
  await why.getByLabel("Note (optional)").fill("Confirmed click farm");
  await why.getByRole("button", { name: "Save label" }).click();
  await expect(why.getByRole("status")).toBeVisible();
  await why.screenshot({ path: `${out}/why-two-phases-label.png` });
  await theme(page, "dark");
  await why.screenshot({ path: `${out}/why-two-phases-dark.png` });
  await theme(page, "light");

  // 3 signals page
  await page.goto("/signals");
  await expect(page.getByTestId("signal-row").first()).toBeVisible();
  await page.getByTestId("signal-row").first().getByRole("button").click();
  await page.screenshot({ path: `${out}/signals-light.png`, fullPage: true });
  await page.getByLabel("Layer").selectOption("3");
  await page.getByLabel("Phase").selectOption("sensor");
  await theme(page, "dark");
  await page.screenshot({ path: `${out}/signals-dark-l3-sensor.png`, fullPage: true });
  await theme(page, "light");

  // 4 API keys
  await page.goto("/api-keys");
  await page.screenshot({ path: `${out}/api-keys-list.png` });
  await page.getByRole("button", { name: "Create API key" }).first().click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel("Name").fill("Deploy pipeline");
  await dlg.getByLabel("links:read").check();
  await dlg.getByLabel("analytics:read").check();
  await dlg.screenshot({ path: `${out}/api-keys-create.png` });
  await dlg.getByRole("button", { name: "Create key" }).click();
  await expect(page.getByTestId("new-key-value")).toBeVisible();
  await page.getByRole("dialog").screenshot({ path: `${out}/api-keys-created-once.png` });
  await page.getByRole("button", { name: "I have copied it" }).click();

  // 5 members
  await page.goto("/members");
  await expect(page.getByRole("cell", { name: /^Carol Dubois/ })).toBeVisible();
  await page.screenshot({ path: `${out}/members.png` });
  await page.getByRole("button", { name: "Invite member" }).click();
  const inv = page.getByRole("dialog");
  await inv.getByLabel("Email").fill("nina@example.com");
  await inv.getByLabel("Name").fill("Nina Newbie");
  await inv.getByLabel("Role").selectOption("member");
  await inv.getByRole("button", { name: "Create invitation" }).click();
  await expect(page.getByTestId("invite-url")).toBeVisible();
  const url = (await page.getByTestId("invite-url").textContent())!;
  await page.getByRole("dialog").screenshot({ path: `${out}/members-invite-link.png` });
  await page.getByRole("button", { name: "Done" }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.goto(`/accept-invite${new URL(url).search}`);
  await page.getByLabel("Your name").fill("Nina Newbie");
  await expect(page.getByRole("button", { name: "Accept invitation" })).toBeVisible();
  await page.screenshot({ path: `${out}/accept-invite.png` });

  // 6 viewer (RBAC)
  await login(page, "erin@example.com");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await page.goto("/members");
  await expect(page.getByText("Owners and admins only")).toBeVisible();
  await page.screenshot({ path: `${out}/members-viewer-denied.png` });
  await page.getByRole("button", { name: "Sign out" }).click();

  // 7 TOTP: enrol, recovery codes, two-step sign-in
  await login(page, "dave@example.com");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await page.goto("/security");
  await page.getByRole("button", { name: "Set up two-step verification" }).click();
  await expect(page.getByRole("img", { name: /QR code/ })).toBeVisible();
  await page.screenshot({ path: `${out}/security-totp-setup.png` });
  await page.getByLabel("Verification code").fill("123456");
  await page.getByRole("button", { name: "Turn on" }).click();
  await expect(page.getByTestId("recovery-codes")).toBeVisible();
  await page.screenshot({ path: `${out}/security-recovery-codes.png` });
  await page.getByRole("button", { name: "I have saved them" }).click();
  await page.screenshot({ path: `${out}/security-enabled.png` });
  await page.getByRole("button", { name: "Sign out" }).click();
  await login(page, "dave@example.com");
  await expect(page.getByRole("heading", { name: "Two-step verification" })).toBeVisible();
  await page.getByLabel("Authentication code").fill("111111");
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "not valid" })).toBeVisible();
  await page.screenshot({ path: `${out}/login-totp.png` });

  // 8 platform admin
  await page.getByRole("button", { name: "Back to sign in" }).click();
  await login(page, "admin@example.com");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await page.getByRole("link", { name: "Platform abuse" }).click();
  await expect(page.getByText("https://go.example.test/affiliate-9")).toBeVisible();
  await page.screenshot({ path: `${out}/platform-abuse.png` });
});
