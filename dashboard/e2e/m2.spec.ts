import { expect, test, type Page } from "@playwright/test";

const PASSWORD = "correct-horse-battery";

async function login(page: Page, email = "alice@example.com") {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}
async function logout(page: Page) {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);
}

test("TOTP enrolment, recovery codes shown once, two-step login", async ({ page }) => {
  await login(page, "dave@example.com");
  await page.goto("/security");
  await page.getByRole("button", { name: "Set up two-step verification" }).click();
  await expect(page.getByRole("img", { name: /QR code/ })).toBeVisible();
  await expect(page.getByTestId("totp-secret")).not.toBeEmpty();
  await page.getByLabel("Verification code").fill("000000");
  await page.getByRole("button", { name: "Turn on" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "not valid" })).toBeVisible();
  await page.getByLabel("Verification code").fill("123456");
  await page.getByRole("button", { name: "Turn on" }).click();
  const codes = page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem");
  await expect(codes).toHaveCount(10);
  const first = (await codes.first().textContent())!.trim();
  const second = (await codes.nth(1).textContent())!.trim();
  await expect(page.getByRole("button", { name: /Download/ })).toBeVisible();
  await page.getByRole("button", { name: "I have saved them" }).click();
  await expect(page.getByText("Two-step verification is on")).toBeVisible();
  await expect(page.getByTestId("recovery-codes")).toHaveCount(0);

  // sign in again: password step, then the second step with a wrong code, the code, and a recovery code
  await logout(page);
  await page.getByLabel("Email").fill("dave@example.com");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Two-step verification" })).toBeVisible();
  await page.getByLabel("Authentication code").fill("111111");
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "not valid" })).toBeVisible();
  await page.getByLabel("Authentication code").fill("123456");
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();

  // a recovery code works once
  await logout(page);
  await page.getByLabel("Email").fill("dave@example.com");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "Use a recovery code" }).click();
  await page.getByLabel("Recovery code").fill(first);
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();

  // the state comes from /auth/me; disable with another recovery code
  await page.goto("/security");
  await expect(page.getByText("Two-step verification is on")).toBeVisible();
  await page.getByRole("button", { name: "Use a recovery code" }).click();
  await page.getByLabel("Recovery code").fill(second);
  await page.getByRole("button", { name: "Turn off two-step verification" }).click();
  await expect(page.getByRole("button", { name: "Set up two-step verification" })).toBeVisible();
});

test("API key create (shown once) and revoke", async ({ page }) => {
  await login(page);
  await page.goto("/api-keys");
  await expect(page.getByRole("cell", { name: "Reporting script", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Create API key" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Create key" }).click();
  await expect(dialog.getByText("Required")).toBeVisible();
  await expect(dialog.getByText("Choose at least one scope")).toBeVisible();
  await dialog.getByLabel("Name").fill("E2E key");
  await dialog.getByLabel("links:read").check();
  await dialog.getByLabel("analytics:read").check();
  await dialog.getByRole("button", { name: "Create key" }).click();
  const key = page.getByTestId("new-key-value");
  await expect(key).toHaveText(/^ab_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}$/);
  await page.getByRole("button", { name: "I have copied it" }).click();
  const row = page.getByRole("row", { name: /E2E key/ });
  await expect(row).toContainText("links:read");
  await expect(row).toContainText("Never");
  await row.getByRole("button", { name: "Revoke E2E key" }).click();
  await row.getByRole("button", { name: "Confirm revoke E2E key" }).click();
  await expect(page.getByRole("cell", { name: "E2E key", exact: true })).toHaveCount(0);
});

test("invite a member, accept the invite, RBAC", async ({ page }) => {
  await login(page);
  await page.goto("/members");
  await expect(page.getByRole("cell", { name: /^Carol Dubois/ })).toBeVisible();
  await page.getByRole("button", { name: "Invite member" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Email").fill("newbie@example.com");
  await dialog.getByLabel("Name").fill("Nina Newbie");
  await dialog.getByLabel("Role").selectOption("viewer");
  await dialog.getByRole("button", { name: "Create invitation" }).click();
  const url = (await page.getByTestId("invite-url").textContent())!;
  await expect(url).toContain("/accept-invite?token=");
  await page.getByRole("button", { name: "Done" }).click();
  await expect(page.getByRole("row", { name: /Nina Newbie/ })).toContainText("Invited");

  // change a role, and the API refuses to demote the last owner (alice is not the only owner, dave is: still 2)
  await page.getByLabel("Role of Carol Dubois").selectOption("admin");
  await expect(page.getByLabel("Role of Carol Dubois")).toHaveValue("admin");

  await logout(page);
  const u = new URL(url);
  await page.goto(`/accept-invite${u.search}`);
  await page.getByRole("button", { name: "Accept invitation" }).click();
  await expect(page.getByText("Use at least 10 characters")).toBeVisible();
  await page.getByLabel("Your name").fill("Nina Newbie");
  await page.getByLabel("Password").fill("a-long-enough-password");
  await page.getByRole("button", { name: "Accept invitation" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await logout(page);

  // the link works once
  await page.goto(`/accept-invite${u.search}`);
  await page.getByLabel("Your name").fill("Again");
  await page.getByLabel("Password").fill("a-long-enough-password");
  await page.getByRole("button", { name: "Accept invitation" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "already been used" })).toBeVisible();

  // a viewer sees no admin pages and cannot label
  await login(page, "erin@example.com");
  await expect(page.getByRole("link", { name: "Abuse", exact: true })).toHaveCount(0);
  await page.goto("/members");
  await expect(page.getByText("Owners and admins only")).toBeVisible();
  await page.goto("/api-keys");
  await expect(page.getByText("Owners and admins only")).toBeVisible();
});

test("link sensor and signal overrides editor", async ({ page }) => {
  await login(page);
  await page.goto("/links");
  await page.getByRole("link", { name: "/affiliate-9" }).click();
  await expect(page.getByTestId("sensor-section")).toContainText("Every visitor without a valid clearance");

  // explanations per mode and the "None" note
  await page.getByRole("radio", { name: "Adaptive" }).click();
  await expect(page.getByTestId("sensor-section")).toContainText("uncertain");
  await page.getByLabel("Challenge type").selectOption("none");
  await expect(page.getByText(/turns the sensor off/)).toBeVisible();
  await page.getByLabel("Challenge type").selectOption("invisible");

  // existing overrides are loaded; add, validate, save, persist
  const editor = page.getByTestId("overrides-editor");
  await expect(editor.getByLabel("Weight for l5.tz.geo_mismatch")).toHaveValue("0.5");
  await expect(editor.getByText("l4.webrtc.ip_mismatch")).toBeVisible();
  await editor.getByLabel("Search signals").fill("webdriver");
  await editor.getByRole("button", { name: "Set weight for l3.auto.webdriver" }).click();
  const w = editor.getByLabel("Weight for l3.auto.webdriver");
  await w.fill("9");
  await expect(editor.getByText(/between -5 and 5/).first()).toBeVisible();
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Fix the highlighted fields before saving.")).toBeVisible();
  await w.fill("2.5");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("radio", { name: "Adaptive" })).toHaveAttribute("aria-checked", "true");
  await expect(page.getByLabel("Weight for l3.auto.webdriver")).toHaveValue("2.5");

  // reset everything and restore the original sensor mode
  await page.getByRole("button", { name: "Reset all overrides" }).click();
  await page.getByRole("radio", { name: "Always" }).click();
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  await page.reload();
  await page.getByText("Advanced: signal overrides").click();
  await expect(page.getByText("No overrides.")).toBeVisible();
});

test("Why? shows request and sensor phases; label submit; unresolved/sensor KPIs", async ({ page }) => {
  await login(page);
  await page.goto("/links");
  await page.getByRole("link", { name: "/spring-sale" }).click();
  await expect(page.getByTestId("kpi-Unresolved")).not.toHaveText("");
  await expect(page.getByTestId("kpi-Unresolved").locator("xpath=..")).toContainText("sensor-checked");
  const twoPhase = page.locator("tbody tr", { has: page.getByLabel("then") }).first();
  await twoPhase.getByRole("button", { name: "Why?" }).click();
  const why = page.getByTestId("decision-why");
  await expect(why.getByTestId("phase-request")).toBeVisible();
  await expect(why.getByTestId("phase-sensor")).toBeVisible();
  await expect(why.getByTestId("phase-sensor").getByTestId("device-hash")).toContainText("…");
  await expect(why.getByTestId("phase-sensor").getByTestId("sensor-ms")).toContainText("ms");
  await expect(why.getByTestId("phase-request").getByText(/^L\d /).first()).toBeVisible();
  await expect(why.getByTestId("phase-sensor").getByText(/^L[345] /).first()).toBeVisible();

  await why.getByRole("radio", { name: "Bot" }).click();
  await why.getByLabel("Note (optional)").fill("e2e ground truth");
  await why.getByRole("button", { name: "Save label" }).click();
  await expect(why.getByRole("status")).toHaveText("Labelled as Bot.");
});

test("overview KPIs, export links, live feed groups both phases, signals page", async ({ page }) => {
  await login(page);
  for (const k of ["Clicks", "Human verified", "Bots", "Challenged", "Unresolved"]) await expect(page.getByTestId(`kpi-${k}`)).not.toHaveText("");
  await page.getByRole("button", { name: "About Unresolved" }).focus();
  await expect(page.getByRole("tooltip").filter({ hasText: "never reported back" })).toBeVisible();
  await expect(page.getByTestId("export-csv")).toHaveAttribute("href", /\/api\/analytics\/export\?format=csv&from=.*&to=/);
  await expect(page.getByTestId("export-json")).toHaveAttribute("href", /format=json/);
  const res = await page.request.get((await page.getByTestId("export-csv").getAttribute("href"))!);
  expect(res.status()).toBe(200);
  expect(await res.text()).toContain("device_hash");

  // one row per request, with phase 1 -> sensor result
  await expect.poll(async () => page.getByTestId("feed-phases").filter({ hasText: "→" }).count(), { timeout: 30_000 }).toBeGreaterThanOrEqual(1);
  const ids = await page.getByTestId("feed-item").evaluateAll((els) => els.map((e) => e.getAttribute("data-request-id")));
  expect(new Set(ids).size).toBe(ids.length);

  await page.getByRole("link", { name: "Signals", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signals", exact: true })).toBeVisible();
  await expect(page.getByTestId("signal-row").first()).toBeVisible();
  const all = await page.getByTestId("signal-row").count();
  await page.getByLabel("Layer").selectOption("3");
  const l3 = await page.getByTestId("signal-row").count();
  expect(l3).toBeGreaterThan(0);
  expect(l3).toBeLessThan(all);
  await page.getByLabel("Phase").selectOption("request");
  await expect(page.getByText("No signals match")).toBeVisible(); // layer 3 only fires in the sensor phase
  await page.getByLabel("Phase").selectOption("sensor");
  await page.getByTestId("signal-row").first().getByRole("button").click();
  await expect(page.getByText(/Default weight/)).toBeVisible();
});

test("platform admin abuse triage is only visible to platform admins", async ({ page }) => {
  await login(page);
  await expect(page.getByRole("link", { name: "Platform abuse" })).toHaveCount(0);
  await page.goto("/admin/abuse");
  await expect(page.getByText("Platform administrators only")).toBeVisible();
  await logout(page);

  await login(page, "admin@example.com");
  await page.getByRole("link", { name: "Platform abuse" }).click();
  await expect(page.getByRole("heading", { name: "Platform abuse triage" })).toBeVisible();
  await expect(page.getByText("https://go.example.test/affiliate-9")).toBeVisible();
  await expect(page.getByTestId("report-org").first()).toContainText("9b2f7d54");
  await page.getByLabel("Filter by host").fill("evil.example.net"); // server-side exact host filter
  await expect(page.getByText("https://go.example.test/affiliate-9")).toHaveCount(0);
  await expect(page.getByText("https://evil.example.net/login")).toBeVisible();
  await expect(page.getByTestId("report-org")).toContainText("Unknown link");
  await page.getByLabel("Filter by host").fill("go.example.test");
  await expect(page.getByText("https://evil.example.net/login")).toHaveCount(0);
  await page.getByRole("row", { name: /tiktok-bio/ }).getByRole("button", { name: "Take down" }).click();
  await expect(page.getByText("https://go.example.test/tiktok-bio")).toHaveCount(0); // open filter: it left the list
  await page.getByLabel("Filter by host").fill("");
  await page.getByLabel("Filter by status").selectOption("actioned");
  await expect(page.getByText("https://go.example.test/tiktok-bio")).toBeVisible();
});
