import { expect, test, type Page } from "@playwright/test";

// Milestone 3 page tests against the mock API (headless Chromium, see playwright.config.ts).
const PASSWORD = "correct-horse-battery";

async function login(page: Page, email = "alice@example.com") {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}

const nav = (page: Page) => page.getByRole("navigation", { name: "Main" });

async function openLink(page: Page, slug: string) {
  await page.goto("/links");
  await page.getByRole("link", { name: `/${slug}` }).click();
  await expect(page.getByRole("heading", { name: "Link analytics" })).toBeVisible();
}

test("create link: challenge default follows the mode, interactive note, canary warning, beacon snippet", async ({ page }) => {
  await login(page);
  await page.goto("/links");
  await page.getByRole("button", { name: "Create link" }).first().click();
  const d = page.getByRole("dialog");
  await expect(d.getByLabel("Challenge type")).toHaveValue("pow");
  await d.getByRole("radio", { name: "Permissive" }).click();
  await expect(d.getByLabel("Challenge type")).toHaveValue("invisible");
  await d.getByRole("radio", { name: "Strict" }).click();
  await expect(d.getByLabel("Challenge type")).toHaveValue("pow");
  await d.getByLabel("Challenge type").selectOption("interactive");
  await expect(d.getByText("AB_INTERACTIVE_ENABLED=1")).toBeVisible();
  await d.getByRole("radio", { name: "Permissive" }).click();
  await expect(d.getByLabel("Challenge type")).toHaveValue("interactive"); // an explicit choice is kept
  await expect(d.getByText("Permissive links never show the puzzle")).toBeVisible();

  await d.getByText("Tracking and canary (optional)").click();
  await d.getByLabel("Canary link").check();
  await expect(d.getByText("Every click on this link is treated as a bot")).toBeVisible();
  await d.getByLabel("Landing-page beacon").check();
  await expect(d.getByTestId("beacon-snippet")).toContainText("/__ab/b.js");
  await d.getByLabel("Click id parameter name").fill("Bad Name");
  await d.getByLabel("Destination URL").fill("https://shop.example.com/m3");
  await d.getByLabel("Slug").fill("m3-created");
  await d.getByRole("button", { name: "Create link" }).click();
  await expect(d.getByText(/lowercase letters, digits or underscore/)).toBeVisible();
  await d.getByLabel("Click id parameter name").fill("cid");
  await d.getByRole("button", { name: "Create link" }).click();
  await expect(page.getByRole("heading", { name: "Link analytics" })).toBeVisible();
  // stored with the chosen values
  await expect(page.getByLabel("Canary link")).toBeChecked();
  await expect(page.getByLabel("Click id parameter name")).toHaveValue("cid");
  await expect(page.getByLabel("Landing-page beacon")).toBeChecked();
});

test("link detail: tracking snippet uses the edge origin and param name, saved values persist", async ({ page }) => {
  await login(page);
  await openLink(page, "spring-sale");
  const sec = page.getByTestId("tracking-section");
  await expect(page.getByLabel("Landing-page beacon")).toBeChecked();
  await expect(sec.getByTestId("beacon-snippet")).toHaveText('<script src="https://go.example.test/__ab/b.js" async data-param="ab_cid"></script>');
  await expect(sec.getByTestId("beacon-csp")).toHaveText("script-src https://go.example.test; connect-src https://go.example.test");
  await expect(sec.getByTestId("beacon-privacy")).toContainText("No raw coordinates");
  await sec.getByLabel("Click id parameter name").fill("clk");
  await expect(sec.getByTestId("beacon-snippet")).toContainText('data-param="clk"');
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  await page.reload();
  await expect(page.getByLabel("Click id parameter name")).toHaveValue("clk");
  await expect(page.getByTestId("link-conversions")).toBeVisible();
  await expect(page.getByTestId("link-conversions").getByTestId("kpi-Conversions")).not.toBeEmpty();
});

test("overview and link analytics show the M3 KPIs; click quality hidden when null", async ({ page }) => {
  await login(page);
  const k = page.getByTestId("m3-kpis");
  await expect(k.getByTestId("kpi-Challenge pass rate")).toContainText("%");
  await expect(k.getByTestId("kpi-Honeypot hits")).not.toBeEmpty();
  await expect(k.getByTestId("kpi-Canary hits")).not.toBeEmpty();
  await expect(k.getByTestId("kpi-Click quality")).toContainText("72");
  await expect(page.getByTestId("click-quality-buckets")).toBeVisible();
  await openLink(page, "press-kit"); // no beacon: the API sends clickQuality null
  await expect(page.getByTestId("m3-kpis").getByTestId("kpi-Challenge pass rate")).toBeVisible();
  await expect(page.getByTestId("kpi-Click quality")).toHaveCount(0);
});

test("decision log shows every phase; Why? has the challenge phase, beacon, shadow and applied model", async ({ page }) => {
  await login(page);
  await openLink(page, "launch-event");
  const rows = page.locator("tbody tr").filter({ has: page.getByRole("button", { name: "Why?" }) });
  await expect(rows).toHaveCount(3);
  // newest-first order of the mock: canary, failed PoW, passed PoW
  await expect(rows.nth(2).getByTestId("phase-chips").getByRole("listitem")).toHaveText(["Request", "Sensor", "Challenge", "Honeypot", "Beacon"]);
  await expect(rows.nth(2).getByTestId("row-facts")).toContainText("kid Zk3x9QmP");
  await expect(rows.nth(2).getByTestId("row-facts")).toContainText("PoW 820 ms");
  await expect(rows.nth(2).getByTestId("row-facts")).toContainText("model +0.82 (shadow)");

  await rows.nth(2).getByRole("button", { name: "Why?" }).click();
  const why = page.getByTestId("decision-why");
  const chal = why.getByTestId("phase-challenge");
  await expect(chal.getByTestId("pow-result")).toContainText("Solved");
  await expect(chal.getByTestId("pow-ms")).toHaveText("820 ms");
  await expect(chal.getByText("L6 Behavior")).toBeVisible();
  await expect(chal.getByText("L8 Application")).toBeVisible();
  await expect(why.getByTestId("phase-sensor").getByTestId("kid")).toHaveText("Zk3x9QmPaLw0Vb12cdEfGh");
  await expect(why.getByTestId("ml-model-value")).toHaveText("would have added +0.82");
  await expect(why.getByTestId("phase-beacon")).toContainText("behaviour score 81.5");
  await expect(why.getByTestId("honeypot-note")).toBeVisible();
  await expect(why.getByTestId("why-action")).toHaveText("Allowed");

  await rows.nth(2).getByRole("button", { name: "Why?" }).click();
  await rows.nth(1).getByRole("button", { name: "Why?" }).click();
  const why2 = page.getByTestId("decision-why");
  await expect(why2.getByTestId("pow-result")).toContainText("Failed");
  await expect(why2.getByTestId("ml-model-value")).toHaveText("+1.40");
  await expect(why2.getByTestId("phase-beacon")).toHaveCount(0);
  await expect(why2.getByText("L0")).toHaveCount(0);
});

test("signals page offers layers 6-8 and the challenge and beacon phases", async ({ page }) => {
  await login(page);
  await page.goto("/signals");
  await expect(page.getByTestId("signal-row").first()).toBeVisible();
  await page.getByLabel("Layer").selectOption("6");
  await expect(page.getByTestId("signal-row").first()).toContainText("L6");
  await expect(page.getByText("Straight-line pointer paths")).toBeVisible();
  await page.getByLabel("Layer").selectOption("8");
  await expect(page.getByText("Honeypot link followed")).toBeVisible();
  await page.getByLabel("Layer").selectOption("all");
  await page.getByLabel("Phase").selectOption("challenge");
  await expect(page.getByText("Proof of work failed")).toBeVisible();
  await page.getByLabel("Phase").selectOption("beacon");
  await expect(page.getByText("Natural human input")).toBeVisible();
  await page.getByLabel("Phase").selectOption("all");
  await page.getByLabel("Search signals").fill("honeypot");
  await page.locator('[id="l8.honeypot.hit"]').getByRole("button").click();
  await expect(page.getByTestId("phase-hits-beacon")).toHaveText("0");
  await expect(page.getByTestId("phase-hits-challenge")).not.toHaveText("0");
});

test("conversions page: KPIs, rate by verdict, link filter and bot conversions", async ({ page }) => {
  await login(page);
  await nav(page).getByRole("link", { name: "Conversions" }).click();
  await expect(page.getByRole("heading", { name: "Conversions", exact: true })).toBeVisible();
  await expect(page.getByTestId("kpi-Bot conversions")).not.toBeEmpty();
  await expect(page.getByTestId("verdict-human")).toContainText("4.1%");
  await expect(page.getByTestId("verdict-bot")).toBeVisible();
  await expect(page.getByTestId("bot-conversion").first()).toContainText("CHF");
  await expect(page.getByRole("table", { name: "Conversions by link" })).toBeVisible();
  await page.getByLabel("Link", { exact: true }).selectOption({ label: "Spring campaign" });
  await expect(page.getByRole("table", { name: "Conversions by link" })).toHaveCount(0);
  await expect(page.getByTestId("verdict-human")).toBeVisible();
});

test("alerts: owner manages channels and rules (secret shown once, test-send, history)", async ({ page }) => {
  await login(page);
  await nav(page).getByRole("link", { name: "Alerts" }).click();
  await expect(page.getByRole("heading", { name: "Alerts" })).toBeVisible();
  await expect(page.getByTestId("rule-row")).toHaveCount(3);
  await expect(page.getByTestId("channel-row")).toHaveCount(2);

  // test-send: webhook delivered, telegram failed
  await page.getByRole("button", { name: "Send test to Ops webhook" }).click();
  await expect(page.getByTestId("test-result").first()).toContainText("delivered");
  await page.getByRole("button", { name: "Send test to On-call Telegram" }).click();
  await expect(page.getByTestId("test-result").nth(1)).toContainText("not delivered");
  await expect(page.getByTestId("test-result").nth(1)).toContainText("HTTP 401");

  // new webhook: http refused client side, https without a secret generates one that is shown once
  await page.getByRole("button", { name: "Add channel" }).first().click();
  let d = page.getByRole("dialog");
  await d.getByLabel("Name").fill("Backup hook");
  await d.getByLabel("Webhook URL").fill("http://hooks.example.com/x");
  await d.getByRole("button", { name: "Add channel" }).click();
  await expect(d.getByText("Webhook URLs must use HTTPS")).toBeVisible();
  await d.getByLabel("Webhook URL").fill("https://hooks.example.com/backup");
  await d.getByRole("button", { name: "Add channel" }).click();
  await expect(page.getByTestId("new-secret-value")).toHaveText(/^whsec_[0-9a-f]{32}$/);
  await page.getByRole("button", { name: "I have copied it" }).click();
  await expect(page.getByTestId("channel-row")).toHaveCount(3);
  await expect(page.getByText("Signing secret set").first()).toBeVisible();

  // new rule with a validation error first
  await page.getByRole("button", { name: "New rule" }).first().click();
  d = page.getByRole("dialog");
  await d.getByRole("button", { name: "Create rule" }).click();
  await expect(d.getByText("Required")).toBeVisible();
  await d.getByLabel("Name").fill("Challenge failures");
  await d.getByLabel("Type").selectOption("challenge_fail_spike");
  await d.getByLabel("Count").fill("0");
  await d.getByRole("button", { name: "Create rule" }).click();
  await expect(d.getByText("At least 1")).toBeVisible();
  await d.getByLabel("Count").fill("30");
  await d.getByLabel("Backup hook (webhook)").check();
  await d.getByRole("button", { name: "Create rule" }).click();
  const row = page.getByTestId("rule-row").filter({ hasText: "Challenge failures" });
  await expect(row).toContainText("count 30");
  await expect(row).toContainText("Backup hook");
  await row.getByRole("button", { name: "Disable Challenge failures" }).click();
  await expect(row).toContainText("Disabled");
  await row.getByRole("button", { name: "Delete Challenge failures" }).click();
  await row.getByRole("button", { name: "Confirm delete Challenge failures" }).click();
  await expect(page.getByTestId("rule-row")).toHaveCount(3);

  // history with delivery results
  await expect(page.getByTestId("alert-event").first()).toBeVisible();
  await page.getByLabel("Filter by rule").selectOption({ label: "Bot spike on campaigns" });
  await expect(page.getByTestId("alert-event")).toHaveCount(1);
  await expect(page.getByTestId("alert-event")).toContainText("Failed");
});

test("alerts are read-only for viewers and members", async ({ page }) => {
  await login(page, "erin@example.com");
  await page.goto("/alerts");
  await expect(page.getByTestId("rule-row")).toHaveCount(3);
  await expect(page.getByText("You have read-only access")).toBeVisible();
  for (const name of ["New rule", "Add channel", "Send test to Ops webhook", "Edit Bot spike on campaigns", "Delete Bot spike on campaigns"]) {
    await expect(page.getByRole("button", { name })).toHaveCount(0);
  }
  await expect(page.getByTestId("alert-event").first()).toBeVisible();
});

test("credential abuse page: summary, series, flags and the API snippet", async ({ page }) => {
  await login(page);
  await nav(page).getByRole("link", { name: "Credential abuse" }).click();
  await expect(page.getByRole("heading", { name: "Credential abuse" })).toBeVisible();
  await expect(page.getByTestId("kpi-Attempts")).not.toBeEmpty();
  await expect(page.getByTestId("kpi-Blocked")).not.toBeEmpty();
  await expect(page.getByRole("img", { name: /Time series of login attempts/ })).toBeVisible();
  await expect(page.getByTestId("flag-row")).toHaveCount(4);
  await expect(page.getByTestId("flag-row").first()).toContainText("Credential stuffing");
  const snip = page.getByTestId("login-snippet");
  await expect(snip).toContainText("/v1/risk/login");
  await expect(snip).toContainText("Bearer YOUR_API_KEY");
  await expect(page.getByText("risk:write scope")).toBeVisible();
});

test("models: platform admin lists, loads shadow metrics and activates with confirmation; hidden for others", async ({ page }) => {
  await login(page, "admin@example.com");
  await nav(page).getByRole("link", { name: "Models" }).click();
  await expect(page.getByRole("heading", { name: "Models" })).toBeVisible();
  const cards = page.getByTestId("model-card");
  await expect(cards).toHaveCount(2);
  const first = cards.first();
  await expect(first).toContainText("Shadow");
  await expect(first.getByTestId("model-metrics")).toContainText("test.humanFpAtBalanced");
  await first.getByRole("button", { name: /Load shadow metrics/ }).click();
  await expect(first.getByTestId("shadow-metrics")).toContainText("96.2%");
  await expect(cards.nth(1)).toContainText("Not deployable");

  // not deployable: active refused client-side
  await cards.nth(1).getByRole("button", { name: /^Activate/ }).click();
  let d = page.getByRole("dialog");
  await d.getByRole("radio", { name: "Active" }).click();
  await d.getByRole("button", { name: "Continue" }).click();
  await expect(d.getByRole("alert")).toContainText("not deployable");
  await d.getByRole("button", { name: "Cancel" }).click();

  // activate the first model as active for one organisation, after confirming
  await first.getByRole("button", { name: /^Activate/ }).click();
  d = page.getByRole("dialog");
  await d.getByRole("radio", { name: "Active" }).click();
  await d.getByLabel("Organisations").fill("org-1");
  await d.getByRole("button", { name: "Continue" }).click();
  await expect(d.getByTestId("activate-confirm")).toContainText("active for 1 organisation (org-1)");
  await d.getByRole("button", { name: "Confirm: activate" }).click();
  await expect(page.getByRole("status").filter({ hasText: "is now active" })).toBeVisible();
  await expect(first.getByTestId("active-orgs")).toContainText("Active for: org-1");

  // everyone else: no nav entry and the API (and the page) refuse
  await page.getByRole("button", { name: "Sign out" }).click();
  await login(page);
  await expect(nav(page).getByRole("link", { name: "Models" })).toHaveCount(0);
  await page.goto("/admin/models");
  await expect(page.getByText("Platform administrators only")).toBeVisible();
  await expect(page.getByTestId("model-card")).toHaveCount(0);
  expect((await page.request.get("/api/models")).status()).toBe(403);
});

test("every new view has an error state with retry and an empty state", async ({ page }) => {
  await login(page);
  const fail = (url: string) => page.route(url, (r) => r.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: { code: "internal", message: "Backend exploded", details: {} } }) }));
  await fail("**/api/analytics/conversions*");
  await page.goto("/conversions");
  await expect(page.getByRole("alert").filter({ hasText: "Backend exploded" })).toBeVisible();
  await page.unroute("**/api/analytics/conversions*");
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByTestId("verdict-human")).toBeVisible();

  await fail("**/api/analytics/login-risk*");
  await page.goto("/credential-abuse");
  await expect(page.getByRole("alert").filter({ hasText: "Backend exploded" })).toBeVisible();
  await page.unroute("**/api/analytics/login-risk*");

  await fail("**/api/alerts/events*");
  await page.goto("/alerts");
  await expect(page.getByRole("alert").filter({ hasText: "Backend exploded" })).toBeVisible();
  await page.unroute("**/api/alerts/events*");

  // empty states
  await page.route("**/api/analytics/login-risk*", (r) => r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ totals: { attempts: 0, failures: 0, successes: 0, challenged: 0, blocked: 0 }, flags: [], series: [] }) }));
  await page.goto("/credential-abuse");
  await expect(page.getByText("No login attempts were scored in this period")).toBeVisible();
  await expect(page.getByText("No flags raised")).toBeVisible();
  await page.route("**/api/alerts/rules*", (r) => r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: [], nextCursor: null }) }));
  await page.route("**/api/alerts/channels*", (r) => r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: [], nextCursor: null }) }));
  await page.route("**/api/alerts/events*", (r) => r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: [], nextCursor: null }) }));
  await page.goto("/alerts");
  await expect(page.getByText("No alert rules")).toBeVisible();
  await expect(page.getByText("No channels", { exact: true })).toBeVisible();
  await expect(page.getByText("Nothing fired yet")).toBeVisible();
});
