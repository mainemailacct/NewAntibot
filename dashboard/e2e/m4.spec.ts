import { expect, test, type Page } from "@playwright/test";

// Headless Chromium only (playwright.config.ts: headless true). Screenshot -> test/screenshots/m4/.
const PASSWORD = "correct-horse-battery";
test.use({ viewport: { width: 1360, height: 900 } });

async function login(page: Page, email: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible({ timeout: 150_000 });
}

test.setTimeout(400_000);
test("organisation settings: pooling selector with privacy explanation and contribute confirmation @screens", async ({ page }) => {
  await login(page, "alice@example.com");
  await page.getByText("Account", { exact: false }).first().click();
  await page.getByRole("link", { name: "Organisation" }).click();
  await expect(page.getByRole("heading", { name: "Organisation" })).toBeVisible();
  await expect(page.getByRole("radio", { name: /Use the pool only/ })).toBeChecked();
  await expect(page.getByTestId("pooling-privacy")).toContainText("No raw IP addresses");
  await page.screenshot({ path: "test/screenshots/m4/org-pooling.png", fullPage: true });

  await page.getByRole("radio", { name: /Use the pool and contribute/ }).check();
  await page.getByRole("button", { name: "Save pooling setting" }).click();
  const dlg = page.getByRole("dialog", { name: "Contribute to the pool?" });
  await expect(dlg).toBeVisible();
  await page.screenshot({ path: "test/screenshots/m4/org-pooling-confirm.png" });
  await dlg.getByRole("button", { name: "Yes, contribute" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("radio", { name: /Use the pool and contribute/ })).toBeChecked();
});
