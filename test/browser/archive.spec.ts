import { base, expect, test } from "./site-fixture";

test("competition results and parent links follow the archive", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${base}/`);
  const event = page.getByRole("link", { name: "WolvCTF 2026" });
  const results = await page
    .getByRole("listitem")
    .filter({ has: event })
    .locator("dd")
    .allTextContents();
  await event.click();
  await expect(page.locator(".results dd")).toHaveText(results);
  await page.locator(".challenge-row").first().click();
  await expect(page.locator(".writeup-content")).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await page
    .getByRole("navigation", { name: "Breadcrumb" })
    .getByRole("link")
    .click();
  await expect(page).toHaveURL(`${base}/competitions/wolvctf-2026/`);
});

test("resource searches survive category changes and browser history @subpath", async ({
  page,
}) => {
  const shared = `${base}/resources/stego/?q=audacity`;
  await page.goto(shared);
  const search = page.getByRole("textbox", { name: "Search resources" });
  const result = page.getByRole("link", { name: "Audacity", exact: true });
  await expect(search).toHaveValue("audacity");
  await expect(result).toBeVisible();
  await page.getByRole("button", { name: "web", exact: true }).click();
  await expect(page).toHaveURL(`${base}/resources/web/?q=audacity`);
  await expect(page.getByText("No resources found")).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(shared);
  await expect(result).toBeVisible();
  await search.fill("unmatched term");
  await page.goBack();
  await expect(search).toHaveValue("audacity");
});

test.describe("without JavaScript", () => {
  test.use({ javaScriptEnabled: false });
  test("direct links render the selected category", async ({ page }) => {
    await page.goto(`${base}/resources/osint/`);
    await expect(page.getByRole("heading", { level: 2 })).toHaveText(["osint"]);
  });
});
