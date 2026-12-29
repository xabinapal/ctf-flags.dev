import { test as playwright, expect, type Locator } from "@playwright/test";
import { site } from "../../src/lib/site.ts";

export const localPages = [
  ...new Set([
    "/",
    ...site.navigation
      .map((item) => item.path)
      .filter((path) => path.startsWith("/") && !path.startsWith("//"))
      .map((path) => path.split(/[?#]/, 1)[0]),
  ]),
];

export const test = playwright.extend({
  page: async ({ page, baseURL }, use) => {
    if (!baseURL) throw new Error("Browser tests require a base URL");
    const context = page.context();
    if (process.env.RUN_INTEGRATION_TESTS === "true") {
      // CookieConsent ignores automated browsers by default.
      await context.addInitScript(() =>
        Object.defineProperty(navigator, "webdriver", { get: () => false }),
      );
    }
    await context.route("**/*", async (route) => {
      if (new URL(route.request().url()).origin !== new URL(baseURL).origin)
        return route.abort();
      await route.continue();
    });
    await use(page);
  },
});
export { expect };
export { base } from "../paths.ts";

export async function expectNoticeInView(notice: Locator, panel?: Locator) {
  await expect(notice).toBeVisible();
  await expect(notice).toBeInViewport({ ratio: 1 });
  if (panel) {
    const bottom = await panel.evaluate(
      (el) => el.getBoundingClientRect().bottom,
    );
    const top = await notice.evaluate((el) => el.getBoundingClientRect().top);
    expect(bottom).toBeLessThanOrEqual(top);
  }
}
