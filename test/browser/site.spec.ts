import AxeBuilder from "@axe-core/playwright";
import { site } from "../../src/lib/site.ts";
import { base, expect, localPages, test } from "./site-fixture";

test("Markdown and llms.txt open as UTF-8 @subpath", async ({ page }) => {
  for (const file of ["index.md", "llms.txt"]) {
    const response = await page.goto(`${base}/${file}`);
    expect(response?.status(), file).toBe(200);
    expect(await page.evaluate(() => document.characterSet), file).toBe(
      "UTF-8",
    );
  }
});

for (const width of [320, 1440]) {
  for (const route of [...new Set([...localPages, "/404.html"])]) {
    test(`${route} is accessible and reflows at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.emulateMedia({
        reducedMotion: "reduce",
        colorScheme: width === 320 ? "dark" : "light",
      });
      await page.goto(`${base}${route}`);
      const results = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
        .analyze();
      expect(results.violations).toEqual([]);
      expect(
        await page.evaluate(
          () => globalThis.document.documentElement.scrollWidth,
        ),
      ).toBeLessThanOrEqual(width);
      if (width === 1440) {
        const reveal = page.locator(".reveal").first();
        if (await reveal.count())
          await expect(reveal).toHaveCSS("transform", "none");
        for (const link of await page
          .locator('main ul[role="list"] a.cta-link')
          .all()) {
          await expect(link).toHaveAccessibleName(/.+: .+/);
        }
      }
      const photo = page
        .locator(
          'main section[class~="@container"] > .container-content.grid img[srcset]',
        )
        .first();
      if (await photo.count()) {
        await photo.scrollIntoViewIfNeeded();
        await expect
          .poll(() =>
            photo.evaluate((img: HTMLImageElement) => {
              const candidates = img.srcset.split(",").map((entry) => {
                const [url, width] = entry.trim().split(/\s+/);
                return {
                  url: new URL(url, location.href).href,
                  width: Number.parseInt(width, 10),
                };
              });
              const selected = candidates.find(
                ({ url }) => url === img.currentSrc,
              );
              const required = Math.min(
                Math.ceil(img.getBoundingClientRect().width * devicePixelRatio),
                Math.max(...candidates.map(({ width }) => width)),
              );
              return !!selected && selected.width >= required;
            }),
          )
          .toBe(true);
      }
    });
  }
}

test("the home link receives focus and missing pages return 404 @subpath", async ({
  page,
}) => {
  const home = await page.goto(`${base}/`);
  expect(home?.status()).toBe(200);
  await page.keyboard.press("Tab");
  await expect(
    page.getByRole("link", { name: `${site.name} home` }),
  ).toBeFocused();
  const missing = await page.goto(`${base}/missing-page`);
  expect(missing?.status()).toBe(404);
  await expect(page.locator("main h1")).toBeVisible();
  await expect(page.locator('meta[name="robots"]')).toHaveAttribute(
    "content",
    "noindex,follow",
  );
});
