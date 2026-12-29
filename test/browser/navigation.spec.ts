import AxeBuilder from "@axe-core/playwright";
import { documentationPath } from "../../src/data/documentation.ts";
import { site } from "../../src/lib/site.ts";
import { base, expect, test } from "./site-fixture";

const secondary = site.navigation.find(({ path }) => /^\/[^/?#]/.test(path));
const groups: readonly {
  label: string;
  items: readonly { label: string; path: string }[];
}[] = site.navigationGroups;
const group = groups[0];

test("the header stays usable when navigation scripts fail", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("**/*.js", (route) => route.abort());
  for (const path of ["/", documentationPath]) {
    if (!path) continue;
    await page.goto(`${base}${path}`);
    await expect(page.locator(".menu-toggle")).toBeHidden();
    await page
      .locator("#menu-mobile nav :is(summary, a)")
      .first()
      .click({ trial: true });
    for (const button of await page
      .locator('[data-site-search] > button, [data-cc="show-preferencesModal"]')
      .all()) {
      await expect(button).toBeDisabled();
    }
  }
});

test("late webfonts do not reflow the heading or navigation", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 390, height: 844 });
  const fonts = Promise.withResolvers<void>();
  const requested: string[] = [];
  await page.route("**/*.woff2", async (route) => {
    requested.push(route.request().url());
    await fonts.promise;
    await route.fallback();
  });
  const boxes = () =>
    page
      .locator("header, main h1, main")
      .evaluateAll((nodes) =>
        nodes.map((node) => [node.clientWidth, node.clientHeight]),
      );
  try {
    await page.goto(`${base}/`, { waitUntil: "domcontentloaded" });
    const preloads = await page
      .locator('head link[as="font"]')
      .evaluateAll((links) =>
        links.map((node) => (node as HTMLLinkElement).href),
      );
    if (!preloads.length) {
      expect(requested).toEqual([]);
      return;
    }
    // Allow optional faces to reach their fallback before releasing the requests.
    await page.waitForTimeout(300);
    const before = await boxes();
    fonts.resolve();
    await page.evaluate(() => document.fonts.ready);
    await page.waitForLoadState("load");
    expect(await boxes()).toEqual(before);
    expect(requested).toEqual(expect.arrayContaining(preloads));
    expect(new Set(requested).size).toBe(requested.length);
  } finally {
    fonts.resolve();
  }
});

test("desktop navigation identifies the current page and follows a link @subpath", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto(`${base}/`);
  const nav = page.locator(".desktop-nav");
  const home = nav.locator(`:scope > a[href="${base}/"]`);
  if (await home.count())
    await expect(home).toHaveAttribute("aria-current", "page");
  if (secondary) {
    const link = nav.getByRole("link", { name: secondary.label, exact: true });
    const destination = new URL(`${base}${secondary.path}`, page.url()).href;
    await link.click();
    await expect(page).toHaveURL(destination);
    await expect(page.locator("main h1")).toBeVisible();
    if (!secondary.path.includes("#"))
      await expect(link).toHaveAttribute("aria-current", "page");
  }
});

if (group?.items.length) {
  test("desktop menus open on keyboard focus and Escape returns focus", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(`${base}/`);
    const trigger = page.getByRole("button", { name: group.label });
    for (
      let i = 0;
      i < 10 &&
      !(await trigger.evaluate((node) => node === document.activeElement));
      i++
    ) {
      await page.keyboard.press("Tab");
    }
    await expect(trigger).toBeFocused();
    await expect(trigger).toHaveAttribute("aria-expanded", "true");
    const firstItem = page
      .locator(".nav-dropdown")
      .getByRole("link", { name: group.items[0]?.label });
    await expect(firstItem).toBeVisible();
    await page.keyboard.press("Tab");
    await expect(firstItem).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
  });

  const item = group.items.find(({ path }) => /^\/(?!\/).*#./.test(path));
  if (item)
    test("choosing a same-page link closes the desktop dropdown", async ({
      page,
    }) => {
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.goto(`${base}${item.path.split("#")[0]}`);
      const trigger = page.getByRole("button", { name: group.label });
      await trigger.hover();
      await page
        .locator(".nav-dropdown")
        .getByRole("link", { name: item.label, exact: true })
        .click();
      await expect(page).toHaveURL(
        new URL(`${base}${item.path}`, page.url()).href,
      );
      await expect(trigger).toHaveAttribute("aria-expanded", "false");
    });

  test("desktop menu trigger toggles its expanded state", async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(`${base}/`);
    const trigger = page.getByRole("button", { name: group.label });
    await trigger.focus();
    await expect(trigger).toHaveAttribute("aria-expanded", "true");
    await trigger.press("Enter");
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
    await trigger.press("Enter");
    await expect(trigger).toHaveAttribute("aria-expanded", "true");
    await trigger.click();
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
  });

  test("desktop dropdowns open on the first touch", async ({
    browser,
    baseURL,
  }) => {
    const context = await browser.newContext({
      baseURL,
      hasTouch: true,
      isMobile: true,
      viewport: { width: 1024, height: 768 },
    });
    try {
      const page = await context.newPage();
      await page.goto(`${base}/`);
      const trigger = page.getByRole("button", { name: group.label });
      await trigger.tap();
      await expect(trigger).toHaveAttribute("aria-expanded", "true");
      await expect(page.locator(".nav-dropdown").first()).toBeVisible();
      await trigger.tap();
      await expect(trigger).toHaveAttribute("aria-expanded", "false");
      await trigger.tap();
      await page.locator("main h1").tap();
      await expect(trigger).toHaveAttribute("aria-expanded", "false");
    } finally {
      await context.close();
    }
  });
}

test("mobile menu traps focus, closes on Escape and restores focus", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto(`${base}/`);
  const toggle = page.locator(".menu-toggle");
  await toggle.click();
  await expect(
    page.getByRole("dialog", { name: site.menuLabel }),
  ).toBeVisible();
  await expect(page.locator("main")).toHaveAttribute("inert", "");
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  const nav = page.locator("#menu-mobile nav");
  await expect(nav.locator("a:visible").first()).toBeFocused();
  const home = nav.locator(`:scope > ul > li > a[href="${base}/"]`);
  if (await home.count())
    await expect(home).toHaveAttribute("aria-current", "page");
  const lastLink = nav.locator("a:visible").last();
  await lastLink.focus();
  await page.keyboard.press("Tab");
  await expect(page.locator("header a:visible").first()).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  await expect(lastLink).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: site.menuLabel })).toHaveCount(
    0,
  );
  await expect(page.locator("main")).not.toHaveAttribute("inert");
  await expect(toggle).toBeFocused();
});

test("opening a mobile link in another tab preserves focus and scroll", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 600 });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto(`${base}${secondary?.path ?? "/"}`);
  await page.evaluate(() => window.scrollTo({ top: 800, behavior: "instant" }));
  const before = await page.evaluate(() => window.scrollY);
  expect(before).toBeGreaterThan(0);
  const toggle = page.locator(".menu-toggle");
  // A locator click can scroll the sticky header into view.
  const box = await toggle.boundingBox();
  if (!box) throw new Error("Missing mobile menu button");
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  const nav = page.locator("#menu-mobile nav");
  const tab = page.context().waitForEvent("page");
  await nav.locator("a:visible").first().click({ button: "middle" });
  await (await tab).close();
  await expect(nav).toBeHidden();
  await expect(toggle).toBeFocused();
  expect(await page.evaluate(() => window.scrollY)).toBe(before);
});

test("resizing an open mobile menu restores the page", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto(`${base}/`);
  await page.locator(".menu-toggle").click();
  await page.setViewportSize({ width: 1280, height: 800 });
  await expect(page.getByRole("dialog", { name: site.menuLabel })).toHaveCount(
    0,
  );
  await expect(page.locator("main")).not.toHaveAttribute("inert", "");
  await expect(page.locator(".desktop-nav")).toBeVisible();
});

for (const width of [375, 1280]) {
  test(`navigation remains usable without JavaScript at ${width}px`, async ({
    browser,
    baseURL,
  }) => {
    const context = await browser.newContext({
      javaScriptEnabled: false,
      viewport: { width, height: 800 },
      baseURL,
    });
    try {
      const page = await context.newPage();
      await page.goto(`${base}/`);
      const nav = page.locator("#menu-mobile nav");
      await expect(nav).toBeVisible();
      await expect(page.locator(".desktop-nav")).toBeHidden();
      await expect(page.locator(".menu-toggle")).toBeHidden();
      if (secondary) {
        await nav
          .getByRole("link", { name: secondary.label, exact: true })
          .click();
        await expect(page).toHaveURL(`${base}${secondary.path}`);
        await expect(page.locator("main h1")).toBeVisible();
      }
    } finally {
      await context.close();
    }
  });
}
