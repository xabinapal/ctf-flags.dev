import { base, expect, expectNoticeInView, test } from "./site-fixture";

const footerButton = '.site-footer [data-cc="show-preferencesModal"]';

test.use({ launchOptions: { ignoreDefaultArgs: ["--hide-scrollbars"] } });

for (const width of [390, 1440]) {
  test(`header and footer controls keep their space while scripts load at ${width}px`, async ({
    page,
  }) => {
    await page.emulateMedia({
      reducedMotion: "reduce",
      colorScheme: width === 390 ? "dark" : "light",
    });
    await page.setViewportSize({ width, height: 844 });
    const scripts = Promise.withResolvers<void>();
    await page.route("**/*.js", async (route) => {
      await scripts.promise;
      await route.fallback();
    });
    const footer = page.locator(footerButton);
    const controls = page.locator(
      `[data-site-search] > button, .menu-toggle, ${footerButton}`,
    );
    const positions = () =>
      controls.evaluateAll((nodes) =>
        nodes.map((node) => {
          const { x, width, height } = node.getBoundingClientRect();
          return [x, width, height];
        }),
      );
    try {
      await page.goto(`${base}/`, { waitUntil: "commit" });
      await expect(footer).toBeVisible();
      await expect(footer).toBeDisabled();
      await page.waitForFunction(() =>
        Array.from(document.fonts).every((face) => face.status !== "loading"),
      );
      const before = await positions();
      scripts.resolve();
      await page.waitForLoadState("load");
      await expect(footer).toBeEnabled();
      expect(await positions()).toEqual(before);
    } finally {
      scripts.resolve();
    }
    const height = () =>
      page.evaluate(() => document.documentElement.scrollHeight);
    const withNotice = await height();
    await page
      .locator('[data-cookie-consent] [data-role="necessary"]:visible')
      .click();
    expect(await height()).toBe(withNotice);
  });
}

test("consent gates optional services and honors withdrawal @subpath", async ({
  page,
}) => {
  const requests: string[] = [];
  await page.route(
    /https:\/\/(?:[^/]+\.)?(?:google|googletagmanager|google-analytics)\.com\//,
    (route) => {
      requests.push(route.request().url());
      return route.abort();
    },
  );
  await page.context().addCookies([
    {
      name: "_ga_OTHERPROJECT",
      value: "other-project",
      domain: "127.0.0.1",
      path: "/",
    },
  ]);
  await page.goto(`${base}/`);
  const banner = page.locator('[data-cookie-consent] [role="region"]');
  const tag = page.locator(
    'script[src^="https://www.googletagmanager.com/gtag/js"]',
  );
  await expect(banner).toBeVisible();
  await expect(tag).toHaveCount(0);
  expect(requests).toEqual([]);
  await banner.locator('[data-role="necessary"]').click();
  expect(await page.context().cookies()).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        name: expect.stringMatching(
          base ? /^[a-z0-9]+_consent_.+$/ : /^[a-z0-9]+_consent$/,
        ),
        path: `${base}/`,
      }),
      expect.objectContaining({ name: "_ga_OTHERPROJECT" }),
    ]),
  );
  await page.reload();
  await expect(banner).toBeHidden();
  const preferences = page.getByRole("dialog");
  const footer = page.locator(footerButton);
  await footer.click();
  await preferences.locator('input[value="analytics"]').check();
  await preferences.locator('[data-role="save"]').click();
  await expect(tag).toHaveCount(1);
  const config = await page.evaluate(() => {
    const queue: unknown[] = Reflect.get(window, "dataLayer") ?? [];
    const entry = queue.find(
      (item) => item && Reflect.get(item as object, "0") === "config",
    );
    return Reflect.get(entry as object, "2");
  });
  expect(config).toHaveProperty("cookie_path", `${base}/`);
  expect(config).not.toHaveProperty("cookie_prefix");
  await page.context().addCookies(
    ["_ga", "_ga_TEST12345"].map((name) => ({
      name,
      value: "this-project",
      domain: new URL(page.url()).hostname,
      path: `${base}/`,
    })),
  );
  await footer.click();
  await preferences.locator('[data-role="necessary"]').click();
  await expect(tag).toHaveCount(0);
  const names = (await page.context().cookies()).map((cookie) => cookie.name);
  expect(names.filter((name) => name.startsWith("_ga"))).toEqual([
    "_ga_OTHERPROJECT",
  ]);
});

test("consent changes synchronize across open tabs", async ({
  page,
  context,
}) => {
  await page.goto(`${base}/`);
  const other = await context.newPage();
  await other.goto(page.url());
  const tag = 'script[src*="googletagmanager"]';
  const accept = '[data-cookie-consent] [data-role="all"]:visible';
  await expect(other.locator(accept)).toBeVisible();
  await page.locator(accept).click();
  await expect(page.locator(tag)).toHaveCount(1);
  await expect(other.locator(tag)).toHaveCount(1);
  await other.locator(footerButton).click();
  await other.getByRole("dialog").locator('[data-role="necessary"]').click();
  await expect(page.locator(tag)).toHaveCount(0);
  await expect(other.locator(tag)).toHaveCount(0);
});

test("the cookie notice stays in view during navigation and preferences", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto(`${base}/`);
  // An inert notice is still visible behind the active dialog.
  const host = page.locator("[data-cookie-consent]");
  const banner = host.locator('[role="region"]');
  const menu = page.locator(".nav-sheet");
  await expect(banner).toBeFocused();
  await expectNoticeInView(banner);
  const firstControl = banner.locator("a[href], button").first();
  await firstControl.press("Shift+Tab");
  await expect(page.locator(".site-footer :focus")).toBeInViewport();
  await expectNoticeInView(banner);
  await page.keyboard.press("Tab");
  await expect(firstControl).toBeFocused();

  await page.locator(".menu-toggle").click();
  await expect(menu).toBeVisible();
  await expect(host).toHaveAttribute("inert", "");
  await expectNoticeInView(banner, menu);
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(host).not.toHaveAttribute("inert");
  await expectNoticeInView(banner);

  await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
  const scrollY = await page.evaluate(() => window.scrollY);
  const manage = banner.locator('[data-role="show"]');
  await manage.click();
  const preferences = page.getByRole("dialog");
  await expect(preferences).toBeVisible();
  await expectNoticeInView(banner, preferences);
  await expect(preferences.locator(":focus")).toBeAttached();
  await page.keyboard.press("Escape");
  await expect(preferences).toBeHidden();
  await expect(manage).toBeFocused();
  await expectNoticeInView(banner);
  expect(await page.evaluate(() => window.scrollY)).toBe(scrollY);
});

test("a root site's consent does not authorize a project site @subpath", async ({
  page,
}) => {
  test.skip(!base, "Requires a project-path integration fixture");
  await page.goto(`${base}/`);
  await page.locator('[data-cookie-consent] [data-role="all"]:visible').click();
  const [consent] = await page.context().cookies();
  await page.context().clearCookies();
  await page.context().addCookies([
    {
      ...consent,
      name: consent.name.replace(/_consent_.+$/, "_consent"),
      path: "/",
    },
  ]);
  await page.reload();
  await expect(
    page.locator('[data-cookie-consent] [role="region"]'),
  ).toBeVisible();
  await expect(page.locator('script[src*="googletagmanager"]')).toHaveCount(0);
});
