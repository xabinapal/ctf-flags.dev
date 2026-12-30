import { existsSync } from "node:fs";
import {
  glob,
  readdir,
  readFile,
  rename,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { URL } from "node:url";
import sitemap from "@astrojs/sitemap";
import tailwindcss from "@tailwindcss/vite";
import type { AstroIntegration, AstroUserConfig } from "astro";
import { envField } from "astro/config";
import llmsTxt from "astro-llms-txt";
import { loadEnv } from "vite";
import { isNoindexPath, shouldNoindexBuild } from "./indexing.ts";
import { site } from "./site.ts";
import { withBase } from "./urls.ts";

async function prepareMarkdown(dir: URL, root: URL) {
  // Only link to generated pages. Downloads in public/ must stay byte-for-byte intact.
  const files = (
    await Array.fromAsync(glob(["**/*.md", "llms.txt"], { cwd: dir }))
  ).filter((name) => !existsSync(join("public", name)));
  const pages = new Map<string, string>();
  for (const name of files) {
    if (!name.endsWith(".md")) continue;
    const url = new URL(name, root).href;
    pages.set(url.replace(/(?:\/index)?\.md$/, ""), url);
  }

  // Skip code examples and keep query strings and section anchors.
  const linkPages = (text: string) =>
    text.replace(
      /(`+)[\s\S]*?\1|\]\((https?:\/\/[^\s)?#]+?)\/?([?#][^\s)]*)?\)/g,
      (match, code, href, suffix = "") => {
        if (code) return match;
        const target = pages.get(href);
        return target ? `](${target}${suffix})` : match;
      },
    );

  // GitHub Pages and Astro preview cannot set per-file charset headers.
  // A UTF-8 BOM lets browsers decode the generated text correctly.
  const utf8 = new TextDecoder("utf-8", { fatal: true });
  for (const name of files) {
    const file = new URL(name, dir);
    const text = utf8.decode(await readFile(file));
    await writeFile(file, `\uFEFF${linkPages(text)}`);
  }
}

export function createSiteConfig(
  extraIntegrations: AstroIntegration[] = [],
): AstroUserConfig {
  const environment = loadEnv(
    process.env.NODE_ENV || "production",
    process.cwd(),
    "SITE_",
  );
  const noindex = shouldNoindexBuild(environment.SITE_NOINDEX);
  const base = process.env.ASTRO_BASE_PATH || "/";
  const origin = process.env.ASTRO_SITE_ORIGIN || site.origin;
  return {
    site: origin,
    base,
    outDir: process.env.ASTRO_OUTPUT_DIR || "./dist",
    output: "static",
    trailingSlash: "ignore",
    scopedStyleStrategy: "where",
    prefetch: false,
    devToolbar: { enabled: false },
    env: {
      schema: {
        PUBLIC_CLOUDFLARE_COOKIE: envField.boolean({
          context: "client",
          access: "public",
          default: false,
        }),
      },
    },
    image: {
      service: {
        entrypoint: "astro/assets/services/sharp",
        config: { jpeg: { mozjpeg: true } },
      },
    },
    integrations: [
      // Starlight installs a sitemap automatically when none is registered.
      sitemap({
        filter: (url) => !isNoindexPath(new URL(url).pathname, base),
      }),
      ...extraIntegrations,
      llmsTxt({ llmsFullTxt: false }),
      {
        name: "static-site-output",
        hooks: {
          "astro:build:done": async ({ dir, assets }) => {
            const chunks = (await readdir(dir)).filter((file) =>
              /^sitemap-\d+\.xml$/.test(file),
            );
            if (chunks.length !== 1 || chunks[0] !== "sitemap-0.xml") {
              throw new Error(
                "Expected one sitemap file; check sitemap generation and the single-file limit",
              );
            }
            await rename(
              new URL("sitemap-0.xml", dir),
              new URL("sitemap.xml", dir),
            );
            await unlink(new URL("sitemap-index.xml", dir));
            await prepareMarkdown(dir, new URL(withBase("/", base), origin));

            // GitHub Pages has no custom headers. Apply noindex after
            // astro-llms-txt has processed the public pages.
            if (!noindex) return;
            for (const file of [...assets.values()].flat()) {
              if (!file.pathname.endsWith(".html")) continue;
              const html = await readFile(file, "utf8");
              await writeFile(
                file,
                html.replace(
                  /<meta name="robots"[^>]*>/i,
                  '<meta name="robots" content="noindex,follow">',
                ),
              );
            }
          },
        },
      },
    ],
    vite: {
      plugins: [tailwindcss()],
      build: { assetsInlineLimit: 0 },
    },
  };
}
