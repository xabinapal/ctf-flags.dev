import assert from "node:assert/strict";
import { existsSync, statSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import test from "node:test";
import { URL } from "node:url";
import { parse } from "parse5";
import { DOMParser, onWarningStopParsing } from "@xmldom/xmldom";
import { loadEnv } from "vite";
import { documentationPath } from "../src/data/documentation.ts";
import { site } from "../src/lib/site.ts";
import { isNoindexPath } from "../src/lib/indexing.ts";
import { base, dist } from "./paths.ts";

type HtmlNode = {
  nodeName: string;
  tagName?: string;
  attrs?: { name: string; value: string }[];
  childNodes?: HtmlNode[];
  value?: string;
};
type Page = { nodes: HtmlNode[]; errors: string[]; ids: Set<string> };

const origin = (process.env.ASTRO_SITE_ORIGIN || site.origin).replace(
  /\/$/,
  "",
);
const env = loadEnv(process.env.NODE_ENV || "production", process.cwd(), [
  "SITE_",
  "PUBLIC_",
]);

async function filesUnder(directory: string): Promise<string[]> {
  const entries = await readdir(directory, { withFileTypes: true });
  return (
    await Promise.all(
      entries.map((entry) => {
        const path = join(directory, entry.name);
        return entry.isDirectory() ? filesUnder(path) : [path];
      }),
    )
  ).flat();
}
function walk(node: HtmlNode): HtmlNode[] {
  return [node, ...(node.childNodes ?? []).flatMap(walk)];
}
function attr(node: HtmlNode | undefined, name: string): string | undefined {
  return node?.attrs?.find((item) => item.name === name)?.value;
}
const files = await filesUnder(dist);
const paths = new Set(
  files.map((file) => `${base}/${relative(dist, file).split(sep).join("/")}`),
);
const pages = new Map<string, Page>(
  await Promise.all(
    files
      .filter(
        (file) =>
          file.endsWith(".html") &&
          !existsSync(join("public", relative(dist, file))),
      )
      .map(async (file) => {
        const name = relative(dist, file).split(sep).join("/");
        const pagePath = `${base}/${name.replace(/index\.html$/, "")}`;
        const errors: string[] = [];
        const nodes = walk(
          parse(await readFile(file, "utf8"), {
            onParseError: (error) => errors.push(error.code),
          }),
        );
        return [
          pagePath,
          {
            nodes,
            errors,
            ids: new Set(
              nodes
                .map((node) => attr(node, "id"))
                .filter((id): id is string => Boolean(id)),
            ),
          },
        ] as const;
      }),
  ),
);

function meta(nodes: HtmlNode[], key: string, value: string) {
  return nodes.find(
    (node) => node.tagName === "meta" && attr(node, key) === value,
  );
}

test("generated pages have valid HTML and complete page metadata", () => {
  const titles = new Set();
  const descriptions = new Set();
  for (const [path, { nodes, errors }] of pages) {
    assert.deepEqual(errors, [], path);
    assert.equal(
      attr(
        nodes.find((node) => node.tagName === "html"),
        "lang",
      )?.toLowerCase(),
      site.language.toLowerCase(),
      path,
    );
    const title = nodes.find((node) => node.tagName === "title")
      ?.childNodes?.[0]?.value;
    const description = attr(meta(nodes, "name", "description"), "content");
    const canonical = nodes.find(
      (node) => node.tagName === "link" && attr(node, "rel") === "canonical",
    );
    assert.ok(title && description, path);
    assert.ok(!titles.has(title), `duplicate title: ${title}`);
    assert.ok(
      !descriptions.has(description),
      `duplicate description: ${description}`,
    );
    titles.add(title);
    descriptions.add(description);
    assert.equal(attr(canonical, "href"), `${origin}${path}`);
    for (const [key, name] of [
      ["property", "og:title"],
      ["property", "og:description"],
      ["property", "og:url"],
      ["property", "og:image"],
      ["name", "twitter:title"],
      ["name", "twitter:description"],
      ["name", "twitter:image"],
      ["name", "twitter:card"],
    ]) {
      assert.equal(
        nodes.filter(
          (node) => node.tagName === "meta" && attr(node, key) === name,
        ).length,
        1,
        `${path}: ${name}`,
      );
    }
    assert.equal(
      attr(meta(nodes, "property", "og:description"), "content"),
      description,
      path,
    );
    assert.equal(
      attr(meta(nodes, "property", "og:url"), "content"),
      `${origin}${path}`,
      path,
    );
    assert.equal(
      attr(meta(nodes, "name", "twitter:title"), "content"),
      title,
      path,
    );
    assert.equal(
      attr(meta(nodes, "name", "twitter:description"), "content"),
      description,
      path,
    );
    assert.ok(attr(meta(nodes, "property", "og:title"), "content"), path);
    const imageSource = attr(meta(nodes, "property", "og:image"), "content");
    assert.ok(imageSource, path);
    const image = new URL(imageSource);
    assert.ok(["http:", "https:"].includes(image.protocol), path);
    if (image.origin === origin) assert.ok(paths.has(image.pathname), path);
    assert.ok(attr(meta(nodes, "property", "og:image:alt"), "content"), path);
    assert.ok(attr(meta(nodes, "name", "twitter:image"), "content"), path);
    assert.ok(attr(meta(nodes, "name", "twitter:card"), "content"), path);
    const robots = attr(meta(nodes, "name", "robots"), "content");
    const noindex = env.SITE_NOINDEX === "true" || isNoindexPath(path, base);
    assert.equal(robots, noindex ? "noindex,follow" : "index,follow", path);
  }
});

test("font preloads are unique local WOFF2 assets in the head", () => {
  for (const [path, { nodes }] of pages) {
    const body = nodes.findIndex((node) => node.tagName === "body");
    const seen = new Set<string>();
    for (const [index, node] of nodes.entries()) {
      if (node.tagName !== "link" || attr(node, "as") !== "font") continue;
      const href = attr(node, "href");
      assert.ok(index < body, path);
      assert.equal(attr(node, "rel"), "preload", path);
      assert.equal(attr(node, "type"), "font/woff2", path);
      assert.ok(attr(node, "crossorigin") !== undefined, path);
      assert.ok(href, path);
      assert.ok(href.endsWith(".woff2") && paths.has(href), path);
      assert.ok(!seen.has(href), `${path}: duplicate font preload ${href}`);
      seen.add(href);
    }
  }
});

test("consent and analytics match the public build settings", () => {
  const consent = env.PUBLIC_ENABLE_CONSENT === "true";
  const id = env.PUBLIC_GA_MEASUREMENT_ID?.trim() ?? "";
  for (const [path, { nodes }] of pages) {
    const host = nodes.find(
      (node) => attr(node, "data-cookie-consent") !== undefined,
    );
    assert.equal(!!host, consent, path);
    const preferences = nodes.filter(
      (node) => attr(node, "data-cc") === "show-preferencesModal",
    );
    assert.equal(preferences.length > 0, consent, path);
    for (const button of preferences)
      assert.ok(attr(button, "disabled") !== undefined, path);
    if (host) assert.ok(attr(host, "data-analytics-id") === id, path);
  }
});

test("documentation controls match the configured site", () => {
  for (const [path, { nodes }] of pages) {
    const search = nodes.find(
      (node) => attr(node, "data-site-search") !== undefined,
    );
    assert.equal(!!search, !!documentationPath, path);
    if (documentationPath) {
      assert.ok(
        nodes.some(
          (node) =>
            node.tagName === "a" &&
            attr(node, "href") === `${base}${documentationPath}`,
        ),
        path,
      );
    }
  }
});

test("internal links, assets, and fragments resolve within the build", () => {
  for (const [pagePath, { nodes }] of pages) {
    for (const node of nodes) {
      for (const name of ["href", "src", "poster"]) {
        const target = attr(node, name);
        if (
          !target ||
          (node.tagName === "link" && attr(node, "rel") === "canonical")
        )
          continue;
        const url = new URL(target, `${origin}${pagePath}`);
        if (
          url.origin !== origin ||
          !["http:", "https:"].includes(url.protocol)
        )
          continue;
        const pathname = decodeURIComponent(url.pathname);
        const page = pages.get(pathname) ?? pages.get(`${pathname}/`);
        if (page) {
          if (url.hash)
            assert.ok(
              page.ids.has(decodeURIComponent(url.hash.slice(1))),
              `${pagePath} -> ${target}`,
            );
        } else {
          assert.ok(paths.has(pathname), `${pagePath} -> ${target}`);
        }
      }
      const srcset = attr(node, "srcset");
      if (srcset) {
        for (const candidate of srcset.split(",")) {
          const target = candidate.trim().split(/\s+/)[0];
          const url = new URL(target, `${origin}${pagePath}`);
          if (url.origin === origin)
            assert.ok(
              paths.has(decodeURIComponent(url.pathname)),
              `${pagePath} -> ${target}`,
            );
        }
      }
    }
  }
});

test("robots and sitemap list the public pages", async () => {
  const robots = await readFile(join(dist, "robots.txt"), "utf8");
  const sitemapFiles = files
    .map((file) => relative(dist, file).split(sep).join("/"))
    .filter((file) => /^sitemap.*\.xml$/.test(file));
  assert.deepEqual(sitemapFiles, ["sitemap.xml"]);
  const sitemap = await readFile(join(dist, "sitemap.xml"), "utf8");
  const parser = new DOMParser({ onError: onWarningStopParsing });
  const root = parser.parseFromString(
    sitemap,
    "application/xml",
  ).documentElement;
  assert.equal(root?.localName, "urlset");
  assert.equal(
    root.namespaceURI,
    "http://www.sitemaps.org/schemas/sitemap/0.9",
  );
  const urls = Array.from(root.getElementsByTagName("url"), (entry) => {
    const loc = entry.getElementsByTagName("loc");
    assert.equal(loc.length, 1);
    return loc[0].textContent;
  });
  assert.equal(new Set(urls).size, urls.length);
  const indexablePages = [...pages.keys()]
    .filter((path) => !isNoindexPath(path, base))
    .map((path) => `${origin}${path}`);
  assert.deepEqual(new Set(urls), new Set(indexablePages));
  assert.deepEqual(
    [...robots.matchAll(/^Sitemap:[ \t]*(\S+)[ \t]*$/gm)].map(
      (match) => match[1],
    ),
    [`${origin}${base}/sitemap.xml`],
  );
  for (const [path, { nodes }] of pages) {
    const links = nodes
      .filter(
        (node) => node.tagName === "link" && attr(node, "rel") === "sitemap",
      )
      .map((node) => attr(node, "href"));
    assert.deepEqual(links, [`${base}/sitemap.xml`], path);
  }
});

test("the LLM index and Markdown alternatives follow the archive", async () => {
  const utf8 = new TextDecoder("utf-8", { fatal: true });
  const readText = async (file: string) =>
    utf8.decode(await readFile(join(dist, file)));
  const indexPath = `${base}/llms.txt`;
  const expected = new Set<string>();

  for (const [path, { nodes }] of pages) {
    const alternate = nodes.filter(
      (node) =>
        node.tagName === "link" &&
        attr(node, "rel") === "alternate" &&
        attr(node, "type") === "text/markdown",
    );
    const describedBy = nodes.filter(
      (node) => node.tagName === "link" && attr(node, "rel") === "describedby",
    );
    const markdownPath =
      path === `${base}/`
        ? `${path}index.md`
        : `${path.replace(/(?:\/|\.html)$/, "")}.md`;
    const route = path.slice(base.length);
    if (
      isNoindexPath(path, base) ||
      route === "/resources/" ||
      route.startsWith("/utilities/")
    ) {
      assert.deepEqual(alternate, [], path);
      assert.deepEqual(describedBy, [], path);
      assert.ok(!paths.has(markdownPath), markdownPath);
      continue;
    }

    assert.deepEqual(
      alternate.map((node) => attr(node, "href")),
      [markdownPath],
    );
    const writeup = /^\/competitions\/[^/]+\/[^/]+\/$/.test(route);
    assert.deepEqual(
      describedBy.map((node) => attr(node, "href")),
      writeup ? [] : [indexPath],
    );
    assert.ok(paths.has(markdownPath), markdownPath);
    const markdown = await readText(
      decodeURIComponent(markdownPath.slice(base.length + 1)),
    );
    assert.match(markdown, /^---\n/, markdownPath);
    assert.match(markdown, /^# .+/m, markdownPath);
    if (!writeup) expected.add(`${origin}${markdownPath}`);
  }

  const index = await readText("llms.txt");
  assert.match(index, /^# .+/);
  assert.match(index, /^> .+/m);
  const links = [...index.matchAll(/^- \[(?:[^\]\\]|\\.)+\]\(([^)]+)\)/gm)].map(
    (match) => match[1],
  );
  assert.equal(new Set(links).size, links.length);
  assert.deepEqual(new Set(links), expected);
});

test("manifest, JSON-LD, and media reference valid generated assets", async () => {
  const manifest = JSON.parse(
    await readFile(join(dist, "manifest.webmanifest"), "utf8"),
  );
  assert.equal(manifest.start_url, `${base}/`);
  assert.equal(manifest.scope, `${base}/`);
  for (const icon of manifest.icons)
    assert.ok(paths.has(new URL(icon.src, origin).pathname));
  const home = pages.get(`${base}/`);
  assert.ok(home);
  const favicon = home.nodes.find(
    (node) => node.tagName === "link" && attr(node, "rel") === "icon",
  );
  assert.equal(attr(favicon, "href"), manifest.icons[0].src);
  for (const [path, { nodes }] of pages) {
    const blocks = nodes.filter(
      (node) =>
        node.tagName === "script" &&
        attr(node, "type") === "application/ld+json",
    );
    assert.ok(blocks.length, path);
    const parsed = blocks.map((block) =>
      JSON.parse(block.childNodes?.[0]?.value || ""),
    );
    for (const data of parsed)
      assert.equal(data["@context"], "https://schema.org", path);
    assert.equal(
      parsed.find((data) => data["@type"] === "WebSite")?.url,
      `${origin}${base}/`,
      path,
    );
    const breadcrumbs = parsed.find(
      (data) => data["@type"] === "BreadcrumbList",
    );
    if (breadcrumbs)
      assert.equal(
        breadcrumbs.itemListElement.at(-1)?.item,
        `${origin}${path}`,
        path,
      );
  }
});

const assetSizes = new Map<string, number>();
function assetBytes(files: Iterable<string>, extension: string) {
  let total = 0;
  for (const file of files) {
    if (!file.endsWith(extension)) continue;
    let size = assetSizes.get(file);
    if (size === undefined) {
      size = statSync(file).size;
      assetSizes.set(file, size);
    }
    total += size;
  }
  return total;
}

test("per-page scripts and styles remain within budgets", () => {
  for (const [path, { nodes }] of pages) {
    const targets = new Set(
      nodes.flatMap((node) => {
        const value =
          node.tagName === "script"
            ? attr(node, "src")
            : node.tagName === "link" && attr(node, "rel") === "stylesheet"
              ? attr(node, "href")
              : undefined;
        return value?.startsWith(`${base}/_astro/`)
          ? [join(dist, value.slice(base.length + 1))]
          : [];
      }),
    );
    for (const extension of [".js", ".css"]) {
      assert.ok(
        assetBytes(targets, extension) <= 160 * 1024,
        `${path}: ${extension} exceeds 160 KiB`,
      );
    }
  }
});

test("pages have one primary heading, unique IDs, and image alternatives", () => {
  for (const [path, { nodes }] of pages) {
    assert.equal(nodes.filter((node) => node.tagName === "h1").length, 1, path);
    const ids = nodes.map((node) => attr(node, "id")).filter(Boolean);
    assert.equal(new Set(ids).size, ids.length, `${path}: duplicate IDs`);
    for (const image of nodes.filter((node) => node.tagName === "img"))
      assert.notEqual(
        attr(image, "alt"),
        undefined,
        `${path}: image without alt`,
      );
  }
});
