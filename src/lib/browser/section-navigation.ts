import { isNoindexPath } from "../indexing";
import { fullPageTitle } from "../site";
import { withBase } from "../urls";

const base = import.meta.env.BASE_URL.replace(/\/$/, "");

export function sectionPathname() {
  const pathname = location.pathname
    .slice(base.length)
    .replace(/\/index\.html$/, "/");
  return pathname.endsWith("/") ? pathname : `${pathname}/`;
}

export function navigateSection(pathname: string) {
  const url = new URL(location.href);
  url.pathname = withBase(pathname, base);
  if (url.href === location.href) return;
  // Let the built page supply its robots metadata when indexing changes.
  if (isNoindexPath(pathname, "/") !== isNoindexPath(sectionPathname(), "/")) {
    location.assign(url);
    return;
  }
  history.pushState(history.state, "", url);
}

export function updateSectionMetadata(
  path: string,
  { title, description }: { title: string; description: string },
) {
  const canonical = document.querySelector('link[rel="canonical"]');
  if (!(canonical instanceof HTMLLinkElement)) return;
  const href = withBase(path, base);
  const url = new URL(href, canonical.href).href;
  canonical.href = url;
  document.title = fullPageTitle(title);
  const sectionTitle = document.querySelector("[data-section-title]");
  if (sectionTitle) sectionTitle.textContent = title;
  for (const link of document.querySelectorAll<HTMLAnchorElement>(
    ".desktop-nav a[aria-current], .nav-sheet a[aria-current]",
  )) {
    link.setAttribute(
      "aria-current",
      link.pathname === href ? "page" : "location",
    );
  }

  for (const [selector, value] of [
    [
      'meta[name="description"], meta[property="og:description"], meta[name="twitter:description"]',
      description,
    ],
    ['meta[property="og:title"]', title],
    ['meta[name="twitter:title"]', document.title],
    ['meta[property="og:url"]', url],
  ]) {
    for (const meta of document.head.querySelectorAll(selector))
      meta.setAttribute("content", value);
  }
}
