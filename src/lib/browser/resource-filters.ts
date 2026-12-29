import { isNoindexPath } from "../indexing";
import { resourceMetadata, resourcePath } from "../resources";
import { withBase } from "../urls";
import {
  navigateSection,
  sectionPathname,
  updateSectionMetadata,
} from "./section-navigation";

// Only individual categories have a Markdown alternative.
function updateResourceLinks(category: string) {
  const route = resourcePath(category);
  if (import.meta.env.DEV || isNoindexPath(route, "/")) return;
  const markdown = route.replace(/\/$/, ".md");
  for (const [rel, type, path] of [
    ["alternate", "text/markdown", markdown],
    ["describedby", "text/plain", "/llms.txt"],
  ]) {
    const existing = document.head.querySelector<HTMLLinkElement>(
      `link[rel="${rel}"][type="${type}"]`,
    );
    if (!category) {
      existing?.remove();
      continue;
    }
    const link = existing ?? document.createElement("link");
    link.rel = rel;
    link.type = type;
    link.href = withBase(path, import.meta.env.BASE_URL);
    if (!existing) document.head.append(link);
  }
}

const controls = document.querySelector<HTMLElement>(
  "[data-resource-controls]",
);
const search = document.querySelector<HTMLInputElement>("#resource-search");
const noResults = document.querySelector<HTMLElement>("#no-results");
const buttons = [
  ...document.querySelectorAll<HTMLButtonElement>(
    "[data-resource-controls] button[data-category]",
  ),
];
const categories = [
  ...document.querySelectorAll<HTMLElement>("#resources-container .category"),
].map((element) => ({
  element,
  items: [...element.querySelectorAll<HTMLElement>(".resource-row")].map(
    (row) => ({
      row,
      text: [...row.querySelectorAll(".resource-title, .resource-description")]
        .map((field) => field.textContent)
        .join("\n")
        .toLowerCase(),
    }),
  ),
}));

if (controls && search && noResults) {
  let category = "";
  let editingSearch = false;

  const render = () => {
    const query = search.value.trim().toLowerCase();
    let hasResults = false;

    for (const { element, items } of categories) {
      const matchesCategory =
        !category || element.dataset.category === category;
      for (const { row, text } of items) {
        row.hidden = !matchesCategory || !text.includes(query);
      }
      element.hidden = items.every(({ row }) => row.hidden);
      hasResults ||= !element.hidden;
    }
    noResults.hidden = hasResults;

    for (const button of buttons) {
      const active = button.dataset.category === category;
      button.setAttribute("aria-pressed", String(active));
    }
  };

  const restore = () => {
    const url = new URL(location.href);
    const path = sectionPathname();
    category =
      buttons.find((button) => resourcePath(button.dataset.category) === path)
        ?.dataset.category ?? "";
    updateSectionMetadata(resourcePath(category), resourceMetadata(category));
    updateResourceLinks(category);
    search.value = url.searchParams.get("q") ?? "";
    editingSearch = false;
    render();
  };

  search.addEventListener("input", () => {
    const url = new URL(location.href);
    const query = search.value.trim();
    if (query) url.searchParams.set("q", query);
    else url.searchParams.delete("q");

    // Keep one Back step per search edit rather than one per keystroke.
    if (url.href !== location.href) {
      if (editingSearch) history.replaceState(history.state, "", url);
      else history.pushState(history.state, "", url);
      editingSearch = true;
    }
    render();
  });
  search.addEventListener("blur", () => {
    editingSearch = false;
  });
  for (const button of buttons) {
    button.addEventListener("click", () => {
      navigateSection(resourcePath(button.dataset.category));
      restore();
    });
  }
  window.addEventListener("popstate", restore);
  restore();
  controls.inert = false;
}
