type SearchPage = {
  url: string;
  meta: { title?: string };
  excerpt: string;
  sub_results?: { url: string; title: string; excerpt: string }[];
};

// Pagefind marks matching words with HTML. Only display the text.
export function excerptText(html: string) {
  const text = document.createElement("template");
  text.innerHTML = html;
  return text.content.textContent;
}

export function setupSearch(
  renderPage: (page: SearchPage) => HTMLElement[],
  limit?: number,
) {
  const host = document.querySelector<HTMLElement>("[data-site-search]");
  const trigger = host?.querySelector<HTMLButtonElement>(":scope > button");
  const dialog = host?.querySelector("dialog");
  const close = dialog?.querySelector("[data-search-close]");
  const input = dialog?.querySelector("input");
  const status = dialog?.querySelector<HTMLElement>('[role="status"]');
  const results = dialog?.querySelector<HTMLElement>("[data-search-results]");
  if (!host || !trigger || !dialog || !close || !input || !status || !results)
    return;

  const base = import.meta.env.BASE_URL.replace(/\/$/, "");
  const initial = Array.from(results.children);
  const idle = status.textContent;
  let sequence = 0;
  let timer: ReturnType<typeof setTimeout>;

  const unavailable = () =>
    host.inert ||
    document.documentElement.classList.contains("show--preferences");
  const open = () => {
    if (unavailable() || dialog.open) return;
    dialog.showModal();
    input.focus();
  };
  trigger.addEventListener("click", open);
  close.addEventListener("click", () => dialog.close());
  window.addEventListener("keydown", (event) => {
    if (
      (event.ctrlKey || event.metaKey) &&
      event.key.toLowerCase() === "k" &&
      !unavailable()
    ) {
      event.preventDefault();
      if (dialog.open) dialog.close();
      else open();
    }
  });

  const reset = (message = idle) => {
    results.replaceChildren(...initial);
    status.textContent = message;
  };
  const search = async (query: string, current: number) => {
    try {
      const indexUrl = `${base}/pagefind/pagefind.js`;
      const pagefind = await import(/* @vite-ignore */ indexUrl);
      const matches = await pagefind.search(query, {
        filters: { section: "documentation" },
      });
      if (current !== sequence) return;
      const hits: { data: () => Promise<SearchPage> }[] =
        matches?.results ?? [];
      const pages = await Promise.all(
        hits.slice(0, limit).map((hit) => hit.data()),
      );
      if (current !== sequence) return;
      const links = pages.flatMap(renderPage);
      results.replaceChildren(...links);
      status.textContent =
        limit && hits.length > limit
          ? `Showing up to ${limit} results.`
          : links.length
            ? `${links.length} ${links.length === 1 ? "result" : "results"} found.`
            : (status.dataset.empty ?? "No results found.");
    } catch {
      if (current === sequence)
        reset(
          status.dataset.error ??
            "Search is unavailable. Please try again later.",
        );
    }
  };
  const update = () => {
    const query = input.value.trim();
    const current = ++sequence;
    clearTimeout(timer);
    results.scrollTop = 0;
    if (!query) return reset();
    if (import.meta.env.DEV)
      return reset(
        status.dataset.preview ?? "Search is available in a production build.",
      );
    results.replaceChildren();
    status.textContent = "Searching…";
    timer = setTimeout(() => search(query, current), 200);
  };
  input.addEventListener("input", update);
  trigger.disabled = false;
  return { dialog, input, results, update };
}
