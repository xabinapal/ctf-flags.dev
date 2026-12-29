import { satteri } from "@astrojs/markdown-satteri";
import type { MarkdownRenderer } from "astro/markdown";
import { type DefaultTreeAdapterTypes, parseFragment } from "parse5";
import { withBase } from "./urls.ts";

type Node = DefaultTreeAdapterTypes.Node;

/** Archive authors use root-relative links and wide Markdown tables. */
export function archiveProcessor(base = "/") {
  return satteri({
    hastPlugins: [
      {
        name: "archive-markdown",
        element: {
          filter: ["a", "img", "table", "th", "td"],
          visit(node, ctx) {
            if (node.tagName === "table") {
              ctx.wrapNode(node, {
                raw: '<div class="markdown-table-scroll" role="region" aria-label="Scrollable table" tabindex="0"></div>',
              });
              return;
            }
            if (node.tagName === "th" || node.tagName === "td") {
              // The Markdown exporter reads column alignment from the align attribute.
              const align = String(node.properties.style).match(
                /^text-align: (left|center|right)$/,
              )?.[1];
              if (align) {
                ctx.setProperty(node, "align", align);
                ctx.setProperty(node, "style", null);
              }
              return;
            }
            const key = node.tagName === "a" ? "href" : "src";
            const path = node.properties[key];
            if (typeof path === "string")
              ctx.setProperty(node, key, withBase(path, base));
          },
        },
      },
    ],
  });
}

let renderer: Promise<MarkdownRenderer> | undefined;

export async function renderSummary(markdown = "") {
  renderer ??= archiveProcessor(import.meta.env.BASE_URL).createRenderer({
    syntaxHighlight: false,
  });
  const { code } = await (await renderer).render(markdown);
  return code;
}

export function truncateWords(text: string, limit = 160) {
  const words = text.trim().split(/\s+/u);
  const result: string[] = [];
  let length = 0;
  for (const [index, word] of words.entries()) {
    length += (index === 0 ? 0 : 1) + [...word].length;
    if (length > limit && index < words.length - 1)
      return `${result.join(" ")}...`;
    result.push(word);
  }
  return result.join(" ");
}

const blockTags = new Set([
  "article",
  "blockquote",
  "br",
  "div",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "hr",
  "li",
  "ol",
  "p",
  "pre",
  "section",
  "table",
  "td",
  "th",
  "tr",
  "ul",
]);

function textContent(node: Node): string {
  if ("value" in node) return node.value;
  if (!("childNodes" in node)) return "";
  const text = node.childNodes.map(textContent).join("");
  return "tagName" in node && blockTags.has(node.tagName) ? ` ${text} ` : text;
}

export function plainText(html: string) {
  return textContent(parseFragment(html)).replace(/\s+/gu, " ").trim();
}

export function htmlExcerpt(html = "") {
  return truncateWords(plainText(html));
}

export function writeupIntro(html: string) {
  const content = parseFragment(html).childNodes;
  const first = content.find(
    (node) =>
      "tagName" in node || ("value" in node && node.value.trim() !== ""),
  );
  const startsWithHeading = Boolean(
    first && "tagName" in first && /^h[1-6]$/u.test(first.tagName),
  );
  const heading = content.findIndex(
    (node) => "tagName" in node && node.tagName === "h2",
  );
  const paragraph =
    heading === -1
      ? undefined
      : content
          .slice(heading + 1)
          .find((node) => "tagName" in node && node.tagName === "p");
  return {
    startsWithHeading,
    description: paragraph ? truncateWords(textContent(paragraph)) : "",
  };
}
