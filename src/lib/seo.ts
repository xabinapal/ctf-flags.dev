import { site } from "./site.ts";
import { withBase } from "./urls.ts";

export type Crumb = { name: string; path: string };
export type Faq = { question: string; answer: string };

/** Escape markup that could terminate a JSON-LD script element. */
export const serializeJsonLd = (data: unknown) =>
  JSON.stringify(data).replace(/</g, "\\u003c");

export function siteGraph(origin: string, base: string) {
  return {
    "@context": "https://schema.org",
    "@type": "WebSite",
    "@id": `${origin}${base}/#website`,
    url: `${origin}${base}/`,
    name: site.name,
    inLanguage: site.language,
  };
}

export function breadcrumbLd(crumbs: Crumb[], origin: string, base: string) {
  return {
    "@context": "https://schema.org",
    "@type": "BreadcrumbList",
    itemListElement: crumbs.map((crumb, index) => ({
      "@type": "ListItem",
      position: index + 1,
      name: crumb.name,
      item: new URL(withBase(crumb.path, base), origin).href,
    })),
  };
}

export function faqLd(faqs: Faq[]) {
  return {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: faqs.map((faq) => ({
      "@type": "Question",
      name: faq.question,
      acceptedAnswer: { "@type": "Answer", text: faq.answer },
    })),
  };
}
