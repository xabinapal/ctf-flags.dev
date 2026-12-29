import type { APIRoute } from "astro";
import icon from "../assets/app-icon.svg?url";
import { site } from "../lib/site";

const base = import.meta.env.BASE_URL.replace(/\/$/, "");
export const GET: APIRoute = () =>
  new Response(
    JSON.stringify({
      name: site.name,
      short_name: site.shortName,
      description: site.description,
      lang: site.language,
      start_url: `${base}/`,
      scope: `${base}/`,
      display: "standalone",
      background_color: site.backgroundColor,
      theme_color: site.themeColor,
      icons: [
        { src: icon, sizes: "any", type: "image/svg+xml", purpose: "any" },
      ],
    }),
    { headers: { "Content-Type": "application/manifest+json; charset=utf-8" } },
  );
