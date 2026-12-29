import { resolve } from "node:path";

const prefix = (process.env.ASTRO_BASE_PATH ?? "").replace(/^\/+|\/+$/g, "");
export const base = prefix ? `/${prefix}` : "";
export const dist = resolve(process.env.ASTRO_OUTPUT_DIR || "dist");
