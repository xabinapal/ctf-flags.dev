import { withBase } from "./urls.ts";

/** Paths excluded from search indexing and the sitemap. */
export const noindexPaths: readonly string[] = ["/404.html"];

export function isNoindexPath(
  pathname: string,
  base: string,
  paths: readonly string[] = noindexPaths,
): boolean {
  const normalize = (path: string) => path.replace(/\/+$/, "") || "/";
  return paths.some(
    (path) => normalize(withBase(path, base)) === normalize(pathname),
  );
}

export function shouldNoindexBuild(value: string | undefined) {
  if (
    value !== undefined &&
    value !== "" &&
    value !== "true" &&
    value !== "false"
  ) {
    throw new Error("SITE_NOINDEX must be true or false");
  }
  return value === "true";
}
