/** Add the deployment base to local paths, leaving external URLs untouched. */
export function withBase(path: string, base: string): string {
  if (!path.startsWith("/") || path.startsWith("//")) return path;
  return `${base.replace(/\/+$/, "")}${path}`;
}
