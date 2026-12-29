import { documentationPath } from "../data/documentation.ts";

export const site = {
  origin: "https://ctf-flags.dev",
  name: "ctf-flags.dev",
  shortName: "ctf-flags.dev",
  description:
    "CTF writeups and challenge solutions from a solo enthusiast. Explore practical walkthroughs and tips for tackling cybersecurity challenges.",
  language: "en",
  locale: "en_US",
  themeColor: "#10201a",
  backgroundColor: "#10201a",
  menuLabel: "Menu",
  skipLinkLabel: "Skip to content",
  navigation: [
    { label: "Writeups", path: "/" },
    { label: "Resources", path: "/resources/" },
    { label: "Utilities", path: "/utilities/" },
    ...(documentationPath
      ? [{ label: "Documentation", path: documentationPath }]
      : []),
  ],
  navigationGroups: [] as {
    id: string;
    label: string;
    items: { label: string; path: string }[];
  }[],
} as const;

export function fullPageTitle(title?: string) {
  return title ? `${title} | ${site.name}` : site.name;
}
