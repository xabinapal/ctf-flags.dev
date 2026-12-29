import headingFont from "../assets/fonts/asul-latin.woff2?url";
import technicalFont from "../assets/fonts/inconsolata-latin.woff2?url";
import source from "../assets/og-image.png";

export const socialImage = {
  src: source.src,
  width: source.width,
  height: source.height,
  type: "image/png",
  alt: "ctf-flags.dev brace logo above the heading “CTF writeups” and a short introduction to the archive.",
} as const;

export function fontPreloads(
  _path: string,
  _structuredData: object[],
): readonly string[] {
  return [headingFont, technicalFont];
}
