import { mountConversions } from "./fields";

export function mountUrl(panel: HTMLElement) {
  mountConversions<string>(panel, {
    "url-plaintext": { decode: (value) => value, encode: (value) => value },
    "url-encoded": {
      encode: encodeURIComponent,
      decode(value) {
        try {
          return decodeURIComponent(value);
        } catch {
          throw new Error(
            "Use valid percent escapes containing UTF-8 bytes, such as %20.",
          );
        }
      },
    },
  });
}
