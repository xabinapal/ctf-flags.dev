import assert from "node:assert/strict";
import test from "node:test";
import { breadcrumbLd, faqLd, serializeJsonLd } from "../src/lib/seo.ts";

test("structured data preserves breadcrumb order and links", () => {
  const data = breadcrumbLd(
    [
      { name: "Home", path: "/" },
      { name: "Features", path: "/features/" },
      { name: "External", path: "https://docs.example.org/guide/" },
      { name: "Protocol-relative", path: "//example.org/reference/" },
    ],
    "https://example.test",
    "/project/",
  );
  assert.deepEqual(
    data.itemListElement.map((item) => [item.position, item.item]),
    [
      [1, "https://example.test/project/"],
      [2, "https://example.test/project/features/"],
      [3, "https://docs.example.org/guide/"],
      [4, "https://example.org/reference/"],
    ],
  );
});

test("FAQ data is serialized without allowing script termination", () => {
  const text = serializeJsonLd(
    faqLd([
      { question: "Question?", answer: "</script><script>unexpected</script>" },
    ]),
  );
  assert.ok(!text.includes("<"));
  assert.equal(
    JSON.parse(text).mainEntity[0].acceptedAnswer.text,
    "</script><script>unexpected</script>",
  );
});
