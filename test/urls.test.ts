import assert from "node:assert/strict";
import test from "node:test";
import { withBase } from "../src/lib/urls.ts";

test("deployment bases apply only to local paths", () => {
  assert.equal(
    withBase("/features/#faq", "/project/"),
    "/project/features/#faq",
  );
  assert.equal(withBase("/", "/"), "/");
  assert.equal(
    withBase("https://example.test/", "/project"),
    "https://example.test/",
  );
  assert.equal(withBase("//example.test/", "/project"), "//example.test/");
  assert.equal(withBase("#section", "/project"), "#section");
});
