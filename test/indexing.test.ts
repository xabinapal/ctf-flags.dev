import assert from "node:assert/strict";
import test from "node:test";
import { isNoindexPath, shouldNoindexBuild } from "../src/lib/indexing.ts";

test("indexing mode accepts explicit booleans and rejects invalid settings", () => {
  assert.equal(shouldNoindexBuild(undefined), false);
  assert.equal(shouldNoindexBuild("false"), false);
  assert.equal(shouldNoindexBuild("true"), true);
  assert.throws(() => shouldNoindexBuild("yes"), /SITE_NOINDEX/);
});

test("per-page indexing exclusions respect the deployment base", () => {
  const excluded = ["/private/"];
  assert.equal(isNoindexPath("/private/", "/", excluded), true);
  assert.equal(isNoindexPath("/project/private/", "/project", excluded), true);
  assert.equal(isNoindexPath("/project/docs/", "/project", excluded), false);
});
