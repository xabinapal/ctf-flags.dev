import assert from "node:assert/strict";
import { access, glob, readFile } from "node:fs/promises";
import { join, relative } from "node:path";
import test from "node:test";
import { utilityDetails } from "../src/lib/utilities.ts";
import { dist } from "./paths.ts";

test("the archive, resource categories and utilities keep their permalinks", async () => {
  for (const [source, pattern, section] of [
    ["_competitions", "*.md", "competitions"],
    ["_writeups", "*/*.md", "competitions"],
    ["src/content/resources", "*.yaml", "resources"],
  ]) {
    for await (const file of glob(pattern, { cwd: source })) {
      const slug = file.replace(/\.(md|yaml)$/, "");
      await access(join(dist, section, slug, "index.html"));
    }
  }
  for (const id of Object.keys(utilityDetails)) {
    await access(join(dist, "utilities", id, "index.html"));
  }
});

test("published media and downloads preserve the original bytes", async () => {
  const files = "assets/files";
  for await (const file of glob("**/*", {
    cwd: join("public", files),
    withFileTypes: true,
  })) {
    if (!file.isFile()) continue;
    const source = join(file.parentPath, file.name);
    const output = join(dist, relative("public", source));
    assert.ok((await readFile(source)).equals(await readFile(output)), source);
  }
});
