import { defineConfig } from "astro/config";
import llmsTxt from "astro-llms-txt";
import { archiveProcessor } from "./src/lib/markdown.ts";
import { createSiteConfig } from "./src/lib/site-config.ts";

const config = createSiteConfig();

config.markdown = {
  processor: archiveProcessor(config.base),
  shikiConfig: { theme: "css-variables", langAlias: { jinja2: "jinja" } },
};

// Competitions list their writeups, so only the parent belongs in llms.txt.
const writeupPaths = "/competitions/*/*";
const directory = llmsTxt({
  llmsFullTxt: false,
  exclude: ["/resources", "/utilities/**", writeupPaths],
});
const writeups = llmsTxt({
  include: writeupPaths,
  llmsTxt: false,
  llmsFullTxt: false,
});
config.integrations = config.integrations
  ?.flat()
  .map((integration) =>
    integration && integration.name === directory.name
      ? [directory, writeups]
      : integration,
  );

export default defineConfig(config);
