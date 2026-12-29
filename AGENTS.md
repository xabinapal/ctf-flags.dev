# AGENTS.md

## Purpose and authority

This repository contains the Astro website for ctf-flags.dev. Preserve
published URLs, attribution and the original bytes of archive downloads.
When working inside CTF Army, leave the parent repository’s website pointer
to the operator.

This file is the repository-wide operating contract for coding agents. Follow
more specific `AGENTS.md` files only within their subtree.

## Structure and workflows

- `src/pages/` contains Astro pages. `src/content.config.ts` defines the
  `_competitions/`, `_writeups/` and `src/content/resources/` collections.
  Keep archive source paths compatible with the publishing workflow.
  `public/assets/files/` contains static media and downloads. Treat those
  files as data and do not run or reformat them.
  `src/components/site/` and `src/layouts/` contain shared components.
  `src/data/` contains site data. `src/lib/` contains shared helpers and
  build configuration, with browser code under `src/lib/browser/`.
  `src/assets/` contains branding and fonts, and `src/styles/` contains styling.
  `test/` contains TypeScript checks and their integration runner. Hosting
  constraints and dependency overrides are documented in `README.md`.
- Use Node.js 26.13.1+ in the Node 26 line and npm 12.2.3+ in the npm 12 line. `make dev` installs locked
  dependencies if needed and starts the development server.
- Run `make help` for repository commands. Validate the nearest affected behavior,
  then run applicable formatting, lint, security, test, and build checks. Use
  `make release-gates` for the full site release gate, including browser checks.
  Install Chromium with `npx playwright install --only-shell chromium` first.
  Integration checks use non-delivering fixtures and a temporary build.
- `dist/`, `.astro/`, and `node_modules/` are generated; do not commit them.
  `.tmp/` contains temporary test output; do not commit it. Keep npm's lockfile
  synchronized using npm when dependencies change.
- Pushes to `main` deploy the checked build to GitHub Pages; see `README.md`.

## Working discipline

- Inspect the working tree and relevant source before editing. Preserve unrelated
  user changes and keep changes bounded to the requested outcome.
- Do not deploy, publish, change remote settings or DNS, commit, amend, rebase,
  push, or rewrite history unless explicitly authorized.
- Keep local secrets out of source, generated output, logs, and fixtures. Avoid
  committing machine-local configuration.
- Reuse suitable capabilities. Review the maintenance, license, security,
  transitive impact, and operational cost of dependency changes.
- Keep documentation, configuration, Make targets, and CI synchronized when
  their behavior changes. Public claims and instructions must be verifiable.
- Preserve accessible semantic markup, keyboard navigation, focus visibility,
  readable contrast, responsive layouts, and reduced-motion behavior.

## Commits and completion

Use lowercase Conventional Commit titles without scopes: `feat`, `fix`, `docs`,
`refactor`, `perf`, `test`, `build`, `ci`, `chore`, or `revert`. Use `!` only
for intentional breaking changes. Do not add AI attribution or generated-by
statements. Commit only when authorized and at validated checkpoints.

Before declaring work complete, run applicable checks, confirm generated output
and the working tree contain no accidental files or secrets, update affected
documentation, and report checks not run and remaining risks. Update this file
when stable repository boundaries or workflows change.
