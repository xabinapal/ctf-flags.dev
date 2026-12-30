# ctf-flags.dev

A static Astro site for browsing Capture The Flag writeups, finding resources
and using browser-based utilities. It is published at
[ctf-flags.dev](https://ctf-flags.dev/).

## Get started

Use Node.js 26.13.1 or later in the Node 26 line, npm 12.2.3 or later in the
npm 12 line, and Make. If you use mise, `mise install` installs the versions in
[mise.toml](mise.toml); prefix the commands below with `mise exec --`.

```sh
make dev
```

This installs dependencies when needed and starts the site at
`http://localhost:4321`.

## Customize

- Set the site details, colors, navigation and labels in `src/lib/site.ts`.
- Set the social image and critical font preloads in `src/lib/site-assets.ts`.
- Edit pages in `src/pages/` and resource categories in `src/content/resources/`.
  Each YAML filename supplies a category key.
- Add a competition in `_competitions/<key>.md` with `key`, `title`, `start_date`
  and `end_date`. Use ISO dates and put the description in the Markdown body.
- Add a writeup in `_writeups/<key>/<slug>.md` with `title` and `competition`.
  The latter must match the competition key. Use names without `@` for
  `author` and `writeup_author`. See `src/content.config.ts` for optional fields.
- Keep filenames stable. They determine the public `/competitions/<key>/` and
  `/competitions/<key>/<slug>/` links. Store media and downloads under
  `public/assets/files/<key>/<slug>/`. Use `/assets/files/<key>/<slug>/<file>`
  for Markdown links and attachment URLs.
- Reuse the components in `src/components/site/` and layouts in `src/layouts/`.
  The archive and utilities have their own components under `src/components/`.
- Keep branding in `src/assets/`, including `og-image.png` and the local fonts.
  Adjust the styles in `src/styles/`.

## Configuration

Copy `.env.example` to `.env` for optional settings. Analytics is disabled by
default. To enable it, set `PUBLIC_ENABLE_CONSENT=true` and
`PUBLIC_GA_MEASUREMENT_ID`, then update the consent inventory in
`src/data/cookies.ts` and your site's privacy information. `PUBLIC_*` values
are included in the generated site and must not contain secrets.

`PUBLIC_CLOUDFLARE_COOKIE` lists `cf_clearance` under necessary cookies. It
defaults to `false` on GitHub Pages and `true` on Cloudflare. Set it to `true`
for GitHub Pages behind Cloudflare. Cloudflare controls when it sets the cookie.

Production builds generate `/sitemap.xml` and `/llms.txt`. The `/llms.txt` index
links to Markdown versions of the homepage, competitions and resource categories.
Archive links use `.md` files when available. The combined resources
page and interactive utilities have no Markdown versions. Use `data-llms-ignore`
to omit an element. Run `make build` and `make preview` to view the files locally.

`SITE_NOINDEX=true` marks built HTML pages `noindex` without changing the
sitemap, Markdown or integrations. To exclude individual pages from the
sitemap and Markdown, add their paths to `noindexPaths` in `src/lib/indexing.ts`.

For builds outside the deployment workflow, export `ASTRO_SITE_ORIGIN` and
`ASTRO_BASE_PATH` to set the public URL and path. They default to
`https://ctf-flags.dev` and `/`.

## Build and check

```sh
make build          # Build the site in dist/
make preview        # Preview the existing build
make test           # Check the built site
make release-gates  # Run all checks, including browser tests
```

Browser checks require Chromium: `npx playwright install --only-shell chromium`.
On Linux, Playwright may also need system dependencies (`--with-deps`). Run
`make help` to see all available commands.

CI runs the full suite for the configured path. The extra `/project` build
runs the artifact checks and browser tests marked `@subpath`.

## Deploy

In the repository's **Settings → Pages**, select **GitHub Actions** as the
publishing source. Pushes to `main` run the release gates and deploy the checked
build. The workflow obtains the site origin and base path from GitHub Pages.
Pull requests targeting `main` run CI checks. Both workflows use the same
single-line `PUBLIC_*` repository variables. Keep the custom domain set to
`ctf-flags.dev` and consistent with `public/CNAME`.

## Maintenance

The temporary SVGO overrides in `package.json` address vulnerable selector
dependencies. Review the [upstream update](https://github.com/svg/svgo/pull/2357)
before removing them, and rerun the audit and SVG, artifact, and browser checks.

## License

The Supernova starter uses the Apache License 2.0. See [LICENSE](LICENSE).
The original archive, downloads and artwork retain their existing terms.
Font licenses are in `src/assets/fonts/`.
