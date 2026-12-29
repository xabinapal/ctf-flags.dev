.DEFAULT_GOAL := help

.PHONY: help bootstrap dev fmt fmt-check lint security test test-artifacts test-browser test-integrations build preview ci release-gates

help: ## Show the canonical repository commands.
	@awk 'BEGIN {FS = ":.*## "; print "Repository commands:"} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

bootstrap: ## Install locked project dependencies.
	@node -e 'const [major, minor, patch] = process.versions.node.split(".").map(Number); if (major !== 26 || minor < 13 || (minor === 13 && patch < 1)) { console.error(`Node.js 26.13.1+ is required (found $${process.versions.node})`); process.exit(1) }'
	@node -e 'const [major, minor, patch] = process.argv[1].split(".").map(Number); if (major !== 12 || minor < 2 || (minor === 2 && patch < 3)) { console.error(`npm 12.2.3+ in the npm 12 line is required (found $${process.argv[1]})`); process.exit(1) }' "$$(npm --version)"
	@npm ci

node_modules/.package-lock.json: package.json package-lock.json
	@$(MAKE) bootstrap

dev: node_modules/.package-lock.json ## Install dependencies if needed and start the local development server.
	@npm run dev

fmt: ## Format the website source.
	@npm run format

fmt-check: ## Check source formatting.
	@npm run format:check

lint: ## Run Biome lint and Astro diagnostics.
	@npm run lint
	@npm run check

security: ## Check dependencies for known vulnerabilities.
	@npm audit --audit-level=high

test: build ## Test the built site.
	@npm test

test-artifacts: build ## Verify generated HTML, links, metadata, sitemaps and budgets.
	@npm run test:artifacts

test-browser: build ## Run browser accessibility and navigation checks.
	@npm run test:browser

test-integrations: ## Test non-delivering integration fixtures in a temporary build.
	@node test/run-integrations.ts

build: ## Build the static website.
	@npm run build

preview: ## Preview the production build locally.
	@npm run preview

ci: fmt-check lint security test test-browser test-integrations ## Run the website checks used in CI.

release-gates: ci ## Run all pre-release checks.
