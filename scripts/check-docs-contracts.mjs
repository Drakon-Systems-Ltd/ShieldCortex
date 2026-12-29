#!/usr/bin/env node
/**
 * Guard for the CI step "Docs contracts (node:test)" (#847). Entry.
 *
 * Fails the step unless the `*.node-test.mjs` files in scripts/docs-contract/
 * equal the list in scripts/docs-contract/manifest.txt and nothing else in that
 * directory is misnamed, so a renamed or unlisted contract cannot silently drop
 * out of the glob the step runs.
 *
 * Dependency-free. Usage: node scripts/check-docs-contracts.mjs [dir]
 * Exit 0 when the directory matches the manifest, 1 otherwise (each problem is
 * printed as a GitHub `::error::` line).
 *
 * This file runs the check every time it is loaded and exports nothing. The
 * check is `scripts/tooling-lib/docs-contract-manifest.mjs`, which does nothing
 * when imported; import that, never this (#1205). This file used to be both,
 * and chose between them by comparing `process.argv[1]` with its own
 * `import.meta.url`, so a launch through a symlinked path checked nothing and
 * exited 0.
 */

import { runDocsContractCheck } from './tooling-lib/docs-contract-manifest.mjs';

process.exitCode = runDocsContractCheck(process.argv.slice(2));
