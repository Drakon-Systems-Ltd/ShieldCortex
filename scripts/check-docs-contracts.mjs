#!/usr/bin/env node
/**
 * Guard for the CI step "Docs contracts (node:test)" (#847) — executable entry.
 *
 *   node scripts/check-docs-contracts.mjs [dir]
 *
 * Fails the step unless the `*.node-test.mjs` files in scripts/docs-contract/
 * equal scripts/docs-contract/manifest.txt. Exit 0 on a match, 1 otherwise. The
 * rules are documented in `./check-docs-contracts-lib.mjs`.
 *
 * This file is an ENTRY POINT, not an importable API: importing it runs the
 * gate. Import helpers from `./check-docs-contracts-lib.mjs`.
 *
 * It calls main() unconditionally, with no "am I main?" guard. Any such guard
 * compares argv[1] with this module's identity, and both directions of that
 * guess were wrong (#1205): through a symlink or `node --entry-url` it said
 * "not main" and the gate exited 0 without checking; with an alias of this file
 * passed as an importer's data it said "main" and an import ran the gate.
 */

import { main } from './check-docs-contracts-lib.mjs';

main();
