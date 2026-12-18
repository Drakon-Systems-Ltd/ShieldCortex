/**
 * Library for the CI step "Docs contracts (node:test)" guard (#847).
 *
 * That step runs `node --test scripts/docs-contract/*.node-test.mjs`. A contract
 * file renamed away from the `*.node-test.mjs` pattern, or a new one added with
 * another suffix, would silently stop running while CI stayed green. The guard
 * runs first and fails the step unless:
 *
 *   - every entry in scripts/docs-contract/ other than manifest.txt is named
 *     `<lowercase-name>.node-test.mjs`, and
 *   - the set of those files equals the list in scripts/docs-contract/manifest.txt
 *     (one file name per line; blank lines and `#` comments ignored; no
 *     duplicates).
 *
 * So the glob the step runs is exactly the manifest. Adding a contract means
 * adding its name to the manifest in the same change.
 *
 * Importing this module runs nothing. The guard runs from its entry,
 * `scripts/check-docs-contracts.mjs`, which calls `runDocsContractCheck()`
 * every time it is loaded; tests import this file instead (#1205). It lives
 * outside scripts/docs-contract/ because that directory may hold only contract
 * files and the manifest, and outside scripts/lib/ because that one ships.
 *
 * Dependency-free.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const MANIFEST_NAME = 'manifest.txt';
export const CONTRACT_NAME = /^[a-z0-9][a-z0-9-]*\.node-test\.mjs$/;

/**
 * The directory checked when no directory is given: scripts/docs-contract/,
 * resolved from this module (scripts/tooling-lib/), not from the entry or the
 * working directory.
 */
export const DEFAULT_CONTRACT_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'docs-contract');

/**
 * @param {string} dir the docs-contract directory
 * @returns {{ errors: string[], files: string[] }} problems found, and the
 *   contract files present (sorted)
 */
export function checkDocsContracts(dir) {
  const errors = [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (err) {
    return { errors: [`cannot read ${dir}: ${err.code ?? err.message}`], files: [] };
  }

  const files = [];
  for (const e of entries) {
    if (e.name === MANIFEST_NAME) continue;
    if (!e.isFile() || !CONTRACT_NAME.test(e.name)) {
      errors.push(`${e.name}: not a docs contract file name (expected <lowercase-name>.node-test.mjs); CI would not run it`);
      continue;
    }
    files.push(e.name);
  }
  files.sort();

  let manifestText;
  try {
    manifestText = fs.readFileSync(path.join(dir, MANIFEST_NAME), 'utf8');
  } catch (err) {
    errors.push(`${MANIFEST_NAME}: cannot read (${err.code ?? err.message})`);
    return { errors, files };
  }

  const listed = new Set();
  manifestText.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) return;
    if (!CONTRACT_NAME.test(line)) {
      errors.push(`${MANIFEST_NAME}:${i + 1}: "${line}" is not a docs contract file name`);
      return;
    }
    if (listed.has(line)) {
      errors.push(`${MANIFEST_NAME}:${i + 1}: "${line}" is listed twice`);
      return;
    }
    listed.add(line);
  });

  for (const name of listed) {
    if (!files.includes(name)) errors.push(`${name}: listed in ${MANIFEST_NAME} but not present; CI would not run it`);
  }
  for (const name of files) {
    if (!listed.has(name)) errors.push(`${name}: present but not listed in ${MANIFEST_NAME}`);
  }
  if (listed.size === 0) errors.push(`${MANIFEST_NAME}: lists no contract files`);

  return { errors, files };
}

/**
 * Check `argv[0]` (default: DEFAULT_CONTRACT_DIR), print the result, and return
 * the exit code: 0 when the directory matches the manifest, 1 otherwise, with
 * each problem printed as a GitHub `::error::` line. Never exits the process.
 */
export function runDocsContractCheck(argv) {
  const dir = argv[0] ?? DEFAULT_CONTRACT_DIR;
  const { errors, files } = checkDocsContracts(dir);
  if (errors.length > 0) {
    for (const e of errors) console.log(`::error::docs-contract: ${e}`);
    return 1;
  }
  console.log(`docs contracts: ${files.length} files match ${MANIFEST_NAME}`);
  return 0;
}
