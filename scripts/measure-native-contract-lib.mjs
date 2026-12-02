/**
 * ADR-002 §5C (#594) — library for `scripts/measure-native-contract.mjs`.
 *
 * This file holds the CLI's logic and `main()`, and has no side effect on
 * import. The executable is `scripts/measure-native-contract.mjs`, a thin entry
 * that calls `main()` unconditionally. They are separate files because a module
 * that guesses "am I the entry point?" from argv[1] fails open: through a
 * symlink or under `node --entry-url` the guess was false and `--check` exited
 * 0 with no output; with an alias of the script passed as an importer's data
 * it was true and an import ran the CLI (#1205). Import from this file, never
 * from the entry. The measurer itself is `./lib/native-contract-measure.mjs`.
 *
 * RECORD_PATH resolves from THIS module's `import.meta.url`, which Node gives
 * as a realpath.
 *
 * `--check` exits 1 unless the record in
 * `scripts/native-contracts/openclaw-sessions-spawn.json` already carries a
 * revision for exactly this host version with exactly these fields — the
 * "re-measure, do not hand-widen" gate for the next host schema move. A usage
 * error (including a missing `--root`) exits 2.
 *
 * Node core only. Reads files; never executes host code, never spawns.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { measureInstalledHost } from './lib/native-contract-measure.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const RECORD_PATH = path.join(HERE, 'native-contracts', 'openclaw-sessions-spawn.json');

function usage(msg) {
  if (msg) process.stderr.write(`${msg}\n`);
  process.stderr.write('usage: measure-native-contract.mjs --root <openclaw install root> [--check]\n');
  process.exit(2);
}

/**
 * Parse `argv`, measure, and (with `--check`) compare against the record.
 * Returns the exit code; a usage error exits 2 directly.
 *
 * @param {string[]} argv arguments after the script
 */
export function run(argv) {
  let root = null;
  let check = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--root') root = argv[++i];
    else if (argv[i] === '--check') check = true;
    else usage(`unknown argument ${argv[i]}`);
  }
  if (!root) usage('--root is required');
  const revision = measureInstalledHost(path.resolve(root));
  if (!check) {
    process.stdout.write(`${JSON.stringify(revision, null, 2)}\n`);
    return 0;
  }
  const record = JSON.parse(readFileSync(RECORD_PATH, 'utf8'));
  const match = (record.revisions ?? []).find((r) => r.hostVersion === revision.hostVersion);
  if (!match) {
    process.stderr.write(`no recorded revision for host ${revision.hostVersion}; measured fields: ${revision.fields.join(', ')}\n`);
    return 1;
  }
  const a = JSON.stringify([...match.fields].sort());
  const b = JSON.stringify(revision.fields);
  if (a !== b) {
    process.stderr.write(`recorded revision ${revision.hostVersion} differs from the install\n  recorded: ${a}\n  measured: ${b}\n`);
    return 1;
  }
  process.stdout.write(`record matches host ${revision.hostVersion}: ${revision.fields.length} declared fields\n`);
  return 0;
}

/**
 * The CLI. `scripts/measure-native-contract.mjs` calls this unconditionally;
 * nothing in this module runs on import.
 */
export function main(argv = process.argv.slice(2)) {
  try {
    process.exit(run(argv));
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
}
