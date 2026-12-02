/**
 * ADR-002 §5C (#594) — library behind `scripts/measure-native-contract.mjs`:
 * measure one revision of the `openclaw.sessions_spawn` contract from an
 * OpenClaw install's shipped `dist` schema and its `package.json` version
 * string, and with `--check` compare it with the measurement record in
 * `scripts/native-contracts/openclaw-sessions-spawn.json` — the "re-measure,
 * do not hand-widen" gate for the next host schema move.
 *
 * Importing this module runs nothing. The command runs from its entry, which
 * calls `runMeasureNativeContract()` every time it is loaded; tests import this
 * file instead (#1205). The measuring itself is
 * `scripts/lib/native-contract-measure.mjs`.
 *
 * Node core only. Reads files; never executes host code, never spawns.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { measureInstalledHost } from '../lib/native-contract-measure.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

/** The measurement record, resolved from this module (scripts/tooling-lib/). */
export const RECORD_PATH = path.join(HERE, '..', 'native-contracts', 'openclaw-sessions-spawn.json');

export const USAGE = 'usage: measure-native-contract.mjs --root <openclaw install root> [--check]';

/**
 * Read the command line. Returns `{ root, check }`, or `{ usageError }` naming
 * the first problem: an unknown argument stops the scan where it stands, and
 * `--root` with no value is the same as no `--root`.
 */
export function parseMeasureArgs(argv) {
  let root = null;
  let check = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--root') root = argv[++i];
    else if (argv[i] === '--check') check = true;
    else return { usageError: `unknown argument ${argv[i]}` };
  }
  if (!root) return { usageError: '--root is required' };
  return { root, check };
}

/**
 * Compare a measured revision with a parsed record. `code` is 0 only when the
 * record carries a revision for exactly this host version with exactly these
 * fields; `message` is the line to print (stdout on 0, stderr otherwise).
 */
export function checkRevisionAgainstRecord(record, revision) {
  const match = (record.revisions ?? []).find((r) => r.hostVersion === revision.hostVersion);
  if (!match) {
    return {
      code: 1,
      message: `no recorded revision for host ${revision.hostVersion}; measured fields: ${revision.fields.join(', ')}`,
    };
  }
  const a = JSON.stringify([...match.fields].sort());
  const b = JSON.stringify(revision.fields);
  if (a !== b) {
    return {
      code: 1,
      message: `recorded revision ${revision.hostVersion} differs from the install\n  recorded: ${a}\n  measured: ${b}`,
    };
  }
  return { code: 0, message: `record matches host ${revision.hostVersion}: ${revision.fields.length} declared fields` };
}

/**
 * Run the command once over `argv` (the arguments after the script name) and
 * return its exit code: 0 printed or matched, 1 measurement or check failed
 * (the reason on stderr), 2 usage error. Never exits the process.
 */
export function runMeasureNativeContract(argv) {
  try {
    const args = parseMeasureArgs(argv);
    if ('usageError' in args) {
      process.stderr.write(`${args.usageError}\n${USAGE}\n`);
      return 2;
    }
    const revision = measureInstalledHost(path.resolve(args.root));
    if (!args.check) {
      process.stdout.write(`${JSON.stringify(revision, null, 2)}\n`);
      return 0;
    }
    const record = JSON.parse(readFileSync(RECORD_PATH, 'utf8'));
    const { code, message } = checkRevisionAgainstRecord(record, revision);
    (code === 0 ? process.stdout : process.stderr).write(`${message}\n`);
    return code;
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}
