#!/usr/bin/env node
/**
 * ADR-002 §5C (#594) — print one measurement-record revision for the
 * `openclaw.sessions_spawn` contract, read from an OpenClaw install's shipped
 * `dist` schema and its `package.json` version string. Entry.
 *
 *   node scripts/measure-native-contract.mjs --root <openclaw install root>
 *   node scripts/measure-native-contract.mjs --root <root> --check
 *
 * `--check` exits 1 unless the record in
 * `scripts/native-contracts/openclaw-sessions-spawn.json` already carries a
 * revision for exactly this host version with exactly these fields — the
 * "re-measure, do not hand-widen" gate for the next host schema move. A usage
 * error exits 2.
 *
 * This file runs the command every time it is loaded and exports nothing. The
 * command is `scripts/tooling-lib/native-contract-record.mjs`, which does
 * nothing when imported; import that, never this (#1205). This file used to be
 * both, and chose between them by comparing `process.argv[1]` with its own
 * `import.meta.url`, so a launch through a symlinked path measured nothing and
 * exited 0.
 *
 * Node core only. Reads files; never executes host code, never spawns.
 */

import { runMeasureNativeContract } from './tooling-lib/native-contract-record.mjs';

process.exitCode = runMeasureNativeContract(process.argv.slice(2));
