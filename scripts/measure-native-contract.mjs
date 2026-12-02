#!/usr/bin/env node
/**
 * ADR-002 §5C (#594) — print one measurement-record revision for the
 * `openclaw.sessions_spawn` contract, read from an OpenClaw install's shipped
 * `dist` schema and its `package.json` version string. Executable entry.
 *
 *   node scripts/measure-native-contract.mjs --root <openclaw install root>
 *   node scripts/measure-native-contract.mjs --root <root> --check
 *
 * `--check` exits 1 unless the record in
 * `scripts/native-contracts/openclaw-sessions-spawn.json` already carries a
 * revision for exactly this host version with exactly these fields — the
 * "re-measure, do not hand-widen" gate for the next host schema move.
 *
 * This file is an ENTRY POINT, not an importable API: importing it runs the
 * CLI. Import from `./measure-native-contract-lib.mjs`.
 *
 * It calls main() unconditionally, with no "am I main?" guard. Any such guard
 * compares argv[1] with this module's identity, and both directions of that
 * guess were wrong (#1205): through a symlink or `node --entry-url` it said
 * "not main" and `--check` exited 0 with no output; with an alias of this file
 * passed as an importer's data it said "main" and an import ran the CLI.
 *
 * Node core only. Reads files; never executes host code, never spawns.
 */

import { main } from './measure-native-contract-lib.mjs';

main();
