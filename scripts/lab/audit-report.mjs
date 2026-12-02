/**
 * Production-audit release gate — executable entry (#466). LAB ONLY.
 *
 *   npm run audit:release
 *   node scripts/lab/audit-report.mjs [--json] [extra npm audit flags]
 *
 * This file is an ENTRY POINT, not an importable API: importing it runs the
 * gate. Import helpers from `./audit-report-lib.mjs`.
 *
 * It calls main() unconditionally, with no "am I main?" guard. Any such guard
 * compares argv[1] with this module's identity, and both directions of that
 * guess were wrong (#1205): through a symlink or `node --entry-url` it said
 * "not main" and the gate exited 0 without auditing; with an alias of this
 * file passed as an importer's data it said "main" and an import ran the gate.
 * The exit codes and semantics are documented in the library.
 */

import { main } from './audit-report-lib.mjs';

main();
