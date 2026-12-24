/**
 * Production-audit release gate — LAB ONLY, never shipped (#466). Entry.
 *
 *     exit 0  <=>  every production advisory is either fixed or waived in
 *                  docs/security/audit-waivers.md, and no waiver has expired.
 *
 * Usage:
 *   npm run audit:release                 # the gate
 *   node scripts/lab/audit-report.mjs --json
 *   node scripts/lab/audit-report.mjs --omit=optional   # extra npm audit flags
 *
 * Environment:
 *   SC_AUDIT_TIMEOUT_MS   wall-clock deadline for the `npm audit` subprocess
 *                         (default 120000; it is SIGKILLed on expiry, exit 2)
 *
 * Exit codes: 0 pass, 1 unwaived advisory or expired/invalid waiver,
 *             2 could not run `npm audit`, or its output is not a usable
 *               report. Undecidable is NOT zero findings.
 *
 * This file runs the gate every time it is loaded and exports nothing. The
 * gate itself — waiver parsing, report validation, classification and the
 * `npm audit` subprocess — is `scripts/tooling-lib/audit-gate.mjs`, which does
 * nothing when imported; import that, never this (#1205). This file used to be
 * both, and chose between them by comparing `process.argv[1]` with its own
 * `import.meta.url`. Through a symlinked path the two spellings differed, the
 * gate did not run, and the process exited 0.
 */

import { runAuditGate } from '../tooling-lib/audit-gate.mjs';

process.exitCode = runAuditGate(process.argv.slice(2));
