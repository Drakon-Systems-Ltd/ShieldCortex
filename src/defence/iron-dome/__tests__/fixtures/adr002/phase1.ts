/**
 * Phase 1 — command model (shadow mode). Epic line: #519.
 */
import type { FrozenFixture } from './types.js';

export const PHASE1_FIXTURES: FrozenFixture[] = [
  {
    id: '519/tokeniser-growth-repeated-word',
    issue: 519,
    phase: 1,
    class: 'cost',
    status: 'settled',
    what: 'one long statement of a repeated package-manager word: scan time must grow linearly with token count',
    // The #519 repro: no guard-package token, no dangerous match. The id keeps
    // "tokeniser" because other changes refer to it; the cost was in two
    // package-install table rows, not the tokeniser.
    build: (n) => ({ tool: 'Bash', args: { command: 'npm ls ' + 'npm '.repeat(n) + 'other-helper' } }),
    // Stops at 8000: a 16000-token statement is over the command size cap and
    // returns in about 6 ms without reaching the tokeniser.
    sizes: [2000, 4000, 8000],
    effects: ['read'],
    targets: ['cwd'],
    adr: 'LOG',
    expect: { verdict: 'any', maxGrowthPerDoubling: 3 },
    why: '#519 measured 81 / 285 / 1080 ms at 2000 / 4000 / 8000 tokens on d8625b86 (about x4 per doubling). '
      + 'Still quadratic on main 7da096fb: 17 / 59 / 229 ms on the fleet test runner, ratios 3.49 and 3.91; 3.89 to 3.94 for 4000 to 8000 over three more runs (12 Nov 2026). '
      + 'The cost was not the tokeniser: a CPU profile put it in two regex table rows, DANGEROUS install-package-global '
      + 'and SENSITIVE local-package-install, which the regex engine retried from every package-manager word. '
      + 'Fixed by a linear row scan that runs each row\'s own regex sticky at its first match (no verdict change; '
      + '#1211, merged to main as 675e809e, which moved this row from known-gap to settled). '
      + 'Opt-in report on the builder host, 4 Dec 2026, three runs each a best of 3: before (main 6a5e8f1f) '
      + '130-366 / 628-1177 / 3631-7316 ms, ratio 4000 to 8000 of 5.96, 3.09 and 6.42; '
      + 'after 16-32 / 18-43 / 37-79 ms, ratio 4000 to 8000 of 1.55, 1.83 and 2.06. '
      + 'The ratio stays a report only (ADR002_CORPUS_REPORT=1), never asserted; CI holds linearity through the scan\'s '
      + 'step counter in row-scan-linear-519.test.ts (ratio <= 2.2 per doubling), which counts the scan\'s own work.',
  },
];
