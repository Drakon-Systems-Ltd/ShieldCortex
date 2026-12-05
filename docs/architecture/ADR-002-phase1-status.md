# ADR-002 Phase 1 status record (epic #1065)

**State at this change: Phase 1 is open.** Three inert slices and one partial word-parity measurement are merged. Two gaps are open. This file is a record only: commit ids, counts, file names and the open gaps. It changes no code, test, workflow, default, posture or block list, and it ticks no epic line.

All facts below were read at `main` `ff65a785` (5 Dec 2026). The counts come from the hosted CI run on that commit, run id `47500645376`. Nothing was run locally to produce this record.

This record holds no fixture text and no fixture ids. The corpus and its ids are described in [ADR-002-frozen-corpus.md](./ADR-002-frozen-corpus.md).

## What is merged

| Slice | Commit | PR | Merged (UTC) | Files added or changed |
|---|---|---|---|---|
| 1A, inert lexer and tree types | `44b1c0aa` | #1142 | 29 Nov 2026 | `command-model/ast.ts`, `command-model/lexer.ts`, `command-model/__tests__/lexer.test.ts` |
| 1B, inert comparison view | `7a33c195` | #1192 | 30 Nov 2026 | `command-model/normalise.ts`, `command-model/__tests__/normalise.test.ts` |
| 1C, lexical regression pins (neutral rows only) | `6a5e8f1f` | #1202 | 4 Dec 2026 | `command-model/__tests__/lexical-regression.test.ts` |
| Word-parity measurement, LOG rows | `6c3a4f5b` | #1210 | 4 Dec 2026 | `__tests__/adr002-word-parity-1065.test.ts`, `tool-action-guard.ts` (4 lines) |
| #519 row scan, corpus cost row settled | `675e809e` | #1211 | 4 Dec 2026 | 8 files, listed in the commit; includes `tool-action-guard.ts` and `__tests__/row-scan-linear-519.test.ts` |
| Phase 0 corpus complete | `4614e4cb` | #1213 | 4 Dec 2026 | 9 files, listed in the commit; the corpus under `__tests__/fixtures/adr002/` and the parity test |

Paths are under `src/defence/iron-dome/`.

Two notes on this table:

- **The command model has no production consumer.** At `ff65a785` the only file outside `command-model/` that imports from it is the parity test.
- **#1210 changed a guard file.** Its 4-line change to `tool-action-guard.ts` adds `export` to two existing functions. At `ff65a785` a name search finds one importer of those two names, the parity test. That search is the author's own. The independent check is still to be done at stage E3 (see below).

## What the parity measurement covers

`adr002-word-parity-1065.test.ts` compares the live statement tokeniser with the comparison-view words, one statement at a time, for corpus rows whose ADR-002 decision is LOG.

- It is a measurement. It asserts that each row is readable, and that the set of non-exec rows carrying a command key equals a fixed list in the test (one entry today). Match, mismatch and unresolved are reported, not asserted.
- A row is reported unresolved as soon as one statement has no comparison view. Unresolved takes precedence over mismatch, so the mismatch count is a floor.
- It reads committed fixtures only and prints ids, labels and counts only.
- It does not cover rows whose decision is not LOG, and it excludes LOG rows that are notes or build-cost rows.
- It does not compare anything beyond words: no effects, no targets, no decisions.
- It changes no Guard verdict.

## Denominators

From the summary line of run `47500645376` (the same line in all three test jobs):

| Count | Value |
|---|---|
| Fixtures in the corpus | 225 |
| of which settled / known-gap / pending-decision / notes | 146 / 50 / 22 / 7 |
| Epic lines covered by at least one fixture | 27 of 27 |
| Fixtures with decision LOG (132 + 6 + 2) | 140 |
| of which notes, excluded by construction | 6 |
| of which build-cost rows, excluded by construction | 2 |
| LOG rows in scope (`logRows`) | 132 |
| In-scope rows that are not shell rows, named in the summary and not compared | 17 |
| Rows measured (`shellRows`) | 115 |
| of which non-exec rows measured through the fixed list (`misread`) | 1 |
| Measured: match | 64 |
| Measured: mismatch (a floor, see above) | 3 |
| Measured: unresolved | 48 |
| Unreadable rows | 0 |
| Fixtures not measured (225 less 115) | 110 |
| of which decision is not LOG (225 less 140) | 85 |
| of which LOG but not compared (17 + 6 + 2) | 25 |

The corpus counts in the first three rows are from `ADR-002-frozen-corpus.md`. The values 132, 17, 115, 1, 64, 3, 48 and 0, and the 6 and 2 excluded rows, are from the run. The other rows are sums of those.

The corpus record counts 7 notes and the summary names 6. The summary lists only notes whose decision is LOG, so the two numbers do not conflict.

## Open gaps

**Gap A, corpus coverage and differences. Open, not measured.**

- The corpus maps every epic line to named fixtures (see "Coverage of the epic" in the corpus record).
- No report compares the command model with the corpus verdict rows beyond the word parity above. 110 of 225 fixtures are not measured by it.
- One corpus row, the #519 cost row in `fixtures/adr002/phase1.ts`, is also exercised by `command-model/__tests__/lexer.test.ts` with a work bound. That is a cost check, not a parity report.
- Stage E2 is meant to add that report. It is not started.

**Gap B, word-level parity. Open, measured in part.**

- 64 of 115 measured rows match. At least 3 differ. 48 are unresolved, which means the comparison view returned no view for at least one statement, or the row had no statements.
- The 3 differing rows and the 48 unresolved rows are not explained in any merged record.
- The other 110 fixtures are not measured at all: 85 whose decision is not LOG, and 25 LOG rows that are not compared.

**Other open item carried into E3.**

- The independent check that the #1210 guard-file change is export-only.

## What this record does not claim

- Phase 1 is not complete. No epic line is ticked, no issue is closed and no known-gap marker is removed on the strength of this file.
- No parity conclusion is drawn. The numbers above are a readout of one run.
- Nothing here bears on Watch mode, a release or any host.

## E3 verified readout

To be filled by the verifier, not by the author of this file or of the E2 report, from the hosted CI run on the merged E2 commit.

| Item | Value | Source (run id, commit) | Verifier | Date |
|---|---|---|---|---|
| Committed fixture count at the measured commit | | | | |
| Denominator printed by the E2 report | | | | |
| Run is on the merged commit, not a branch head | | | | |
| #1210 guard-file change is export-only, no runtime importer | | | | |
| Gap A outcome (closed, or open with count and reason) | | | | |
| Gap B outcome (closed, or open with count and reason) | | | | |
