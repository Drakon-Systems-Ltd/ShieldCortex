# ADR-002 Phase 1 status record (epic #1065)

**State at this change: Phase 1 is open.** Three inert slices and one partial word-parity measurement are merged. Two gaps are open. This file is a record only: commit ids, counts, file names and the open gaps. It changes no code, test, workflow, default, posture or block list, and it ticks no epic line.

All facts below were read at `main` `ff65a785` (5 Dec 2026). Each kind of fact has its own source:

- The measurement counts come from the hosted CI run on that commit, run id `47500645376`.
- The corpus counts come from the corpus record, `ADR-002-frozen-corpus.md`, at that commit.
- The commit ids, PR numbers, merge dates and file names come from Git metadata. What this record says a file does comes from the file as committed at that commit.
- The two statements about imports (in the notes under "What is merged") come from the author's own name search at that commit.

No test and no measurement was run locally to produce this record. The name search is a read of the tree, not a run.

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
- **#1210 changed a guard file.** Its 4-line change to `tool-action-guard.ts` adds `export` to two existing functions. At `ff65a785` a name search finds one importer of those two names, the parity test. That search is the author's own. The independent checks are still to be done at stage E3 (see below).

## What the parity measurement covers

`adr002-word-parity-1065.test.ts` compares the live statement tokeniser with the comparison-view words, one statement at a time, for corpus rows whose ADR-002 decision is LOG.

- It is a measurement. It asserts that each row is readable, and that the set of non-exec rows carrying a command key equals a fixed list in the test (one entry today). Match, mismatch and unresolved are reported, not asserted.
- A row is reported unresolved as soon as one statement has no comparison view. Unresolved takes precedence over mismatch, so the mismatch count is a floor.
- It reads committed fixtures only and prints ids, labels and counts only.
- It does not cover rows whose decision is not LOG, and it excludes LOG rows that are notes or build-cost rows.
- It does not compare anything beyond words: no effects, no targets, no decisions.
- It changes no Guard verdict.

## Denominators

Each row names its source. "corpus" is `ADR-002-frozen-corpus.md` at `ff65a785`. "run" is the summary line of run `47500645376` (the same line in all three test jobs). "derived" is worked out from other rows in this table, as a sum or a difference.

| Count | Value | Source |
|---|---|---|
| Fixtures in the corpus | 225 | corpus |
| of which settled / known-gap / pending-decision / notes | 146 / 50 / 22 / 7 | corpus |
| Epic lines covered by at least one fixture | 27 of 27 | corpus |
| Fixtures with decision LOG (132 + 6 + 2) | 140 | derived |
| of which notes, excluded by construction | 6 | run |
| of which build-cost rows, excluded by construction | 2 | run |
| LOG rows in scope (`logRows`) | 132 | run |
| In-scope rows that are not shell rows, named in the summary and not compared | 17 | run |
| Rows measured (`shellRows`) | 115 | run |
| of which non-exec rows measured through the fixed list (`misread`) | 1 | run |
| Measured: match | 64 | run |
| Measured: mismatch (a floor, see above) | 3 | run |
| Measured: unresolved | 48 | run |
| Unreadable rows | 0 | run |
| Fixtures not measured (225 less 115) | 110 | derived |
| of which decision is not LOG (225 less 140) | 85 | derived |
| of which LOG but not compared (17 + 6 + 2) | 25 | derived |

In short: the first three rows are from the corpus record. The values 132, 17, 115, 1, 64, 3, 48 and 0, and the 6 and 2 excluded rows, are from the run. The values 140, 110, 85 and 25 are sums or differences of those.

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

**Other open items carried into E3.**

Two independent checks on #1210. They are separate checks and need different evidence.

- The historical diff: that the #1210 change to `tool-action-guard.ts` is export-only.
- The merged-tree audit: that the two names #1210 exported have no runtime importer in the merged E2 tree.

## What this record does not claim

- Phase 1 is not complete. No epic line is ticked, no issue is closed and no known-gap marker is removed on the strength of this file.
- No parity conclusion is drawn. The numbers above are a readout of one run.
- Nothing here bears on Watch mode, a release or any host.

## Stage E2 report (added 28 Dec 2026)

The report that Gap A above calls "not started" now exists: `src/defence/iron-dome/__tests__/adr002-coverage-report-1065.test.ts`. It is a test file only. It changes no runtime file, verdict, default or block list, and it does not change the word-parity test. Both gaps stay open. This section was written against release 5.32.4, not the commit named at the top of this file.

**What it covers.** Every committed fixture, in exactly one named class: compared, or not compared with a reason. It makes two comparisons and counts them separately:

- **Words (Gap B).** The live statement tokeniser against the comparison-view words, for every fixture whose call has a command key, whatever its decision. The `LOG` part uses the same row rule as the word-parity test, so its match, mismatch and unresolved counts can be checked against that test's own summary line in the same run. The `notLog` part is new. Every mismatch and every unresolved row has a reason class.
- **Effects (Gap A).** The command model's effect record against the effect kinds the corpus lists. The model records one effect kind today and gives no target and no decision, so only a row where it records an effect is compared. Every other row is counted under the reason it could not be compared.

**How to read it.** The CI log of each test job (macOS, and Linux on two Node versions) has one line that starts `ADR002_COVERAGE_SUMMARY `, followed by JSON. The verifier names the job read, and says whether the three lines are equal.

| Field | Meaning |
|---|---|
| `total` | Committed fixtures, read from the phase files. The denominator for the whole report. |
| `compared`, `comparedBy` | Fixtures where words, effects or both reached a match or a mismatch. |
| `notCompared`, `notComparedByReason` | All the others, one reason each. This includes the rows whose words are unresolved, as `words-unresolved:` and the reason class. |
| `words.all`, `words.LOG`, `words.notLog` | The word comparison, whole and split by decision. |
| `effects` | The effect comparison. `byDecision` counts what the model returned, or `not-run`, beside the corpus decision. It is not a score. |
| `rows` (in each section) | Fixtures in that section. For `words.LOG` and `words.notLog` this is only that decision's share of `total`. |
| `measured` (in each section) | Rows compared or left unresolved: the denominator for `match`, `mismatch` and `unresolved`. |
| `notCompared` (in each section) | Rows neither compared nor unresolved. Unlike the top-level field, it does not include unresolved rows. |
| `unreadable` | Rows the test could not read. Any value but 0 fails the test. |

At the top level `compared + notCompared` is `total`. In each section `compared + unresolved + notCompared` is `rows`, and each `...ByReason` list adds up to its own count. The test asserts those sums, that no fixture is unclassified, and that every row was readable. It does not assert match, mismatch or unresolved, and it fixes no total.

**What it does not show.** `no-effect-recorded` is neither agreement nor disagreement. A word match says the two readings agree, not that either is right. The word mismatch count is still a floor. The test file's header lists the other limits, what each reason class means and which classes cannot be told apart.

**Where the numbers come from.** None are given here. They come from the summary line of the hosted CI run on the merged E2 commit, and the verifier enters them in the table below with the run id and the commit.

## E3 verified readout

To be filled by the verifier, not by the author of this file or of the E2 report.

Each row names its own evidence: the verifier states it in the source column. Where a row below names the evidence, that is the kind required. A passing run does not stand in for a diff or a source audit. The source column takes one of three kinds:

- a hosted CI run: the run id and the commit it ran on
- a diff: the commit and its parent
- a source audit: the tree commit and the search used

| Item | Value | Source (one of the three kinds above) | Verifier | Date |
|---|---|---|---|---|
| Committed fixture count at the measured commit. Evidence: a hosted CI run on the merged E2 commit, with the run id and the commit it ran on stated | 226 (148 settled, 50 known-gap, 21 pending-decision, 7 notes) | Hosted CI run `52357471139` (push to `main`), commit `b65729ff`, jobs `161940569680` (Node 22.14.0) and `161940569783` (Node 24): the frozen-corpus summary line | Claude session (see note 1) | 30 Dec 2026 |
| Denominator printed by the E2 report. Evidence: a hosted CI run on the merged E2 commit, with the run id and the commit it ran on stated | `total` 226 = 117 compared + 109 not compared; `unreadable` 0 | Hosted CI run `52357471139` (push to `main`), commit `b65729ff`, jobs `161940569680` (Node 22.14.0) and `161940569783` (Node 24): the `ADR002_COVERAGE_SUMMARY` line. The two lines are equal. There is no macOS line from this run (note 2) | Claude session (see note 1) | 30 Dec 2026 |
| Run is on the merged commit, not a branch head. Evidence: a hosted CI run on the merged E2 commit, with the run id and the commit it ran on stated | Yes. Event `push`, branch `main`, head `b65729ff`, the squash commit of #1330. The run itself is marked failed because its macOS job never started (note 2) | Hosted CI run `52357471139` (push to `main`), commit `b65729ff`, jobs `161940569680` (Node 22.14.0) and `161940569783` (Node 24) | Claude session (see note 1) | 30 Dec 2026 |
| #1210 guard-file change is export-only. Evidence: the diff of `6c3a4f5b` against its parent for `tool-action-guard.ts` | Yes. Two lines change, and each only gains `export`: `splitCommandStatements` and `tokeniseStatement` | Diff: `6c3a4f5b` against its parent `6a5e8f1f`. With a leading `export ` removed from every line, the two versions of the file are identical | Claude session (see note 1) | 30 Dec 2026 |
| The two names #1210 exported have no runtime importer. Evidence: a reference and import audit of the merged E2 tree, with the commit and the search stated | Confirmed. Two files import them, both tests: `adr002-word-parity-1065.test.ts` and `adr002-coverage-report-1065.test.ts` | Source audit: tree `b65729ff`. `git grep -w` for each name over the whole tree, then every static, dynamic, namespace and re-export import of `tool-action-guard` outside the tests (note 3) | Claude session (see note 1) | 30 Dec 2026 |
| Gap A outcome (closed, or open with count and reason) | **Open.** The report now exists, but 1 of 226 fixtures has an effect comparison (a match). 99 are unresolved and 126 are not compared: 93 where the model recorded no effect, 33 where it was not run. In 16 of the 93 the corpus lists the one kind the model maps. No target and no decision is compared | Hosted CI run `52357471139` (push to `main`), commit `b65729ff`, jobs `161940569680` (Node 22.14.0) and `161940569783` (Node 24): `effects` in the summary line | Claude session (see note 1) | 30 Dec 2026 |
| Gap B outcome (closed, or open with count and reason) | **Open.** Of 195 measured rows, 110 match, 6 differ (a floor) and 79 are unresolved; 31 rows have no words to compare. Every difference and every unresolved row now has a reason class (note 4) | Hosted CI run `52357471139` (push to `main`), commit `b65729ff`, jobs `161940569680` (Node 22.14.0) and `161940569783` (Node 24): `words.all` in the summary line | Claude session (see note 1) | 30 Dec 2026 |

**Verdict: Phase 1 stays open.** Both #1210 checks pass. Gap A and Gap B are measured and remain open. This readout ticks no epic line.

Notes on the readout:

1. **Verifier.** An interactive Claude session on the owner's machine, which posts as `mkdelta221`. It is not an owner decision. The session wrote neither E1 nor E2. The E2 commit carries a Claude co-author line, so this is a separate session but not a different kind of reviewer.
2. **macOS.** Job `161940569425` of the run was cancelled with no steps run, because no hosted runner picked it up. The pull request run `52299925227` on head `f985d466` passed on all three jobs, macOS included, and all three print the same summary line as the two Linux jobs above. The Git trees of `f985d466` and `b65729ff` are identical (`4fc00a29`). That is supporting evidence from a branch head, not a macOS result for the merged commit.
3. **Limits of the source audit.** Inside `tool-action-guard.ts` both functions are still used by the live Guard, as they were before #1210. The one non-test script that imports the whole module, `scripts/guard-row-cost-report.mjs`, does not name either function. The same name search at `ae2c56fa` finds the same two importing files.
4. **Reasons in Gap B.** The differences are 4 `redirect-operator-kept` and 2 `characters-not-normalised`. The unresolved rows are 28 `unterminated-quote`, 26 `expansion`, 12 `compound-grammar`, 9 `heredoc` and 4 `unsupported-character`. For the `LOG` rows, the 64 match, 3 mismatch and 48 unresolved equal the word-parity test's own summary line in the same jobs.

The numbers describe `b65729ff`. Later commits changed the corpus and the command model, so they are not a readout of current `main`.

**Later change to an earlier note (30 Dec 2026).** "The command model has no production consumer" was true at `ff65a785`. Since #1227, `tool-action-guard.ts` imports `command-model/effects.ts` for the shadow record, which changes no decision. At `c9b9314d` (release 5.32.6) the guard also uses `command-model/comments.ts` when it judges a call, and `send-destinations.ts` uses two option tables from `effects.ts`. Since #1276 (`ae2c56fa`) the guard also uses `command-model/block-surfaces.ts` and the function `credentialEgressForCommand` from `effects.ts` when it judges a call. The shadow record still changes no decision. No production file outside `command-model/` imports the lexer, the tree or the comparison view directly. Outside `command-model/`, two files import the lexer or the comparison view, both tests: the word-parity test and the E2 report.
