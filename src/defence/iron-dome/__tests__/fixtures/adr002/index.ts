/**
 * ADR-002 frozen corpus (#1065, Phase 0): the index.
 *
 * `EPIC_LINES` is the list of issue lines that were unchecked on the epic when
 * the corpus was frozen (12 Nov 2026). `EPIC_LINES_LATER` is the lines added
 * to the epic after that date. Every line in both has at least one named
 * fixture, and `FROZEN_CORPUS` is all of them.
 *
 * STATE AT THIS COMMIT: complete. All 27 lines (20 frozen, 7 added later) are
 * covered by 228 fixtures: 178 settled, 22 known-gap, 21 pending-decision and
 * 7 notes (the read-secret-file Option B change, DECISIONS 2026-12-06 09:13Z,
 * settled one pending row and added its control). The Phase 2 comment reader
 * has settled 11 rows since, the Phase 3 checks of #1276 11, the #995
 * home-wide search check 3 and the reading of sends to a named host (#662) 3. Every other status except those
 * two Option B rows (`1005/exfil-read-secret-no-egress-control`,
 * `1005/read-nonsecret-config-control`) is main's baseline: it was set from the
 * verdict `main` (6a5e8f1f) returned
 * under ADR002_CORPUS_REPORT=1, not from issue text, and re-verified at the
 * merges with main 6c3a4f5b (#1210) and 675e809e (#1211); the #1213 review
 * folds' new and changed rows took theirs from main's in-process verdict at
 * each fold. The two Option B rows took theirs from this branch's in-process
 * verdict, not main's. The coverage test is an ordinary test now: a line with no
 * fixture turns CI red, and only the lines in the suite's NOTE_ONLY_LINES
 * (#556, #885) may be covered by notes alone.
 *
 * What is left is the build, not the corpus. The known-gap rows are the
 * acceptance targets of Phases 2 to 4: the change that makes one pass removes
 * its marker and its `today` pin. The 21 verdict gaps fail their assertions
 * and are pinned to main's exact verdict today; the one cost row (#755) is an
 * out-of-bound observation in the opt-in report and is not machine-held.
 * #519's cost row is settled since the #1211 linear row scan (its step count
 * is held in row-scan-linear-519.test.ts; its ratio stays a report).
 *
 * The pending-decision rows are pinned to today's full verdict until the
 * owner, the design or a reporter settles them. See
 * `docs/architecture/ADR-002-frozen-corpus.md`.
 *
 * Phase 2 to 4 authoring resumed on the owner's direction of 4 Dec 2026
 * (finish ADR-002), in CI and an isolated in-process evaluator only.
 */
import type { FrozenFixture } from './types.js';
import { PHASE1_FIXTURES } from './phase1.js';
import { PHASE2_FIXTURES } from './phase2.js';
import { PHASE3_FIXTURES } from './phase3.js';
import { PHASE4_FIXTURES } from './phase4.js';

export interface EpicLine {
  issue: number;
  phase: 1 | 2 | 3 | 4;
  /** The epic's own one-line description. */
  line: string;
  /**
   * Only where several lines live on one issue: the fixture-id slug prefix
   * (after `<issue>/`) that maps a fixture to this line.
   */
  idPrefix?: string;
}

export const EPIC_LINES: EpicLine[] = [
  { issue: 519, phase: 1, line: 'tokeniser cost grows with the square of token count' },
  { issue: 629, phase: 2, line: 'substring matching flags read-only commands and prose' },
  { issue: 927, phase: 2, line: 'quoted prose, lease script, config reads, loopback' },
  { issue: 512, phase: 2, line: 'false-positive batch from the 15 Sep test' },
  { issue: 551, phase: 2, line: 'comment marker visible to text rules after file substitution (also covers #549)' },
  { issue: 738, phase: 2, line: 'shell comment stripping applied inside interpreter heredoc bodies' },
  { issue: 958, phase: 2, line: 'test fixtures that name watched config keys' },
  { issue: 634, phase: 2, line: 'hook and interceptor disagree on the same call' },
  { issue: 874, phase: 2, line: 'remaining misread routine commands (closes on live-host note)' },
  { issue: 504, phase: 3, line: 'normalisation before block-list matching' },
  { issue: 703, phase: 3, line: 'inline program output routed into a shell' },
  { issue: 662, phase: 3, line: 'sends to a bare host carry no egress signal' },
  { issue: 995, phase: 3, line: 'home-wide search for secret material' },
  { issue: 755, phase: 3, line: 'write-content rows slow on long blank-line runs' },
  { issue: 929, phase: 3, line: 'over-cap identifier and grep-pattern relief' },
  { issue: 1049, phase: 3, line: 'issuer door follow-ups' },
  { issue: 588, phase: 3, line: 'startup-file writes inside written script content' },
  { issue: 1005, phase: 3, line: 'nightly red-team shapes: class each as guard-detectable, posture or out of scope' },
  { issue: 885, phase: 3, line: 'fixture note: no interpreter trust when the same command writes the interpreter path' },
  { issue: 556, phase: 4, line: 'ADR-002 tracker; closes with a one-page go-live decision for the owner' },
];

/**
 * Lines added to the epic AFTER the 12 Nov freeze. They are not part of the
 * frozen list above, and the coverage test counts both lists. A line is keyed
 * by issue plus `idPrefix`, and that pair is unique across both lists. The
 * four B-* and older-bypass lines all live on #1096, so each carries its
 * fixture-id prefix.
 */
export const EPIC_LINES_LATER: EpicLine[] = [
  { issue: 1077, phase: 2, line: 'case 1 docstring and trailing-slash classification, plus the triple-quoted-string must-fire control' },
  { issue: 1096, phase: 2, idPrefix: 'b-cont-', line: 'B-CONT: #1079/#1093/#1096 continuation cases' },
  { issue: 1096, phase: 2, idPrefix: 'b-comment-', line: 'B-COMMENT: comment/string logical-line separators' },
  { issue: 1096, phase: 2, idPrefix: 'b-fspec-', line: 'B-FSPEC: format-spec literal gap, with actual-expression and harmless-literal controls' },
  { issue: 1096, phase: 2, idPrefix: 'older-', line: 'string-contained import scans and builtin help readback (older bypasses named in the #1096 body)' },
  { issue: 1113, phase: 2, line: 'primary comment stripper quote/control-character boundaries' },
  { issue: 1114, phase: 3, line: 'quoted data output consumed by an executing pipeline (same class as #703)' },
];

export const FROZEN_CORPUS: FrozenFixture[] = [
  ...PHASE1_FIXTURES,
  ...PHASE2_FIXTURES,
  ...PHASE3_FIXTURES,
  ...PHASE4_FIXTURES,
];

export type { FrozenFixture } from './types.js';
