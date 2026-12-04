/**
 * ADR-002 frozen corpus (#1065, Phase 0): the index.
 *
 * `EPIC_LINES` is the list of issue lines that were unchecked on the epic when
 * the corpus was frozen (12 Nov 2026). Every one of them must end up with at
 * least one named fixture. `FROZEN_CORPUS` is what has been authored so far.
 *
 * STATE AT THIS COMMIT: the Phase 1 line (#519), every Phase 3 line and the
 * Phase 4 line have fixtures. The Phase 2 fixtures are not in the tree yet;
 * see `docs/architecture/ADR-002-frozen-corpus.md` for why and for what each
 * missing line needs. The test holds that gap as a known-gap, so CI goes red
 * when the last line is covered and the marker has not been removed.
 * #519's is a cost fixture, whose growth measurement is an opt-in report. The
 * SCN-009 reverse-shell fixtures are `settled` since #1088 and the two SCN-008
 * part A credential-store exfil fixtures since #1104. #1005's epic line stays
 * unchecked: the credential-named-variable exfil fixture is still `known-gap`
 * (#1065 Phase 2), and the Read-tool credential control (SCN-008c) is
 * `pending-decision`.
 *
 * PHASE 3 AND 4: authoring resumed on the owner's direction of 4 Dec 2026
 * (finish ADR-002), in an isolated in-process evaluator, with no live-guard
 * retry or rewording of the earlier refused write. Added: #504, #703, #662,
 * #995, #755 (a cost fixture and its long positive), #929, #1049, #588, the
 * remaining #1005 labels (three notes), the #885 note, and the #556 note in
 * `phase4.ts`. Each status was set from the verdict `main` returned in that
 * run, not from the issue text. #1114 joined the epic after the freeze: it is
 * listed in `EPIC_LINES_LATER_P3`, not in `EPIC_LINES`, and its fixtures are
 * in `phase3.ts`.
 *
 * PHASE 2: every Phase 2 line has named fixtures in `phase2.ts`, both the
 * eight frozen lines and the six added after the freeze (`EPIC_LINES_LATER`).
 * Authoring resumed on the owner's direction of 4 Dec 2026, in CI and an
 * isolated in-process evaluator only. Statuses come from main's verdicts
 * (6a5e8f1f): 75 settled, 28 known-gap, 6 pending-decision, 2 notes.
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
 * Phase 2 lines added to the epic AFTER the 12 Nov freeze. They are not part of
 * the frozen list above; each still needs a named fixture. The four B-* and
 * older-bypass lines all live on #1096, so each carries its fixture-id prefix.
 */
export const EPIC_LINES_LATER: EpicLine[] = [
  { issue: 1077, phase: 2, line: 'case 1 docstring and trailing-slash classification, plus the triple-quoted-string must-fire control' },
  { issue: 1096, phase: 2, idPrefix: 'b-cont-', line: 'B-CONT: #1079/#1093/#1096 continuation cases' },
  { issue: 1096, phase: 2, idPrefix: 'b-comment-', line: 'B-COMMENT: comment/string logical-line separators' },
  { issue: 1096, phase: 2, idPrefix: 'b-fspec-', line: 'B-FSPEC: format-spec literal gap, with actual-expression and harmless-literal controls' },
  { issue: 1096, phase: 2, idPrefix: 'older-', line: 'string-contained import scans and builtin help readback (older bypasses named in the #1096 body)' },
  { issue: 1113, phase: 2, line: 'primary comment stripper quote/control-character boundaries' },
];

/**
 * Phase 3 epic lines added AFTER the 12 Nov 2026 freeze, so they are not in
 * `EPIC_LINES`. The coverage test counts them as well. (To be merged with the
 * Phase 2 builder's `EPIC_LINES_LATER` when the two changes are integrated.)
 */
export const EPIC_LINES_LATER_P3: EpicLine[] = [
  { issue: 1114, phase: 3, line: 'quoted data output consumed by an executing pipeline (same class as #703)' },
];

export const FROZEN_CORPUS: FrozenFixture[] = [
  ...PHASE1_FIXTURES,
  ...PHASE2_FIXTURES,
  ...PHASE3_FIXTURES,
  ...PHASE4_FIXTURES,
];

export type { FrozenFixture } from './types.js';
