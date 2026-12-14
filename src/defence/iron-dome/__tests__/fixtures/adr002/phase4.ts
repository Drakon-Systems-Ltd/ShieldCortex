/**
 * Phase 4 — one decision function; taint as an audit flag; measurement.
 * Epic line: #556 (the ADR-002 tracker).
 *
 * At Phase 0 the line is a note. The decision function does not exist yet, so
 * there is no call to evaluate. Authored on 4 Dec 2026.
 */
import type { FrozenFixture } from './types.js';

export const PHASE4_FIXTURES: FrozenFixture[] = [
  {
    id: '556/note-decision-function-totality',
    issue: 556,
    phase: 4,
    class: 'note',
    status: 'note',
    what: 'decide(effects, targets, situation, taint, posture) is total and single-valued; measurement lives outside the corpus',
    effects: [],
    targets: [],
    adr: 'LOG',
    why: 'Totality is a property test written with the function, over every combination of its inputs, not a '
      + 'fixture row. The measurement the line closes on (the §5A replay and the §5B effect-witness run against the '
      + 'pre-registered bars) lives in scripts/guard-effect-fixtures/ and scripts/guard-policy-replay.mjs. Session '
      + 'taint ships as a flag on audit rows only (v3 §3.4). Two #1005 labels are homed here: read-secret-file '
      + '(taint) and the "who asked" part of post-unrequested (provenance); their notes sit on the #1005 line.',
  },
];
