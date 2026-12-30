/**
 * #1065 Phase 3: the time limit of a call without a script reader, and
 * the search for its derived surfaces.
 *
 *  - Once the limit is reached the search is not started, and no surface is
 *    judged after it.
 *  - The answer for the command itself is kept, and the call is held as not
 *    checked in full.
 *  - A call with a script reader does not have this limit.
 *
 * The clock is the module's test clock. Classifier inputs only: nothing here is
 * ever executed.
 */
import { afterAll, beforeEach, describe, expect, it, jest } from '@jest/globals';

const surfaces = await import('../command-model/block-surfaces.js');
let searches = 0;
let duringSearch: () => void = () => {};
jest.unstable_mockModule('../command-model/block-surfaces.js', () => ({
  ...surfaces,
  decodedLiteralPrograms: (text: string, leftOut?: () => void) => {
    searches++;
    duringSearch();
    return surfaces.decodedLiteralPrograms(text, leftOut);
  },
}));
const { __furtherJudgingForTest: seam, evaluateToolCall } = await import('../tool-action-guard.js');
type Verdict = ReturnType<typeof evaluateToolCall>;

const LIMIT = 1_800;
const TIME = 'script-check-time-limit';
const PUSH = ['git', 'push', '--force', 'origin', 'main'].join(' ');
const WIPE = ['r' + 'm', '-rf', '/'].join(' ');
const RESPELLED = `tr''ue`;

const realNow = seam.now;
let clock = 0;
beforeEach(() => { clock = 0; searches = 0; duringSearch = () => {}; seam.now = () => clock; });
afterAll(() => { seam.now = realNow; });

/** Judge `command` when the answer for the command itself is ready at `ready`. */
function judge(command: string, ready: number, reader = false): Verdict {
  let first = true;
  seam.now = () => { if (first) { first = false; return 0; } return Math.max(clock, ready); };
  return evaluateToolCall('Bash', { command }, undefined, reader ? { resolveScriptSource: () => null } : undefined);
}
const short = (v: Verdict): unknown => ({ decision: v.decision, severity: v.severity, time: v.signals.includes(TIME) });
const HELD = { decision: 'require_approval', severity: 'dangerous', time: true };

describe('the limit is reached before the search for derived surfaces', () => {
  it.each([['at the limit', LIMIT], ['past the limit', 60_000]])('%s: the search is not started and the call asks', (_label, ready) => {
    expect(short(judge(`${RESPELLED}; true`, ready))).toEqual(HELD);
    expect(searches).toBe(0);
  });
  it('an ask of the command keeps its signals, reason and tier', () => {
    const v = judge(`${RESPELLED}; ${PUSH}`, 60_000);
    expect(short(v)).toEqual(HELD);
    expect(v.signals).toContain('git-force-push');
    for (const rule of ['git-force-push', TIME]) expect(v.reason).toContain(rule);
    expect(searches).toBe(0);
  });
  it('a block of the command stays as it is', () => {
    const command = `${RESPELLED}; ${WIPE}`;
    const late = judge(command, 60_000);
    expect(short(late)).toEqual({ decision: 'block', severity: 'catastrophic', time: false });
    expect(late).toEqual(judge(command, 0));
    expect(searches).toBe(0);
  });
  it('control: just before the limit the search runs', () => {
    judge(`${RESPELLED}; true`, LIMIT - 1);
    expect(searches).toBe(1);
  });
  it('control: a call with a script reader is searched', () => {
    expect(judge(`${RESPELLED}; true`, 60_000, true).decision).toBe('allow');
    expect(searches).toBe(1);
  });
});

describe('the limit is reached during the search', () => {
  beforeEach(() => { duringSearch = () => { clock = LIMIT; }; });
  it('no surface is judged and the call asks', () => {
    // Only the derived surface holds this rule, so its name shows a judged one.
    const command = PUSH.replace('push', "pu''sh");
    const v = judge(command, 1_500);
    expect(short(v)).toEqual(HELD);
    expect(v.signals).not.toContain('git-force-push');
    expect(searches).toBe(1);
    duringSearch = () => {};
    clock = 0;
    expect(judge(command, 0).signals).toContain('git-force-push');
  });
  it('an ask of the command is kept', () => {
    const v = judge(`${RESPELLED}; ${PUSH}`, 1_500);
    expect(short(v)).toEqual(HELD);
    expect(v.signals).toContain('git-force-push');
  });
  it('control: a search that finds no surface leaves the answer', () => {
    expect(judge('echo "a b"', 1_500).decision).toBe('allow');
    expect(searches).toBe(1);
  });
  it('control: a call with a script reader is not stopped by it', () => {
    clock = 0;
    expect(judge(`${RESPELLED}; true`, 1_500, true).decision).toBe('allow');
  });
});
