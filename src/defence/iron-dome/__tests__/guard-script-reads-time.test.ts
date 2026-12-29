/**
 * The time limit on the further scripts of one call (see
 * guard-script-reads.test.ts for what they are). The first evaluation is never
 * cut. When the clock leaves a further script unread or unjudged the call is
 * held at least for a human, with a signal of its own; when it leaves nothing
 * out, the answer is the one a fast clock gives, however long the call took.
 *
 * Classifier input only: nothing here is executed.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import {
  __furtherJudgingForTest as seam,
  evaluateToolCall,
  GUARD_PROMPT_ONLY_SIGNALS,
  type ToolGuardVerdict,
} from '../tool-action-guard.js';
import { PHASE2_FIXTURES } from './fixtures/adr002/phase2.js';

const TIME = 'script-check-time-limit';
const OPAQUE = 'opaque-script-invocation';
const ESC = 'privilege-escalation';
const GFP = 'git-force-push';
const LIMIT_MS = 2_000;
const CLEAN = 'echo hi\n';
const MARK = 'sudo true\n';
const PUSH = 'git push --force\n';
/** The committed row that blocks. */
const wipe = (): string => {
  const command = PHASE2_FIXTURES.find(f => f.id === '512/find-root-delete-control')?.args?.command;
  if (typeof command !== 'string') throw new Error('the committed corpus row moved');
  return `${command}\n`;
};
const BODY: Record<string, () => string> = { allow: () => CLEAN, ask: () => MARK, block: wipe };
const RANK: Record<string, number> = { allow: 0, require_approval: 1, block: 2 };
const DECISION: Record<string, string> = { allow: 'allow', ask: 'require_approval', block: 'block' };

type Files = Record<string, string>;
const file = (i: number): string => `/w/e${i}.sh`;
const typed = (n: number): string => Array.from({ length: n }, (_, i) => `bash ${file(i + 1)}`).join('\n');
const busy = (ms: number): void => { const end = performance.now() + ms; while (performance.now() < end); };

let clock = 0;
const realNow = seam.now;
beforeEach(() => { clock = 0; seam.now = () => clock; });
afterEach(() => { seam.now = realNow; delete seam.evaluated; delete seam.judged; });

/** Judge `command`; `onRead` runs after each file is handed over. */
function run(command: string, files: Files = {}, onRead?: (p: string) => void, tool = 'Bash', more: Record<string, unknown> = {}): ToolGuardVerdict {
  return evaluateToolCall(tool, { command, ...more }, undefined, {
    resolveScriptSource: p => { onRead?.(p); return files[p] ?? CLEAN; },
  });
}
const cut = (v: ToolGuardVerdict): void => {
  expect(v.signals).toEqual(expect.arrayContaining([TIME, OPAQUE]));
  expect(RANK[v.decision]).toBeGreaterThanOrEqual(1);
  expect(['dangerous', 'catastrophic']).toContain(v.severity);
  expect(v.reason).toContain('run fewer scripts in one command');
};

describe('the clock runs out', () => {
  // Scripts 1-8 are the first part, 9-16 and 17-24 the two further groups.
  const WHERE: Array<[string, number, () => ((p: string) => void) | undefined]> = [
    ['while the further scripts are read', 0, () => p => { if (p === file(11)) clock = LIMIT_MS + 1; }],
    ['before the first group', 0, () => p => { if (p === file(24)) clock = LIMIT_MS + 1; }],
    ['between two groups', 1, () => { seam.evaluated = () => { clock += 900; }; return undefined; }],
    ['inside the second group', 1, () => { seam.judged = (_s, g) => { if (g.index === 1) clock = LIMIT_MS + 1; }; return undefined; }],
  ];
  for (const [where, judged, arrange] of WHERE) {
    it.each(['allow', 'ask', 'block'].flatMap(first => ['allow', 'ask', 'block'].map(group => [first, group])))(
      `${where}: first part %s, first group %s`, (first, group) => {
        const files: Files = { [file(1)]: first === 'ask' ? PUSH : BODY[first]!(), [file(9)]: BODY[group]!() };
        const v = run(typed(24), files, arrange());
        cut(v);
        const want = Math.max(1, RANK[DECISION[first]!]!, judged > 0 ? RANK[DECISION[group]!]! : 0);
        expect(RANK[v.decision]).toBe(want);
        expect(v.severity).toBe(want === 2 ? 'catastrophic' : 'dangerous');
        if (first === 'ask' && want === 1) expect(v.signals).toContain(GFP);
        const names = [...v.signals, ...(v.extraSignals ?? [])];
        if (group === 'ask') expect(names.includes(ESC)).toBe(judged > 0);
      });
    it.each(['ask', 'block'])(`${where}: a script that would %s in a group not judged`, (body) => {
      const v = run(typed(24), { [file(17)]: BODY[body]!() }, arrange());
      // A block is looked for before the first check inside a group, so that
      // group ends with its answer and nothing is left out.
      if (where.startsWith('inside') && body === 'block') {
        expect(v).toMatchObject({ decision: 'block', signals: ['recursive-find-delete'] });
        return;
      }
      cut(v);
      expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous' });
      expect(v.signals).not.toContain(ESC);
    });
  }

  it('exactly at the limit a group still starts, and past it none does', () => {
    const at = (ms: number) => {
      let groups = 0;
      seam.judged = () => { groups++; };
      const v = run(typed(16), { [file(16)]: MARK }, p => { if (p === file(16)) clock = ms; });
      return { v, groups };
    };
    const on = at(LIMIT_MS);
    expect(on.groups).toBe(1);
    expect(on.v).toMatchObject({ decision: 'require_approval', signals: [ESC] });
    clock = 0;
    const past = at(LIMIT_MS + 1);
    expect(past.groups).toBe(0);
    cut(past.v);
  });

  it('no further file is asked for once the limit is past', () => {
    const asked: string[] = [];
    cut(run(typed(40), {}, p => { asked.push(p); if (p === file(12)) clock = LIMIT_MS + 1; }));
    expect(asked).toEqual(Array.from({ length: 12 }, (_, i) => file(i + 1)));
  });

  it('a long script needs more time left than a short one', () => {
    const at1900 = (body: string) => run(typed(9), { [file(9)]: body }, p => { if (p === file(9)) clock = LIMIT_MS - 100; });
    expect(at1900(MARK).signals).toEqual([ESC]);
    clock = 0;
    cut(at1900('echo hello world\n'.repeat(15_000)));
  });

  it('a surface that was finished before the stop keeps its find', () => {
    // The typed text and the text with the file spliced in are two surfaces.
    const command = `${typed(16)}\necho "$(cat /w/t)"`;
    // The stop comes at the start of the second surface, or inside it.
    for (const [body, decision, name, stopAt] of [[wipe(), 'block', 'recursive-find-delete', 1], [MARK, 'require_approval', ESC, 2]] as const) {
      clock = 0;
      const seen: string[] = [];
      seam.judged = (_s, g) => { seen.push(g.surface); if (seen.length === stopAt) clock = LIMIT_MS + 1; };
      const v = run(command, { [file(9)]: body });
      expect(new Set(seen).size).toBe(stopAt);
      cut(v);
      expect(v.decision).toBe(decision);
      expect(v.signals).toContain(name);
    }
  });

  it('each outer call has its own limit', () => {
    cut(run(typed(16), {}, p => { if (p === file(16)) clock += LIMIT_MS + 1; }));
    expect(run(typed(16), { [file(16)]: MARK })).toMatchObject({ decision: 'require_approval', signals: [ESC] });
  });

  it('is one of the prompt-only signals', () => {
    expect(GUARD_PROMPT_ONLY_SIGNALS).toContain(TIME);
  });

  it('the text for the call names no script', () => {
    const v = run(typed(16), {}, p => { if (p === file(16)) clock = LIMIT_MS + 1; });
    expect(JSON.stringify(v)).not.toContain('/w/');
  });
});

describe('nothing was left out', () => {
  const plain = (n: number, files: Files) => { clock = 0; delete seam.evaluated; delete seam.judged; return run(typed(n), files); };

  it.each([1, 8])('%i scripts, the clock far past the limit: the first evaluation is the answer', (n) => {
    for (const body of [CLEAN, MARK, wipe(), 'a\0b']) {
      const fast = plain(n, { [file(n)]: body });
      let evaluations = 0;
      seam.evaluated = () => { evaluations++; };
      const slow = run(typed(n), { [file(n)]: body }, () => { clock += 60_000; });
      expect(evaluations).toBe(1);
      expect(slow).toEqual(fast);
      expect(slow.signals).not.toContain(TIME);
    }
  });
  it.each([1, 8])('%i scripts, a reader that is slow in real time', (n) => {
    const fast = plain(n, { [file(n)]: MARK });
    seam.now = realNow;
    expect(run(typed(n), { [file(n)]: MARK }, () => busy((LIMIT_MS + 200) / n))).toEqual(fast);
  });

  it('nesting past what is followed adds the unread mark and no time signal', () => {
    let command = 'bash /w/e1.sh';
    for (let i = 0; i < 7; i++) command = `sh -c '${command.replace(/'/g, `'\\''`)}'`;
    const fast = run(command);
    expect(fast.signals).toEqual([OPAQUE]);
    seam.evaluated = () => { clock = LIMIT_MS + 1; };
    const slow = run(command);
    expect(slow).toEqual(fast);
  });

  // The clock is read a fixed number of times for a given call. It jumps at
  // each of those readings in turn.
  it.each([[9], [16], [24]])('%i scripts: whenever the clock runs out, the answer is the full one or a held one', (n) => {
    const files: Files = { [file(9)]: MARK, [file(n)]: MARK };
    const fast = plain(n, files);
    let readings = 0;
    seam.now = () => { readings++; return 0; };
    run(typed(n), files);
    const total = readings;
    expect(total).toBeGreaterThan(5);
    let full = 0;
    for (let k = 2; k <= total; k++) {
      readings = 0;
      seam.now = () => (++readings >= k ? LIMIT_MS + 1 : 0);
      const v = run(typed(n), files);
      if (v.signals.includes(TIME)) { cut(v); continue; }
      full++;
      expect(v).toEqual(fast);
    }
    // The last reading is taken after the last group ended: past the limit, and complete.
    expect(full).toBeGreaterThan(0);
    readings = 0;
    seam.now = () => (++readings >= total ? LIMIT_MS * 10 : 0);
    expect(run(typed(n), files)).toEqual(fast);
    expect(readings).toBe(total);
  });
  it('the last group is under way when the limit passes, in real time', () => {
    const files: Files = { [file(16)]: MARK };
    const fast = plain(16, files);
    let readings = 0;
    seam.now = () => { readings++; return 0; };
    run(typed(16), files);
    const total = readings;
    readings = 0;
    // The last reading is taken after the group, the one before it by the last
    // check inside the group. The clock stands still up to that check, so a
    // busy machine cannot fail it; the wait follows it, and real time counts.
    let since = 0, last = 0;
    seam.now = () => {
      if (++readings < total) {
        if (readings === total - 1) { since = performance.now(); busy(LIMIT_MS + 200); }
        return 0;
      }
      return (last = performance.now() - since);
    };
    expect(run(typed(16), files)).toEqual(fast);
    expect(readings).toBe(total);
    expect(last).toBeGreaterThan(LIMIT_MS);
  });
  it('the same call with one group left over is held', () => {
    const files: Files = { [file(16)]: MARK };
    seam.judged = (_s, g) => { if (g.index === 0) clock = LIMIT_MS - 1; };
    expect(run(typed(16), files).signals).toEqual([ESC]);
    clock = 0;
    const v = run(typed(17), files);
    cut(v);
    expect(v.signals).toContain(ESC);
  });
});

describe('a reader that is slow in real time', () => {
  // Each read takes at least 100 ms and starts within the limit, on any machine.
  it('40 files at 100 ms each: reading stops at the limit, and the call is held', () => {
    seam.now = realNow;
    let reads = 0;
    const v = run(typed(40), {}, () => { reads++; busy(100); });
    cut(v);
    expect(v.decision).toBe('require_approval');
    expect(reads).toBeGreaterThanOrEqual(8);
    expect(reads).toBeLessThanOrEqual(LIMIT_MS / 100 + 1);
  });
});

describe('no reader', () => {
  const nested = (n: number): string => {
    let out = 'bash /w/e1.sh';
    for (let i = 0; i < n; i++) out = `sh -c '${out.replace(/'/g, `'\\''`)}'`;
    return out;
  };
  it.each([
    ['9 names', typed(9), [OPAQUE]], ['300 names', typed(300), [OPAQUE]],
    ['nesting 3', nested(3), []], ['nesting 7', nested(7), []],
  ] as Array<[string, string, string[]]>)('%s: one evaluation, and its answer', (_name, command, signals) => {
    let evaluations = 0, groups = 0;
    seam.evaluated = () => { evaluations++; };
    seam.judged = () => { groups++; };
    clock = 1e9;
    const v = evaluateToolCall('Bash', { command });
    expect({ evaluations, groups }).toEqual({ evaluations: 1, groups: 0 });
    expect(v).toMatchObject({ decision: 'allow', signals });
    expect(v.extraSignals).toBeUndefined();
  });
});

describe('random compositions, with a clock that runs out at a random point', () => {
  it('never answers below the first part or a judged group, and never allows a cut call', () => {
    let seed = 20_260_808;
    const next = (n: number): number => { seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648; return Math.floor((seed / 2_147_483_648) * n); };
    const bodies = [CLEAN, CLEAN, CLEAN, MARK, PUSH, 'cp /w/a /w/b\n', 'a\0b', wipe()];
    let cuts = 0, whole = 0;
    for (let round = 0; round < 250; round++) {
      const n = 9 + next(40);
      const files: Files = {};
      for (let i = 1; i <= n; i++) if (next(6) === 0) files[file(i)] = bodies[next(bodies.length)]!;
      const alone = (scripts: string[]): ToolGuardVerdict => {
        const kept = { now: seam.now, evaluated: seam.evaluated, judged: seam.judged };
        seam.now = () => 0; delete seam.evaluated; delete seam.judged;
        const v = run(scripts.map(p => `bash ${p}`).join('\n'), files);
        Object.assign(seam, kept);
        return v;
      };
      let readings = 0;
      const stopAt = 2 + next(4 * n);
      const groups: string[][] = [];
      let finished = 0;
      seam.now = () => (++readings >= stopAt ? LIMIT_MS + 1 : 0);
      seam.evaluated = () => { finished = groups.length; };
      seam.judged = scripts => { groups.push(scripts); };
      const v = run(typed(n), files);
      const wasCut = v.signals.includes(TIME);
      delete seam.evaluated; delete seam.judged;
      if (wasCut) { cuts++; cut(v); } else whole++;
      // The last group started may be the one that was stopped.
      const judged = wasCut ? groups.slice(0, finished) : groups;
      const floor = Math.max(...[Array.from({ length: 8 }, (_, i) => file(i + 1)), ...judged].map(g => RANK[alone(g).decision]!));
      expect({ round, ok: RANK[v.decision]! >= floor }).toEqual({ round, ok: true });
    }
    expect(cuts).toBeGreaterThan(50);
    expect(whole).toBeGreaterThan(50);
  }, 60_000);
});
