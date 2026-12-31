/**
 * The guard has two word splitters: a plain one for every statement, and one that
 * also notes redirections, for the statements whose `git` words it reads. The
 * steps of the second one stay the same when other lines stand in the command or
 * in a script. The steps are the engine's own block counts, read through
 * `node:inspector`, so both functions stay private to the guard. This resets and
 * then stops the engine's coverage counting for the whole process, so it can't
 * share a process with a coverage tool that uses it.
 *
 * Classifier input only: nothing here is executed.
 */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { Session } from 'node:inspector';

interface Counted { functionName: string; ranges: { count: number }[] }
interface Coverage { result: { url: string; functions: Counted[] }[] }

const session = new Session();
/** One request to the engine. It answers before `post` returns. */
function ask<T>(method: string, params: object = {}): T {
  let failed: Error | null = null;
  let answer: unknown;
  session.post(method, params, (error: Error | null, result?: object) => {
    failed = error;
    answer = result;
  });
  if (failed) throw failed;
  return answer as T;
}
let guard: typeof import('../tool-action-guard.js');
let alone: ReturnType<typeof steps>;
let restore = (): void => {};
beforeAll(async () => {
  session.connect();
  ask('Profiler.enable');
  ask('Profiler.startPreciseCoverage', { callCount: true, detailed: true });
  // Loaded after the counting starts: the engine adds block counts when it compiles.
  guard = await import('../tool-action-guard.js');
  // As in guard-script-reads.test.ts.
  const seam = guard.__furtherJudgingForTest;
  const realNow = seam.now;
  restore = () => { seam.now = realNow; };
  seam.now = () => 0;
  alone = steps(GIT);
}, 120_000);
afterAll(() => {
  restore();
  try {
    ask('Profiler.stopPreciseCoverage');
    ask('Profiler.disable');
  } finally {
    session.disconnect();
  }
});

const PLAIN = 'quotedWords';
const NOTING = 'wordsAndRedirections';
const GIT = `git ${['pu', 'sh'].join('')} --force origin main 2>/w/err`;
const OTHER = 'echo hello > /w/log\n';

/** The steps of both splitters in one call: how often the busiest block of each ran. */
function steps(command: string, script?: string): { plain: number; noting: number; signals: string[] } {
  ask('Profiler.takePreciseCoverage');   // sets the counts to zero
  const { signals } = guard.evaluateToolCall('Bash', { command }, undefined, { resolveScriptSource: () => script ?? null });
  const functions = ask<Coverage>('Profiler.takePreciseCoverage').result
    .filter(({ url }) => url.endsWith('/tool-action-guard.ts'))
    .flatMap((file) => file.functions);
  const of = (name: string): number =>
    Math.max(0, ...functions.filter((f) => f.functionName === name).flatMap((f) => f.ranges.map((r) => r.count)));
  return { plain: of(PLAIN), noting: of(NOTING), signals };
}

describe('the splitter that notes redirections', () => {
  it('takes its steps for the statement of a `git` word', () => {
    expect(alone.signals).toEqual(['git-force-push']);
    expect(alone.noting).toBeGreaterThanOrEqual(GIT.length);
    expect(alone.noting % GIT.length).toBe(0);
  });

  it.each([[10], [400]])('takes no step for %i other lines of a command', (lines) => {
    const { plain, noting, signals } = steps(OTHER.repeat(lines) + GIT);
    expect(signals).toEqual(['git-force-push']);
    expect(noting).toBeGreaterThan(0);
    expect(noting).toBe(alone.noting);
    expect(plain).toBeGreaterThanOrEqual(lines * (OTHER.length - 1));
  });

  it.each([[10], [400]])('takes no step for %i other lines of a script', (lines) => {
    const { plain, noting, signals } = steps('bash /w/a.sh', OTHER.repeat(lines) + GIT);
    expect(signals).toEqual(['git-force-push']);
    expect(noting).toBeGreaterThan(0);
    expect(noting).toBe(alone.noting);
    expect(plain).toBeGreaterThanOrEqual(lines * (OTHER.length - 1));
  });

  it('takes no step in a text without a `git` word', () => {
    expect(alone.noting).toBeGreaterThan(0);
    const { plain, noting } = steps(OTHER.repeat(400));
    expect(noting).toBe(0);
    expect(plain).toBeGreaterThanOrEqual(400 * (OTHER.length - 1));
  });
});
