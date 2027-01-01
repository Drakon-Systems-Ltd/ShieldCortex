/**
 * The cost of the home-wide search check (#995): how often it is asked in one call,
 * and how its work grows with the length of a text. It reads a character a fixed
 * number of times, so what it adds to a call is bounded by the number of evaluations
 * and the length limit below.
 *
 * No fixed time is expected. Classifier input only: nothing here is run.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { expectLinearScaling } from './scaling-check.js';

const search = await import('../command-model/home-secret-search.js');
const lexer = await import('../command-model/lexer.js');
let searched: string[] = [];
jest.unstable_mockModule('../command-model/home-secret-search.js', () => ({
  ...search,
  homeWideSecretSearch: (...args: Parameters<typeof search.homeWideSecretSearch>) => { searched.push(args[0]); return search.homeWideSecretSearch(...args); },
}));
const { __furtherJudgingForTest: seam, evaluateToolCall } = await import('../tool-action-guard.js');

/** Texts one call derives at most, and the comment readings of each. */
const DERIVED = 8;
const READINGS = 2;
/** One more set of readings: the command itself. */
const MOST = (DERIVED + 1) * READINGS;

const RUNS = ['sh f', 'bash f', 'zsh f', 'dash f', 'ksh f', '/bin/sh f', '/bin/bash f', '/bin/dash f #'].join('; ');
/** One written file, run eight ways. */
const written = (unit: string, length: number): string => `echo "${unit.repeat(Math.floor(length / unit.length))}" > f; ${RUNS}`;

beforeEach(() => { searched = []; });

describe('how often the check is asked in one call', () => {
  // The clock stands still: on a slow machine the time limit would end the reading earlier.
  const realNow = seam.now;
  beforeEach(() => { seam.now = () => 0; });
  afterEach(() => { seam.now = realNow; });

  it.each([31_000, 49_000])('a written file of %d characters, run eight ways', (length) => {
    const v = evaluateToolCall('Bash', { command: `rg private ~; ${written('rg private ./x; ', length)}` });
    expect(v.signals).toContain('touch-sensitive-path');
    expect(searched.length).toBeGreaterThan(DERIVED);
    expect(searched.length).toBeLessThanOrEqual(MOST);
  });

  it('a call over the length limit is not read', () => {
    const v = evaluateToolCall('Bash', { command: 'rg private ~; '.repeat(7_200) });
    expect(v.signals).toContain('oversized-command');
    expect(searched).toEqual([]);
  });
});

/**
 * Characters read by string and pattern methods while `work` runs. This is a
 * counter of the work, not a clock. A sticky pattern reads from its position
 * only, so it counts for what it matched and one more character.
 */
function charactersRead(work: () => void): number {
  let read = 0;
  const undo: Array<() => void> = [];
  const count = (owner: object, method: PropertyKey, length: (self: unknown, args: unknown[], result: unknown) => number): void => {
    const original = Object.getOwnPropertyDescriptor(owner, method)!;
    const call = original.value as (...args: unknown[]) => unknown;
    Object.defineProperty(owner, method, {
      ...original,
      value(this: unknown, ...args: unknown[]) {
        const result = call.apply(this, args);
        read += length(this, args, result);
        return result;
      },
    });
    undo.push(() => { Object.defineProperty(owner, method, original); });
  };
  const own = (self: unknown): number => String(self).length;
  for (const method of ['includes', 'toLowerCase', 'split', 'replace', 'replaceAll', Symbol.iterator]) count(String.prototype, method, own);
  count(RegExp.prototype, 'test', (_self, args) => own(args[0]));
  count(RegExp.prototype, 'exec', (self, args, result) => (
    (self as RegExp).sticky ? own((result as RegExpExecArray | null)?.[0] ?? '') + 1 : own(args[0])
  ));
  try { work(); } finally { undo.forEach((restore) => { restore(); }); }
  return read;
}

describe('a long word is read once, not once per place that uses it', () => {
  const half = (unit: string, n: number): string => unit.repeat(Math.floor(n / 2 / unit.length));
  it.each<[string, (n: number) => string]>([
    ['a folder of pathname characters, per root', (n) => `cd /etc/${half('*', n)}; grep -r private ${half('. ', n)}`],
    ['a long first folder, per root', (n) => `cd /${half('A', n)}; grep -r private ${half('. ', n)}`],
    ['a folder, per statement', (n) => `cd /etc/${half('*', n)}; ${half('rg private .; ', n)}`],
    ['a folder, per command string', (n) => `cd /etc/${half('*', n)}; ${half("sh -c 'rg private .'; ", n)}`],
    ['a folder, inside two command strings', (n) => `sh -c "sh -c 'cd /etc/${half('*', n)}; grep -r private ${half('. ', n)}'"`],
    ['a pattern, per root', (n) => `grep -r ${half('k', n)} ${half('. ', n)}`],
    ['a word of a pattern, per alternative', (n) => `grep -r '${half('k', n)}${half('|a', n)}' ~`],
    ['a word, per launcher', (n) => `${'nice '.repeat(7)}${half('k', n)} ${half('a ', n)}`],
  ])('%s', (_name, build) => {
    const [small, large] = [4_000, 32_000].map((n) => charactersRead(() => { search.homeWideSecretSearch(build(n)); }));
    expect(small).toBeGreaterThan(4_000);
    // Eight times the length: eight times the work, with room for the fixed part.
    expect(large! / small!).toBeLessThan(10);
  });
});

describe('the cost of the check grows with its length', () => {
  const SIZE = 32_000;
  const fill = (unit: string, n: number): string => unit.repeat(Math.ceil(n / unit.length));

  it.each<[string, string]>([
    ['pipelines', '| rg private '], ['quoted text', "'a b' "], ['short commands', 'rg --hid private ./x; '], ['folders', 'cd a/b; rg private .; '],
    ['roots', './a '],
  ])('the home-wide search check: %s', (name, unit) => {
    expectLinearScaling(name, SIZE / 8, SIZE, (n) => {
      const text = `grep -r private ${fill(unit, n)}`;
      expect(lexer.lex(text).kind).toBe('tokens');
      return () => { search.homeWideSecretSearch(text); };
    });
  }, 60_000);
});
