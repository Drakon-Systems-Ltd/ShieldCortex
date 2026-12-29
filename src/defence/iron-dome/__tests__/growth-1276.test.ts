/**
 * #1065 Phase 3 / #1276: the work grows in step with the input: for a shell's
 * option words, the trailing digits of a credential name, the option words after
 * `xargs`, the string literals of a program, the programs of a call and the search for
 * decoded literals.
 *
 * Each test times the same amount of text twice, in one piece and in short
 * pieces, and compares the two. No fixed time is expected.
 *
 * Classifier inputs only: nothing here is ever executed.
 */
import { describe, expect, it } from '@jest/globals';
import { decodedLiteralPrograms, routedProgramSurfaces } from '../command-model/block-surfaces.js';
import { credentialEgressForCommand } from '../command-model/effects.js';
import { __rowScanForTest as rowScan } from '../tool-action-guard.js';

/** Time of one piece of `pieces * size` against `pieces` pieces of `size`. */
function ratio(size: number, pieces: number, rounds: number, work: (n: number) => void): number {
  const best = (n: number, times: number): number => {
    let ms = Infinity;
    for (let k = 0; k < 7; k++) {
      const from = performance.now();
      for (let i = 0; i < times; i++) work(n);
      ms = Math.min(ms, performance.now() - from);
    }
    return ms;
  };
  best(size, pieces);                                   // compiled before it is timed
  return best(size * pieces, rounds) / best(size, pieces * rounds);
}

describe('the work grows in step with the input', () => {
  it('option words of a shell', () => {
    const work = (n: number): void => {
      const text = `sh -${'c'.repeat(n)}! "$(python3 -c 'print("ok")')"`;
      const start = text.indexOf('print');
      expect(routedProgramSurfaces(text, [{ start, end: start + 11, plane: 'inline' }])).toEqual([]);
    };
    expect(ratio(1_000, 16, 4, work)).toBeLessThan(5);
  }, 60_000);

  it('trailing digits of a credential name', () => {
    const work = (n: number): void => {
      const command = `curl -H "X-Key: $TOKEN_${'1'.repeat(n)}a" "$DEMO_URL"`;
      expect(credentialEgressForCommand(command).findings).toHaveLength(1);
    };
    expect(ratio(1_000, 16, 4, work)).toBeLessThan(5);
  }, 60_000);

  it.each<[string, string]>([
    ['closed', "'a', "], ['blank', "' ', "], ['open', "\\'"], ['open, of three kinds', '\\\'\\"\\`'],
  ])('string literals of a program: %s', (_label, piece) => {
    const work = (n: number): void => {
      const body = piece.repeat(n);
      const text = `python3 <<'PY' | sh\n${body}\nPY`;
      expect(routedProgramSurfaces(text, [{ start: 20, end: 20 + body.length, plane: 'heredoc' }]).length).toBeLessThan(2);
    };
    expect(ratio(400, 16, 4, work)).toBeLessThan(5);
  }, 60_000);

  it('programs whose output a tool saves', () => {
    const work = (n: number): void => {
      const piece = `python3 -c "print('ok')" | tee a.txt; `;
      const at = piece.indexOf('print');
      const regions = Array.from({ length: n }, (_, i) => ({ start: i * piece.length + at, end: i * piece.length + at + 11, plane: 'inline' as const }));
      expect(routedProgramSurfaces(piece.repeat(n), regions)).toHaveLength(n);
    };
    expect(ratio(60, 16, 4, work)).toBeLessThan(5);
  }, 60_000);

  it.each<[string, (n: number) => string]>([
    ['blanks before', n => `${' '.repeat(12 * n)}${'echo aGk= | base64 -d; '.repeat(n)}sh x`],
    ['blanks after', n => `${'echo aGk= | base64 -d; '.repeat(n)}sh x${' '.repeat(12 * n)}`],
    ['blanks inside', n => `X=$(${' '.repeat(12 * n)}${'echo aGk= | base64 -d; '.repeat(n)}sh x`],
  ])('decoded literals that nothing runs: %s', (_label, text) => {
    const work = (n: number): void => { expect(decodedLiteralPrograms(text(n))).toEqual([]); };
    expect(ratio(80, 16, 4, work)).toBeLessThan(5);
  }, 60_000);

  it.each<[string, (row: RegExp, text: string) => unknown]>([
    ['the row', (row, text) => row.exec(text)],
    ['its finder', (row, text) => rowScan.exec(row, text, 0)],
  ])('option words after xargs: %s', (_label, search) => {
    const row = rowScan.assignedRows().find(r => r.source.includes('xargs'))!;
    const work = (n: number): void => { expect(search(row, `xargs ${'--a '.repeat(n)}x`)).toBeNull(); };
    expect(ratio(8, 2, 100, work)).toBeLessThan(8);
  }, 60_000);

  it('control: the same words are still read', () => {
    const row = rowScan.assignedRows().find(r => r.source.includes('xargs'))!;
    for (const options of ['', '-0 ', '--null ', '-n 1 ', '-- ', '--a -b --c=d ']) {
      const text = `xargs ${options}sh${'red'} x`;
      expect([options, row.test(text), rowScan.exec(row, text, 0)?.[0]])
        .toEqual([options, options !== '-n 1 ', options === '-n 1 ' ? undefined : text.slice(0, -2)]);
    }
  });
});
