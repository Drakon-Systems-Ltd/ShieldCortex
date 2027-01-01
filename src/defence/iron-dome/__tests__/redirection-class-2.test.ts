/**
 * Redirections are read behind the command they belong to: the stopped shell calls
 * of both collections, with every shape in front of them. The second half of the
 * calls; the first is in `redirection-class-1.test.ts`.
 */
import { describe, expect, it } from '@jest/globals';
import { SHAPES } from './fixtures/redirections.js';
import { compareRows, failuresIn, halfOf, stoppedRows, type Comparison } from './fixtures/redirection-checks.js';

describe('a redirection in front of a stopped call', () => {
  const rows = stoppedRows();
  const half = halfOf(rows, 2);

  it('keeps the decision and every name, for each row of this half and each shape', () => {
    let result: { compared: Comparison; places: number } | undefined;
    const failures = failuresIn(() => { result = compareRows(half); });
    const { compared, places } = result!;
    expect(compared.weaker).toEqual([]);
    expect(failures).toEqual([]);
    // Two of the calls are allowed themselves behind the assignments of the last four shapes.
    expect({ rows: half.length, places, shapes: SHAPES.length, compared: compared.count, stopped: compared.stopped })
      .toEqual({ rows: 97, places: 97, shapes: 43, compared: 4171, stopped: 4163 });
  }, 240_000);
});
