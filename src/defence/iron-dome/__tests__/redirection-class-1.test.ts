/**
 * Redirections are read behind the command they belong to: the stopped shell calls
 * of both collections, with every shape in front of them. The first half of the
 * calls; the second is in `redirection-class-2.test.ts`.
 */
import { describe, expect, it } from '@jest/globals';
import { SHAPES } from './fixtures/redirections.js';
import { compareRows, failuresIn, halfOf, stoppedRows, type Comparison } from './fixtures/redirection-checks.js';

describe('a redirection in front of a stopped call', () => {
  const rows = stoppedRows();
  const half = halfOf(rows, 1);

  it('is in one of the two halves, for each row', () => {
    expect([...halfOf(rows, 1), ...halfOf(rows, 2)]).toEqual(rows);
    // Together with the other half: 197 places, 8471 comparisons, 8459 of them stopped.
    expect(rows).toHaveLength(194);
  });

  it('keeps the decision and every name, for each row of this half and each shape', () => {
    let result: { compared: Comparison; places: number } | undefined;
    const failures = failuresIn(() => { result = compareRows(half); });
    const { compared, places } = result!;
    expect(compared.weaker).toEqual([]);
    expect(failures).toEqual([]);
    // Four of the calls without the redirection are allowed themselves: `git $VERB`
    // behind the assignments of the last four shapes. There both answers are "allow".
    expect({ rows: half.length, places, shapes: SHAPES.length, compared: compared.count, stopped: compared.stopped })
      .toEqual({ rows: 97, places: 100, shapes: 43, compared: 4300, stopped: 4296 });
  }, 240_000);
});
