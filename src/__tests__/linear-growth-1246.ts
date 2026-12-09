/**
 * The timing guard for the #1246 visible-divider suites (r5, G2).
 *
 * An absolute wall-clock bound ("under 1500 ms") flaked on shared runners
 * (Sol r4 B1: 1.5-2.3 s on a loaded host for code that is linear). This
 * guard measures growth instead: it times `fn` on an input and on one twice
 * as long, best of three each after a warm-up, and requires the doubled input
 * to take under 3x the time (the runs interleaved, so load hits both sizes).
 * Linear code is about 2x on any runner, a
 * quadratic blow-up is about 4x. A loose absolute ceiling (10 s for the
 * doubled input) still catches a hang. Times under FLOOR_MS are lifted to
 * FLOOR_MS before the ratio, so timer noise on a very fast call cannot fail
 * it.
 */
import { expect } from '@jest/globals';

export const GROWTH_RATIO_MAX = 3;
export const ABSOLUTE_CEILING_MS = 10_000;
/** A per-test timeout that leaves room for 1 warm-up + 3 + 3 timed runs. */
export const GROWTH_TEST_TIMEOUT_MS = 120_000;
const FLOOR_MS = 20;
const RUNS = 3;

function timeOnce(fn: () => unknown): number {
  const t = process.hrtime.bigint();
  fn();
  return Number(process.hrtime.bigint() - t) / 1e6;
}

/** Best-of-3 times for `make(1)` and `make(2)`; `make(2)` must be twice as long. */
export function measureGrowth(make: (scale: 1 | 2) => string, fn: (input: string) => unknown): { small: number; large: number } {
  const small = make(1);
  const large = make(2);
  expect(large.length).toBe(small.length * 2);
  fn(small);
  // Interleaved (small, large, small, large, ...), so a burst of load on a
  // shared runner lands on both sizes rather than on one.
  let bestSmall = Infinity;
  let bestLarge = Infinity;
  for (let i = 0; i < RUNS; i += 1) {
    bestSmall = Math.min(bestSmall, timeOnce(() => fn(small)));
    bestLarge = Math.min(bestLarge, timeOnce(() => fn(large)));
  }
  return { small: bestSmall, large: bestLarge };
}

/** Doubling the input must take under 3x the time, and under 10 s. */
export function expectLinearGrowth(make: (scale: 1 | 2) => string, fn: (input: string) => unknown): void {
  const { small, large } = measureGrowth(make, fn);
  expect(large).toBeLessThan(GROWTH_RATIO_MAX * Math.max(small, FLOOR_MS));
  expect(large).toBeLessThan(ABSOLUTE_CEILING_MS);
}
