/**
 * Scaling check (#1239): does the cost of a call grow linearly with its input?
 *
 * The ReDoS tripwires used to cap one call at an absolute 300 ms, which
 * measured the runner as much as the pattern. This compares the same call at
 * two sizes instead, `factor` apart. One call at the large size is timed
 * against `factor` calls at the small size, so linear work costs the same on
 * both sides (ratio 1) and quadratic work costs `factor` times more on the
 * large side. The cut-off is sqrt(factor), the geometric middle.
 *
 * Known blind spot: a fixed cost per call is paid `factor` times on the small
 * side and once on the large side, so a big enough fixed cost pulls the ratio
 * of quadratic work under the cut-off. Only `LARGE_CALL_CEILING_MS` can still
 * catch that, and only when the call is slow enough.
 *
 * Not a suite: no `.test.ts` suffix, so Jest does not collect it, and
 * `tsconfig.build.json` leaves `__tests__` out of the build. It throws plain
 * errors and imports nothing, so it also runs outside Jest.
 */

/** Milliseconds on any monotonic scale; only differences are used. */
export type Clock = () => number;

/**
 * CPU time used by this process (user + system), so time spent waiting for a
 * CPU does not count. What it does NOT remove: a slower or shared core still
 * takes more CPU time for the same work, and the process total includes V8's
 * own garbage-collection and compiler threads. A steady slowdown cancels in the
 * ratio; one that hits every round of only one side does not.
 */
export const cpuClock: Clock = () => {
  const { user, system } = process.cpuUsage();
  return (user + system) / 1000;
};

/** Smallest size gap accepted: the cut-off is then at least sqrt(8), about 2.8x from either verdict. */
export const MIN_FACTOR = 8;
/** Always taken in full. A passing reading never ends the measurement early. */
export const ROUNDS = 5;
export const WARM_UP_CALLS = 2;
/**
 * A small batch shorter than this is repeated, and the large call with it.
 * `cpuUsage` counts in microseconds on Linux and macOS, so 20 ms is about
 * 20,000 clock steps. It is a sizing target: a later round can be shorter.
 */
export const MIN_BATCH_MS = 20;
export const MAX_REPEATS = 4096;
/**
 * Coarse guard for calls that are slow every time and RETURN. It is held
 * against the average large call in the fastest round, so one slow call among
 * faster ones can pass. It is not a latency promise, and
 * it does not interrupt anything: neither can a Jest timeout, whose timer
 * cannot fire while a synchronous call holds the thread. A true hang is
 * stopped only by the CI job limit.
 */
export const LARGE_CALL_CEILING_MS = 3_000;

export interface ScalingMeasurement {
  factor: number;
  /** How often each side was repeated inside one reading. The same for both. */
  repeats: number;
  /** One reading per round: `repeats * factor` small calls. */
  smallBatchMs: number[];
  /** One reading per round: `repeats` large calls. */
  largeBatchMs: number[];
}

/** `workAt(size)` builds its input up front and returns the call to time. */
export function measureScaling(
  smallSize: number,
  largeSize: number,
  workAt: (size: number) => () => void,
  clock: Clock = cpuClock,
): ScalingMeasurement {
  const factor = largeSize / smallSize;
  if (!Number.isInteger(factor) || factor < MIN_FACTOR) {
    throw new Error(`scaling check: ${largeSize} must be a whole multiple of ${smallSize}, at least ${MIN_FACTOR}x`);
  }
  const small = workAt(smallSize);
  const large = workAt(largeSize);
  const time = (work: () => void, calls: number): number => {
    const start = clock();
    for (let i = 0; i < calls; i++) work();
    const ms = clock() - start;
    // Every reading, not only the fastest. Written so that NaN is refused too.
    if (!(ms >= 0 && ms < Infinity)) throw new Error(`scaling check: unusable clock reading (${ms} ms)`);
    return ms;
  };

  for (let i = 0; i < WARM_UP_CALLS; i++) {
    small();
    large();
  }

  let repeats = 1;
  for (;;) {
    const batchMs = time(small, factor * repeats);
    if (batchMs >= MIN_BATCH_MS) break;
    if (repeats >= MAX_REPEATS) {
      throw new Error(`scaling check: the small batch is too short to measure, under ${MIN_BATCH_MS} ms even when repeated ${MAX_REPEATS} times`);
    }
    repeats *= 2;
  }

  const smallBatchMs: number[] = [];
  const largeBatchMs: number[] = [];
  const timeSmall = (): void => {
    smallBatchMs.push(time(small, factor * repeats));
  };
  const timeLarge = (): void => {
    largeBatchMs.push(time(large, repeats));
  };
  for (let round = 0; round < ROUNDS; round++) {
    // Reversed on alternate rounds, so neither side always runs first.
    const order = round % 2 === 0 ? [timeSmall, timeLarge] : [timeLarge, timeSmall];
    for (const side of order) side();
  }
  return { factor, repeats, smallBatchMs, largeBatchMs };
}

/**
 * Throws unless the measured cost is linear and under the ceiling. Noise only
 * ever adds time, so each side is judged by its fastest reading.
 */
export function assertLinearScaling(label: string, smallSize: number, largeSize: number, measured: ScalingMeasurement): void {
  const { factor, repeats, smallBatchMs, largeBatchMs } = measured;
  const smallMs = Math.min(...smallBatchMs);
  const largeMs = Math.min(...largeBatchMs);
  for (const [side, ms] of [['small', smallMs], ['large', largeMs]] as const) {
    if (!(ms > 0 && ms < Infinity)) throw new Error(`${label}: unusable ${side} reading (${ms} ms), so no verdict`);
  }
  const ratio = largeMs / smallMs;
  const cutOff = Math.sqrt(factor);
  const detail = `one call at ${largeSize} cost x${ratio.toFixed(2)} of ${factor} calls at ${smallSize} (${largeMs.toFixed(3)} ms against ${smallMs.toFixed(3)} ms, ${repeats} repeats, ${largeBatchMs.length} rounds)`;
  if (!(ratio < cutOff)) throw new Error(`${label}: not linear, cut-off x${cutOff.toFixed(2)}: ${detail}`);
  const callMs = largeMs / repeats;
  if (!(callMs < LARGE_CALL_CEILING_MS)) {
    throw new Error(`${label}: over the ${LARGE_CALL_CEILING_MS} ms ceiling, ${callMs.toFixed(3)} ms per large call in the fastest round: ${detail}`);
  }
}

export function expectLinearScaling(
  label: string,
  smallSize: number,
  largeSize: number,
  workAt: (size: number) => () => void,
  clock: Clock = cpuClock,
): void {
  assertLinearScaling(label, smallSize, largeSize, measureScaling(smallSize, largeSize, workAt, clock));
}
