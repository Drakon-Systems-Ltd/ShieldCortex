/** The worker threads of the Action Guard route: verdicts, time limit, restarts and shutdown. */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { copyFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { evaluateToolCall } from '../../defence/iron-dome/tool-action-guard.js';
import {
  ActionGuardWorkers,
  ANSWER_LIMIT_MS,
  JUDGE_LIMIT_MS,
  toolNameForLog,
  type ActionGuardAnswer,
  type ActionGuardCall,
} from '../action-guard-workers.js';
import { installRequestClock, requestStart } from '../request-clock.js';
import { isLateBlock, SELECTED_FIELDS_LIMIT } from '../action-guard-refusals.js';
import { allReady, HOLDING_WORKER, inside, needBuild, PLAIN_CALL, REASON, ROUTE, run, SAMPLE_COMMAND, SAMPLE_PATH, sendCalls, startRoute, until, workerFiles, type SentCall } from './support/action-guard.js';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const realDelay = globalThis.setTimeout;
const wait = (ms: number): Promise<void> => new Promise((resolve) => realDelay(resolve, ms));

const READY = "parentPort.postMessage({ type: 'ready' });";
const ANSWER = "{ decision: 'allow', signals: ['from-the-worker'], severity: 'benign', family: 'exec', action: 'x', reason: '' }";
/** The clock that all threads share. */
const NOW = 'Number(process.hrtime.bigint()) / 1e6';
const reply = (before = '', at = NOW): string =>
  `parentPort.on('message', ({ id, args }) => { ${before} parentPort.postMessage({ type: 'verdict', id, answer: ${ANSWER}, at: ${at} }); });\n${READY}`;
const BUSY = `parentPort.on('message', () => { for (;;); });\n${READY}`;
const CRASHES = `parentPort.on('message', () => { throw new Error('a made-up crash'); });\n${READY}`;
const NEVER_STARTS = "throw new Error('a made-up start failure');";
const LATE: Pick<ActionGuardAnswer, 'decision' | 'signals' | 'reason'> = {
  decision: 'require_approval', signals: ['guard-time-limit'], reason: REASON,
};

const files = workerFiles();
const running: ActionGuardWorkers[] = [];
function workers(code?: string): ActionGuardWorkers {
  const made = code === undefined ? new ActionGuardWorkers() : new ActionGuardWorkers(files.file(code));
  running.push(made);
  return made;
}

const call = (over: Partial<ActionGuardCall> = {}): ActionGuardCall => ({
  tool: 'terminal', args: { command: 'ls' }, startedAt: performance.now(), bytes: 12, refused: false, ...over,
});
const judge = (pool: ActionGuardWorkers, over: Partial<ActionGuardCall> = {}): Promise<ActionGuardAnswer> =>
  new Promise((resolve) => { pool.judge(call(over), resolve); });

let warnings: string[] = [];
let errors: string[] = [];
beforeAll(needBuild);
beforeAll(() => {
  jest.spyOn(console, 'warn').mockImplementation((...line) => { warnings.push(line.join(' ')); });
  jest.spyOn(console, 'error').mockImplementation((...line) => { errors.push(line.join(' ')); });
});
afterEach(() => {
  jest.useRealTimers();
  for (const pool of running.splice(0)) pool.stop();
  warnings = [];
  errors = [];
});
afterAll(() => {
  jest.restoreAllMocks();
  files.remove();
});

describe('Action Guard workers', () => {
  it('judges calls in a worker', async () => {
    // Only the worker knows this answer.
    expect(await judge(workers(reply()))).toEqual(expect.objectContaining({ decision: 'allow', signals: ['from-the-worker'] }));

    const pool = workers();
    for (const args of [{ command: 'git status' }, { command: 'git branch -D old' }, { command: SAMPLE_COMMAND }]) {
      const { decision, signals, severity, family, action, reason } = evaluateToolCall('terminal', args);
      expect(await judge(pool, { args })).toEqual({ decision, signals, severity, family, action, reason });
    }
    expect(warnings).toEqual([]);
  });

  it('answers within the time limit, and judges the next call as usual', async () => {
    const pool = workers(HOLDING_WORKER);
    await allReady(pool);
    const started = performance.now();
    // Both workers have a call until the time limit.
    const answers = await Promise.all([1, 2].map(() => judge(pool, { args: { hold: true } })));
    expect(answers).toEqual([1, 2].map(() => expect.objectContaining(LATE)));
    expect(performance.now() - started).toBeLessThan(ANSWER_LIMIT_MS);
    expect(await judge(pool, { args: PLAIN_CALL.args })).toEqual(expect.objectContaining({ decision: 'allow', signals: ['from-the-worker'] }));
  }, 20_000);

  it('counts from the start of the request', async () => {
    const pool = workers(BUSY);
    const asked = performance.now();
    // 3,000 ms of its time are used up already.
    expect(await judge(pool, { startedAt: asked - 3_000 })).toEqual(expect.objectContaining(LATE));
    expect(performance.now() - asked).toBeLessThan(JUDGE_LIMIT_MS);

    // Nothing is left: the answer comes at once, without a worker.
    let answer: ActionGuardAnswer | undefined;
    pool.judge(call({ startedAt: performance.now() - ANSWER_LIMIT_MS }), (given) => { answer = given; });
    expect(answer).toEqual(expect.objectContaining(LATE));
  });

  it('answers a call that waits for a worker at its own time limit', async () => {
    const pool = workers(HOLDING_WORKER);
    await allReady(pool);
    const given: string[] = [];
    // Both workers have a call that is due later than the one that waits.
    const startedAt = performance.now();
    for (const name of ['first', 'second']) pool.judge(call({ args: { hold: true }, startedAt }), () => { given.push(name); });
    expect(await judge(pool, { startedAt: startedAt - (ANSWER_LIMIT_MS - 500) })).toEqual(expect.objectContaining(LATE));
    // The order counts here and not the time.
    expect(given).toEqual([]);
  });

  it('answers a call that waits for a worker no later than at its own time limit', async () => {
    const pool = workers(HOLDING_WORKER);
    await allReady(pool);
    // The test gives the time and runs the timer, so a pause of the machine does not count.
    let time = Math.ceil(performance.now());
    let timer: { run: () => void; ms: number } | undefined;
    const mocks = [
      jest.spyOn(performance, 'now').mockImplementation(() => time),
      jest.spyOn(globalThis, 'setTimeout').mockImplementation(((run: () => void, ms: number) => { timer = { run, ms }; return { unref() {} }; }) as never),
      jest.spyOn(globalThis, 'setImmediate').mockImplementation(((run: () => void) => { run(); return {}; }) as never),
    ];
    try {
      const given: string[] = [];
      for (const name of ['first', 'second']) pool.judge(call({ args: { hold: true } }), () => { given.push(name); });
      const left = 500;
      pool.judge(call({ startedAt: time - (ANSWER_LIMIT_MS - left) }), ({ decision }) => { given.push(`waited: ${decision}`); });
      expect(timer!.ms).toBe(left + 10);
      time += timer!.ms;
      timer!.run();
      expect(given).toEqual(['waited: require_approval']);
    } finally {
      for (const mock of mocks) mock.mockRestore();
    }
  });

  it('ends the workers, sends every answer and then starts new workers', async () => {
    const events: string[] = [];
    let starts: number[] = [];
    const ended = jest.spyOn(Worker.prototype, 'terminate').mockImplementation(async () => { events.push('end'); return 1; });
    const started = jest.spyOn(Worker.prototype, 'unref').mockImplementation(() => { events.push('start'); starts.push(performance.now()); });
    const pool = workers(BUSY);
    try {
      // Both take a call, so both are ended.
      await allReady(pool);
      const now = performance.now();
      await Promise.all([0, 1, 2, 3].map(() => new Promise<void>((resolve) => {
        pool.judge(call({ startedAt: now - (ANSWER_LIMIT_MS - 1_500) }), () => { events.push('answer'); resolve(); });
      })));
      await wait(50);
      expect(events).toEqual(['start', 'start', 'end', 'end', 'answer', 'answer', 'answer', 'answer', 'start', 'start']);

      // No worker is started while another answer is due soon.
      await allReady(pool);
      events.length = 0;
      starts = [];
      // One due time for the first two, before the limit for judging, so that they are due in the same pass.
      const again = performance.now();
      await Promise.all([1_500, 1_500, 1_800].map((ms) => new Promise<void>((resolve) => {
        pool.judge(call({ startedAt: again + ms - ANSWER_LIMIT_MS }), () => { events.push('answer'); resolve(); });
      })));
      await wait(50);
      expect(events.slice(0, 4)).toEqual(['end', 'end', 'answer', 'answer']);
      // The last answer and the start can fall in the same millisecond, so the time counts here and not the order.
      expect(events.slice(4).sort()).toEqual(['answer', 'start', 'start']);
      expect(starts[0]).toBeGreaterThan(again + 1_800 - 5);
    } finally {
      const left = [...ended.mock.contexts, ...started.mock.contexts] as Worker[];
      ended.mockRestore();
      started.mockRestore();
      await Promise.all(left.map((worker) => worker.terminate()));
    }
  }, 20_000);

  it.each([
    ['uses a verdict that was ready before the time limit', false],
    ['gives the late answer when the verdict was ready after the time limit', true],
  ])('%s, when this thread was blocked until later', async (_name, readyAfter) => {
    // The worker has its verdict when the test lets it. This thread is blocked
    // from before the time limit until after it, and finds both together.
    const gate = new Int32Array(new SharedArrayBuffer(8));
    const pool = workers(`parentPort.on('message', ({ id, args: { gate } }) => {
  Atomics.wait(gate, 0, 0);
  parentPort.postMessage({ type: 'verdict', id, answer: ${ANSWER}, at: ${NOW} });
  Atomics.store(gate, 1, 1);
  Atomics.notify(gate, 1);
});
${READY}`);
    await allReady(pool);
    const pass = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.max(0, ms)); };
    const given: ActionGuardAnswer[] = [];
    await new Promise<void>((resolve) => {
      const dueAt = performance.now() + 1_500;
      pool.judge(call({ args: { gate }, startedAt: dueAt - ANSWER_LIMIT_MS }), (answer) => { given.push(answer); resolve(); });
      // After the messages of this turn, so the timer is the next to run.
      setImmediate(() => {
        if (readyAfter) pass(dueAt + 50 - performance.now());
        Atomics.store(gate, 0, 1);
        Atomics.notify(gate, 0);
        // With a limit: a wait of this thread also stops the time limit of the test.
        Atomics.wait(gate, 1, 0, 5_000);
        pass(dueAt + 50 - performance.now());
      });
    });
    // Long enough for a second answer, and for a timer that was left over.
    await wait(200);
    expect(given).toEqual([expect.objectContaining(readyAfter ? LATE : { decision: 'allow', signals: ['from-the-worker'] })]);
    expect(warnings).toHaveLength(readyAfter ? 1 : 0);
  });

  it('gives each call its whole time, and takes a message that is a little later than its verdict', async () => {
    const pool = workers(HOLDING_WORKER);
    await allReady(pool);
    const given: Record<string, ActionGuardAnswer> = {};
    const start = performance.now();
    for (const [name, ms] of [['first', 0], ['second', 4], ['third', 4]] as const) {
      pool.judge(call({ args: { hold: true }, startedAt: start + ms }), (answer) => { given[name] = answer; });
    }
    const [first, second] = [...inside(pool).slots].map(({ job, worker }) => ({ ...job!, worker }));
    // The limits lie 4 ms apart, and the test gives the time.
    second!.dueAt = first!.dueAt + 4;
    for (const slot of inside(pool).slots) if (slot.job?.id === second!.id) slot.job.dueAt = second!.dueAt;
    inside(pool).onDue(first!.dueAt + 11);
    expect(Object.keys(given)).toEqual(['first']);
    expect(given.first).toEqual(expect.objectContaining(LATE));
    inside(pool).onDue(second!.dueAt + 9);
    expect(Object.keys(given)).toEqual(['first']);
    const answer = { decision: 'allow', signals: ['from-the-worker'], severity: 'benign', family: 'exec', action: 'x', reason: '' };
    // Ready at 0 is always in time, so the clocks of the threads do not count here.
    second!.worker.emit('message', { type: 'verdict', id: second!.id, answer, at: 0 });
    expect(given.second).toEqual(answer);
  });

  it('uses a verdict that was ready in time when this thread is blocked between the timer and the late answers', async () => {
    const pool = workers(HOLDING_WORKER);
    await allReady(pool);
    // The test gives the time and runs the timer, so a pause of the machine does not count.
    let time = performance.now();
    const timers: Array<() => void> = [];
    const immediates: Array<() => void> = [];
    const mocks = [
      jest.spyOn(performance, 'now').mockImplementation(() => time),
      jest.spyOn(globalThis, 'setTimeout').mockImplementation(((run: () => void) => { timers.push(run); return { unref() {} }; }) as never),
      jest.spyOn(globalThis, 'setImmediate').mockImplementation(((run: () => void) => { immediates.push(run); return {}; }) as never),
    ];
    try {
      const given: Record<string, ActionGuardAnswer> = {};
      for (const name of ['first', 'second']) {
        pool.judge(call({ args: { hold: true }, startedAt: time }), (answer) => { given[name] = answer; });
      }
      const [first, second] = [...inside(pool).slots];
      const { id, dueAt } = second!.job!;
      second!.job!.dueAt = dueAt + 1_000;
      timers.length = 0;
      inside(pool).setDueTimer();
      expect(timers).toHaveLength(1);

      // The timer runs when only the first call is due, and what it starts runs when both are.
      time = first!.job!.dueAt + 50;
      timers[0]!();
      expect(immediates).toHaveLength(1);
      time = dueAt + 1_050;
      immediates[0]!();
      expect(given).toEqual({ first: expect.objectContaining(LATE) });

      const answer = { decision: 'allow', signals: ['from-the-worker'], severity: 'benign', family: 'exec', action: 'x', reason: '' };
      // Ready at 0 is always in time, so the clocks of the threads do not count here.
      second!.worker.emit('message', { type: 'verdict', id, answer, at: 0 });
      expect(given.second).toEqual(answer);
      expect(warnings).toHaveLength(1);
    } finally {
      for (const mock of mocks) mock.mockRestore();
    }
  });

  it('uses a verdict that was ready at the time limit, and none that was ready 1 ms later', async () => {
    // A copy of the pool that is loaded at a made-up time, so the test knows where the clock of the workers starts.
    const [loadedAt, clockStart] = [5_000, 1_000_000];
    const clocks = [
      jest.spyOn(performance, 'now').mockReturnValue(loadedAt),
      jest.spyOn(process.hrtime, 'bigint').mockReturnValue(BigInt(clockStart + loadedAt) * 1_000_000n),
    ];
    let Pool = ActionGuardWorkers;
    try {
      await jest.isolateModulesAsync(async () => { Pool = (await import('../action-guard-workers.js')).ActionGuardWorkers; });
    } finally {
      for (const clock of clocks) clock.mockRestore();
    }
    expect(Pool).not.toBe(ActionGuardWorkers);
    const pool = new Pool(files.file(HOLDING_WORKER));
    running.push(pool);
    await allReady(pool);

    // The time stands still and nothing else runs in between, so a pause of the machine does not count.
    const asked = 9_000;
    const time = jest.spyOn(performance, 'now').mockReturnValue(asked);
    try {
      // Once with the limit for judging, and once with what is left of the time of the request.
      for (const [startedAt, left] of [[asked, JUDGE_LIMIT_MS], [asked - (ANSWER_LIMIT_MS - 500), 500]] as const) {
        const given: Record<string, string> = {};
        for (const [name, ms] of [['1 ms before', -1], ['at the limit', 0], ['1 ms after', 1]] as const) {
          pool.judge(call({ args: { hold: true }, startedAt }), (answer) => { given[name] = answer.decision; });
          const { job, worker } = [...inside(pool).slots].find((slot) => slot.job)!;
          const answer = { decision: 'allow', signals: ['from-the-worker'], severity: 'benign', family: 'exec', action: 'x', reason: '' };
          worker.emit('message', { type: 'verdict', id: job!.id, answer, at: clockStart + asked + left + ms });
        }
        expect(given).toEqual({ '1 ms before': 'allow', 'at the limit': 'allow', '1 ms after': 'require_approval' });
      }
      expect(warnings).toHaveLength(2);
    } finally {
      time.mockRestore();
    }
  });

  it('ignores a message that comes after the answer', async () => {
    // The worker is not ended here, and it sends its verdict when the test lets it: after the late answer.
    const gate = new Int32Array(new SharedArrayBuffer(4));
    const late: unknown[] = [];
    const ended = jest.spyOn(Worker.prototype, 'terminate').mockImplementation(async function (this: Worker) {
      this.on('message', (message) => late.push(message));
      return 1;
    });
    const pool = workers(reply('Atomics.wait(args.gate, 0, 0);', '0'));
    try {
      const given: ActionGuardAnswer[] = [];
      await new Promise<void>((resolve) => {
        pool.judge(call({ args: { gate } }), (answer) => { given.push(answer); resolve(); });
      });
      Atomics.store(gate, 0, 1);
      Atomics.notify(gate, 0);
      await until(() => late.length > 0);
      expect(late).toEqual([expect.objectContaining({ type: 'verdict', id: 1 })]);
      expect(given).toEqual([expect.objectContaining(LATE)]);
      expect(warnings).toHaveLength(1);
    } finally {
      const left = [...ended.mock.contexts] as Worker[];
      ended.mockRestore();
      await Promise.all(left.map((worker) => worker.terminate()));
    }
  }, 20_000);

  it('forgets a call when its client is gone', async () => {
    const pool = workers(BUSY);
    await allReady(pool);
    const given: ActionGuardAnswer[] = [];
    // Due in 1,200 ms.
    const forget = [0, 1, 2].map(() => pool.judge(call({ startedAt: performance.now() - 2_000 }), (answer) => given.push(answer)));
    await wait(100);
    for (const one of forget) one();
    await wait(1_500);
    expect(given).toEqual([]);
    expect(warnings).toEqual([]);
  });
});

describe('Action Guard answers without a verdict', () => {
  const missing = join(REPO_ROOT, 'dist', 'api', 'no-such-worker.js');

  it.each([
    ['a worker that crashes', () => workers(CRASHES)],
    ['a worker that never starts', () => workers(NEVER_STARTS)],
    ['a worker file that is missing', () => { const pool = new ActionGuardWorkers(missing); running.push(pool); return pool; }],
  ])('needs approval: %s', async (_name, make) => {
    const route = await startRoute(make());
    try {
      for (let round = 0; round < 3; round++) {
        const results = await sendCalls(route.port, Array.from({ length: 4 }, () => PLAIN_CALL));
        for (const result of results) {
          expect(result).toEqual(expect.objectContaining({ ...LATE, status: 200 }));
          expect(result.ms).toBeLessThan(ANSWER_LIMIT_MS + 800);
        }
      }
    } finally {
      await route.stop();
    }
  }, 30_000);

  it('chooses the answer by the rows', async () => {
    const route = await startRoute(workers(NEVER_STARTS));
    try {
      const calls: SentCall[] = [
        run(SAMPLE_COMMAND),
        { tool: 'write_file', args: { path: SAMPLE_PATH, content: '{}' } },
        run(`echo {} > ${SAMPLE_PATH}`),
        run('a'.repeat(SELECTED_FIELDS_LIMIT + 1)),
        run('a'.repeat(SELECTED_FIELDS_LIMIT)),
        run('git push --force'),
        { tool: 'write_file', args: { path: '/w/notes.md', content: 'a line of text\n'.repeat(400) } },
      ];
      const answers = await sendCalls(route.port, calls);
      for (const answer of answers) expect(answer).toEqual(expect.objectContaining({ status: 200, signals: LATE.signals, reason: REASON }));
      expect(answers.map(({ decision }) => decision)).toEqual(calls.map(({ tool, args }) => (isLateBlock(tool, args) ? 'block' : 'require_approval')));
      expect(new Set(answers.map(({ decision }) => decision)).size).toBe(2);
    } finally {
      await route.stop();
    }
  }, 30_000);
});

describe('Action Guard workers that are missing', () => {
  // A call with `hold` keeps its worker until the time limit. A verdict that was ready at 0 is always in time.
  const HOLDS = reply('while (args.hold);', '0');
  /** A call that is due in `ms`. */
  const dueIn = (ms: number): Pick<ActionGuardCall, 'startedAt'> => ({ startedAt: performance.now() - (ANSWER_LIMIT_MS - ms) });
  let startedAt: number[] = [];
  let started: { mockRestore: () => void };
  beforeEach(() => {
    startedAt = [];
    const { unref } = Worker.prototype;
    started = jest.spyOn(Worker.prototype, 'unref').mockImplementation(function (this: Worker) {
      startedAt.push(performance.now());
      unref.call(this);
    });
  });
  afterEach(() => started.mockRestore());

  /** Both workers go missing while a call is due every 200 ms; ends when one of those calls is judged. */
  async function gap(pool: ActionGuardWorkers): Promise<{ decision: string; waited: number }> {
    await allReady(pool);
    let goneAt = Infinity;
    let decision = 'none';
    // One start for both, so that they are due in the same pass.
    const due = dueIn(1_500);
    for (let i = 0; i < 2; i++) pool.judge(call({ args: { hold: true }, ...due }), () => { goneAt = performance.now(); });
    const until = performance.now() + 6_000;
    while (decision !== 'allow' && performance.now() < until) {
      // Set first, so that a pause of the machine while the call is made does not put off the next one.
      const next = wait(200);
      pool.judge(call(dueIn(450)), (answer) => { decision = answer.decision; });
      await next;
    }
    return { decision, waited: (startedAt.find((at) => at > goneAt) ?? Infinity) - goneAt };
  }

  it('starts a worker while calls keep falling due, and judges a later call as usual', async () => {
    const { decision, waited } = await gap(workers(HOLDS));
    expect(decision).toBe('allow');
    expect(waited).toBeLessThan(3_000);
  }, 20_000);

  it('counts the wait anew each time the workers go missing', async () => {
    // The test gives the time, so a pause of the machine does not count.
    jest.useFakeTimers({ doNotFake: ['nextTick', 'setImmediate', 'queueMicrotask'] });
    const pool = workers(HOLDS);
    pool.start();
    const judgesAsUsual = async (): Promise<void> => {
      // Not with allReady(), because its clock is made up here.
      const { slots } = inside(pool);
      const bothFree = (): boolean => slots.size === 2 && [...slots].every(({ ready, job }) => ready && !job);
      for (let i = 0; i < 1_000 && !bothFree(); i++) await wait(5);
      expect(bothFree()).toBe(true);
      expect(await judge(pool)).toEqual(expect.objectContaining({ decision: 'allow' }));
    };
    await judgesAsUsual();
    const waited: number[] = [];
    for (let round = 0; round < 2; round++) {
      startedAt = [];
      let goneAt = Infinity;
      const due = dueIn(1_500);
      for (let i = 0; i < 2; i++) pool.judge(call({ args: { hold: true }, ...due }), () => { goneAt = performance.now(); });
      // Calls keep falling due, so there is no quiet moment.
      for (let ms = 0; ms < 6_000 && startedAt.length === 0; ms += 50) {
        if (ms % 200 === 0) pool.judge(call(dueIn(450)), () => {});
        jest.advanceTimersByTime(50);
        // The late answers are sent in a setImmediate.
        await new Promise((resolve) => setImmediate(resolve));
      }
      expect(startedAt).toHaveLength(2);
      waited.push(startedAt[0]! - goneAt);
      await judgesAsUsual();
    }
    for (const ms of waited) {
      expect(ms).toBeGreaterThan(490);
      expect(ms).toBeLessThan(600);
    }
  }, 30_000);

  it('starts no worker while an answer is due soon', async () => {
    const pool = workers(HOLDS);
    await allReady(pool);
    const now = performance.now();
    await Promise.all([1_500, 1_500, 1_800].map((ms) => judge(pool, { args: { hold: true }, startedAt: now + ms - ANSWER_LIMIT_MS })));
    await wait(100);
    expect(startedAt).toHaveLength(4);
    // Both timers can fire in the same millisecond, so the time counts here and not the order.
    expect(startedAt[2]).toBeGreaterThan(now + 1_800 - 5);
  }, 20_000);
});

describe('Action Guard workers that cannot be started', () => {
  it('says so once, and tries again after a pause', async () => {
    jest.useFakeTimers({ doNotFake: ['nextTick', 'setImmediate', 'queueMicrotask'] });
    const file = files.file(NEVER_STARTS);
    const pool = new ActionGuardWorkers(file);
    running.push(pool);
    pool.start();
    // Until the line is there and the last of these workers is gone. Not with until(), because its clock is made up here.
    for (let i = 0; i < 100 && (errors.length === 0 || inside(pool).slots.size > 0); i++) await wait(50);
    expect(inside(pool).slots.size).toBe(0);
    expect(errors).toEqual([expect.stringContaining('The worker threads cannot be started.')]);

    // During the pause every call has its answer at once.
    let answer: ActionGuardAnswer | undefined;
    pool.judge(call(), (given) => { answer = given; });
    expect(answer).toEqual(expect.objectContaining(LATE));

    // This thread has a made-up clock here, so the worker's verdict gets a time that is always early.
    copyFileSync(files.file(reply('', '0')), file);
    jest.advanceTimersByTime(29_000);
    pool.judge(call(), (given) => { answer = given; });
    expect(answer).toEqual(expect.objectContaining(LATE));
    jest.advanceTimersByTime(2_000);
    expect(await judge(pool)).toEqual(expect.objectContaining({ decision: 'allow' }));
    expect(errors).toHaveLength(1);
  }, 20_000);
});

describe('Action Guard workers during the pause between starts', () => {
  it('answers the waiting calls when the last worker ends', async () => {
    // The first worker runs until its call; no other one can be started.
    const gate = files.file('');
    // Only one worker can move the file away, also when two start together.
    const code = `import { renameSync } from 'node:fs';
renameSync(${JSON.stringify(gate)}, ${JSON.stringify(`${gate}.taken`)});
parentPort.on('message', () => { setTimeout(() => process.exit(1), 1000); });
${READY}`;
    const pool = workers(code);
    pool.start();
    for (let i = 0; i < 100 && errors.length === 0; i++) await wait(50);
    expect(errors).toHaveLength(1);
    const started = performance.now();
    const answers = await Promise.all([judge(pool), judge(pool), judge(pool)]);
    expect(answers).toEqual([1, 2, 3].map(() => expect.objectContaining(LATE)));
    expect(performance.now() - started).toBeLessThan(2_500);
  }, 20_000);
});

describe('Action Guard log line', () => {
  it('has the time and the tool name, and no text of the call', async () => {
    const marker = 'text-of-the-call';
    const pool = workers(NEVER_STARTS);
    const answers = await Promise.all([
      judge(pool, { tool: 'terminal', args: { command: marker, note: marker }, bytes: 4_711 }),
      judge(pool, { tool: `a\nb\u001b[31m\u2028\u202e"${'x'.repeat(100)}`, args: { command: marker } }),
    ]);
    expect(answers).toHaveLength(2);
    expect(warnings).toHaveLength(2);
    expect(warnings[0]).toMatch(/^\[action-guard\] Answered without a verdict: \d+ ms, tool "terminal", 4711 bytes$/);
    expect(warnings[1]).toMatch(/^\[action-guard\] Answered without a verdict: \d+ ms, tool "ab\[31m\\"x{57}", 12 bytes$/);
    expect([...warnings, ...errors].join('\n')).not.toContain(marker);
  });

  it('cuts a tool name', () => {
    expect(toolNameForLog('a'.repeat(5_000))).toBe('a'.repeat(64));
    expect(toolNameForLog('\u{1F600}'.repeat(70))).toBe('\u{1F600}'.repeat(64));
    expect(toolNameForLog('write_file')).toBe('write_file');
  });
});

describe('Action Guard shutdown', () => {
  it('answers the open calls and starts no worker again', async () => {
    const pool = workers(BUSY);
    const open = Promise.all([judge(pool), judge(pool), judge(pool)]);
    await wait(300);
    const asked = performance.now();
    pool.stop();
    expect(await open).toEqual([1, 2, 3].map(() => expect.objectContaining(LATE)));
    expect(await judge(pool)).toEqual(expect.objectContaining(LATE));
    expect(performance.now() - asked).toBeLessThan(1_500);
  });

  it('does not keep the process alive', () => {
    const code = "import { ActionGuardWorkers } from './dist/api/action-guard-workers.js'; new ActionGuardWorkers().start();";
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', code], { cwd: REPO_ROOT, timeout: 8_000, encoding: 'utf8' });
    expect({ status: child.status, signal: child.signal, stderr: child.stderr }).toEqual({ status: 0, signal: null, stderr: '' });
  });
});

describe('request clock', () => {
  it('starts with the connection, at most the cap before the headers, and anew for each request', async () => {
    const seen: { start: number; now: number }[] = [];
    const server = createServer((req: IncomingMessage, res) => {
      seen.push({ start: requestStart(req), now: performance.now() });
      res.end();
    });
    installRequestClock(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const ask = async (idleMs: number, requests: number): Promise<{ sent: number; start: number; now: number }[]> => {
      seen.length = 0;
      const sent: number[] = [];
      const socket = connect((server.address() as AddressInfo).port, '127.0.0.1');
      await new Promise((resolve) => socket.once('connect', resolve));
      await wait(idleMs);
      for (let i = 1; i <= requests; i++) {
        sent.push(performance.now());
        socket.write('GET / HTTP/1.1\r\nHost: localhost\r\n\r\n');
        await new Promise((resolve) => socket.once('data', resolve));
      }
      socket.destroy();
      return seen.map((one, i) => ({ ...one, sent: sent[i]! }));
    };
    try {
      const [first, second] = await ask(400, 2);
      expect(first!.now - first!.start).toBeGreaterThan(350);
      // Compared with the time of sending, so a pause of the machine does not count.
      expect(second!.start).toBeGreaterThanOrEqual(second!.sent);
      const [idle] = await ask(2_500, 1);
      expect(idle!.now - idle!.start).toBeGreaterThanOrEqual(1_999);
      expect(idle!.start).toBeGreaterThanOrEqual(idle!.sent - MOST_BEFORE);
    } finally {
      server.close();
    }
  }, 20_000);

  // The value of MAX_BEFORE_HEADERS_MS, and the time between two looks at the queue.
  const MOST_BEFORE = 2_000;
  const INTERVAL = 50;

  /** A server without a network: the test gives the time and the turns of the event loop. */
  function turns(inTurn = 0) {
    let now = 5_000;
    let look: (() => void) | undefined;
    let check: (() => void) | undefined;
    const spies = [
      jest.spyOn(performance, 'now').mockImplementation(() => now),
      jest.spyOn(globalThis, 'setInterval').mockImplementation(((made: () => void) => {
        look = made;
        const timer = { unref: () => timer };
        return timer;
      }) as never),
      jest.spyOn(globalThis, 'setImmediate').mockImplementation(((made: () => void) => { check = made; }) as never),
    ];
    const server = new EventEmitter();
    installRequestClock(server as unknown as Server);
    server.emit('listening');
    return {
      now: () => now,
      pass: (ms: number) => { now += ms; },
      /** One turn that begins with a look at the queue and then accepts what is given. */
      turn: (...accepted: object[]) => {
        look?.();
        for (const socket of accepted) server.emit('connection', socket);
        now += inTurn;
        check?.();
        check = undefined;
      },
      accept: (socket: object) => { server.emit('connection', socket); },
      /** The start of the next request of a connection, whose headers are in now. */
      start: (socket: object): number => {
        const req = { socket } as IncomingMessage;
        server.emit('request', req);
        return requestStart(req);
      },
      restore: () => { for (const spy of spies) spy.mockRestore(); },
    };
  }

  /** A server that notes when it accepts each connection, and when its requests started. */
  async function listen(onConnection = (): void => {}) {
    const acceptedAt = new WeakMap<object, number>();
    const seen: { accepted: number; start: number }[] = [];
    const server = createServer((req, res) => {
      seen.push({ accepted: acceptedAt.get(req.socket)!, start: requestStart(req) });
      res.end();
    });
    installRequestClock(server);
    server.on('connection', (socket) => {
      acceptedAt.set(socket, performance.now());
      onConnection();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
      seen,
      port: (server.address() as AddressInfo).port,
      close: () => new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
    };
  }

  const blockThread = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };

  /** Connections that arrive while the server thread is blocked: the end of the block, and their starts. */
  async function duringBlock(count: number): Promise<{ endedAt: number; starts: number[] }> {
    // Each accept takes longer than the interval, so there is a look at the queue between two of them.
    const server = await listen(() => blockThread(INTERVAL + 10));
    const arrived = new Int32Array(new SharedArrayBuffer(4));
    const client = new Worker(`
      const { connect } = require('node:net');
      const { parentPort, workerData: { port, count, arrived } } = require('node:worker_threads');
      parentPort.on('message', () => {
        for (let i = 0; i < count; i++) {
          const socket = connect(port, '127.0.0.1', () => {
            socket.write('GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n');
            Atomics.add(arrived, 0, 1);
            Atomics.notify(arrived, 0);
          });
          socket.on('error', () => {});
        }
      });
      parentPort.postMessage('ready');`, { eval: true, workerData: { port: server.port, count, arrived } });
    try {
      await new Promise((resolve) => client.once('message', resolve));
      await wait(2 * INTERVAL);
      client.postMessage('connect');
      for (let had = 0; had < count; had = Atomics.load(arrived, 0)) {
        if (Atomics.wait(arrived, 0, had, 5_000) === 'timed-out') throw new Error('the connections did not arrive');
      }
      blockThread(100);
      const endedAt = performance.now();
      while (server.seen.length < count && performance.now() < endedAt + 5_000) await wait(10);
      return { endedAt, starts: server.seen.map(({ start }) => start) };
    } finally {
      await client.terminate();
      await server.close();
    }
  }

  it.each([1, 4])('counts the wait before the accept, connections: %i', async (count) => {
    const { endedAt, starts } = await duringBlock(count);
    expect(starts).toHaveLength(count);
    for (const start of starts) expect(start).toBeLessThan(endedAt);
  }, 20_000);

  it('starts at the last turn that accepted no connection', () => {
    const clock = turns();
    try {
      const [first, second, third] = [{}, {}, {}];
      clock.pass(INTERVAL);
      clock.turn();
      const noneWaiting = clock.now();
      clock.pass(300);
      clock.turn(first);
      clock.pass(INTERVAL);
      clock.turn(second);
      clock.pass(10);
      clock.accept(third);
      expect([first, second, third].map(clock.start)).toEqual([noneWaiting, noneWaiting, noneWaiting]);
    } finally {
      clock.restore();
    }
  });

  it('counts from the beginning of that turn', () => {
    const clock = turns(300);
    try {
      const socket = {};
      const began = clock.now();
      clock.turn();
      clock.turn(socket);
      expect(clock.start(socket)).toBe(began);
    } finally {
      clock.restore();
    }
  });

  it('keeps the servers of one process apart', () => {
    const looks: (() => void)[] = [];
    let checks: (() => void)[] = [];
    let now = 5_000;
    const spies = [
      jest.spyOn(performance, 'now').mockImplementation(() => now),
      jest.spyOn(globalThis, 'setInterval').mockImplementation(((made: () => void) => {
        looks.push(made);
        const timer = { unref: () => timer };
        return timer;
      }) as never),
      jest.spyOn(globalThis, 'setImmediate').mockImplementation(((made: () => void) => { checks.push(made); }) as never),
    ];
    try {
      const [idle, busy] = [new EventEmitter(), new EventEmitter()];
      for (const server of [idle, busy]) {
        installRequestClock(server as unknown as Server);
        server.emit('listening');
      }
      for (let i = 0; i < 6; i++) {
        now += INTERVAL;
        for (const look of looks) look();
        busy.emit('connection', {});
        for (const check of checks) check();
        checks = [];
      }
      const starts = [idle, busy].map((server) => {
        const req = { socket: {} } as IncomingMessage;
        server.emit('connection', req.socket);
        server.emit('request', req);
        return requestStart(req);
      });
      expect(starts).toEqual([now, 5_000]);
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });

  it('starts at most one interval before the accept when the server was not paused', () => {
    const clock = turns();
    try {
      for (let i = 0; i < 100; i++) {
        clock.pass(INTERVAL);
        clock.turn();
        clock.pass(i % INTERVAL);
        const socket = {};
        clock.accept(socket);
        expect(clock.now() - clock.start(socket)).toBeLessThanOrEqual(INTERVAL);
        clock.pass(INTERVAL - (i % INTERVAL));
      }
    } finally {
      clock.restore();
    }
  });

  it('starts at most the cap before the accept and before the headers, also when connections keep coming', () => {
    const clock = turns();
    let most = 0;
    try {
      for (let i = 0; i < 100; i++) {
        clock.pass(INTERVAL);
        const [atOnce, later] = [{}, {}];
        clock.turn(atOnce, later);
        const accepted = clock.now();
        expect(accepted - clock.start(atOnce)).toBeLessThanOrEqual(MOST_BEFORE);
        clock.pass(700);
        const start = clock.start(later);
        expect(accepted - start).toBeLessThanOrEqual(MOST_BEFORE);
        expect(clock.now() - start).toBeLessThanOrEqual(MOST_BEFORE);
        most = Math.max(most, clock.now() - start);
      }
      expect(most).toBe(MOST_BEFORE);
    } finally {
      clock.restore();
    }
  });

  it('starts a later request of an open connection at its headers', () => {
    const clock = turns();
    try {
      const socket = {};
      clock.pass(300);
      clock.turn(socket);
      clock.start(socket);
      clock.pass(20);
      expect(clock.start(socket)).toBe(clock.now());
    } finally {
      clock.restore();
    }
  });

  it('takes no time from a request', async () => {
    const server = await listen();
    const times = ['0', '1', String(Date.now() - 60_000), String(Date.now() + 60_000), new Date(0).toUTCString(), 't=1'];
    try {
      const names = ['Date', 'X-Request-Start', 'X-Queue-Start', 'X-Request-Time', 'X-Timestamp', 'Age'];
      for (const time of times) {
        // The machine can pause the server at any moment, so one of a few requests counts. A time
        // that counted would move the start by about the cap, or to after the accept.
        let before = Infinity;
        for (let i = 0; i < 5 && before >= MOST_BEFORE / 2; i++) {
          await wait(INTERVAL + 20);
          const body = JSON.stringify({ startedAt: time, time });
          const socket = connect(server.port, '127.0.0.1');
          socket.write([
            `POST /?start=${encodeURIComponent(time)} HTTP/1.1`, 'Host: localhost', ...names.map((name) => `${name}: ${time}`),
            `Content-Length: ${body.length}`, '', body,
          ].join('\r\n'));
          await new Promise((resolve) => socket.once('data', resolve));
          socket.destroy();
          const { accepted, start } = server.seen.at(-1)!;
          before = accepted - start;
          expect(before).toBeGreaterThanOrEqual(0);
        }
        expect(before).toBeLessThan(MOST_BEFORE / 2);
      }
    } finally {
      await server.close();
    }
  });

  it('leaves a single call its full time for the check', async () => {
    const route = await startRoute(workers(BUSY));
    try {
      await wait(3 * INTERVAL);
      const asked = performance.now();
      const response = await fetch(`http://127.0.0.1:${route.port}${ROUTE}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(PLAIN_CALL),
      });
      expect(await response.json()).toEqual(expect.objectContaining(LATE));
      // Less what a timer can be early.
      expect(performance.now() - asked).toBeGreaterThan(JUDGE_LIMIT_MS - 5);
    } finally {
      await route.stop();
    }
  }, 20_000);

  it('ends its interval when the server closes', async () => {
    const made = jest.spyOn(globalThis, 'setInterval');
    const cleared = jest.spyOn(globalThis, 'clearInterval');
    try {
      const server = await listen();
      const timers = made.mock.results.map(({ value }) => value as unknown);
      await server.close();
      const ended = cleared.mock.calls.map(([timer]) => timer as unknown);
      expect(timers.filter((timer) => !ended.includes(timer))).toEqual([]);
    } finally {
      made.mockRestore();
      cleared.mockRestore();
    }
  });

  it('does not keep the process alive', () => {
    const code = `import { createServer } from 'node:http';
import { installRequestClock } from './dist/api/request-clock.js';
const server = createServer();
installRequestClock(server);
server.listen(0, '127.0.0.1', () => { server.unref(); });`;
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', code], { cwd: REPO_ROOT, timeout: 8_000, encoding: 'utf8' });
    expect({ status: child.status, signal: child.signal, stderr: child.stderr }).toEqual({ status: 0, signal: null, stderr: '' });
  });
});
