/**
 * Runs the checks of `POST /api/v1/action-guard` in worker threads, with a time
 * limit.
 *
 * The server thread never judges a call itself. A call without a verdict in
 * time gets the late answer, `require_approval` or `block`. A worker that
 * crashes, or that cannot be started, has the same result at once. In time is
 * when the worker has the verdict, not when this thread gets to read it.
 */
import { Worker } from 'worker_threads';
import { existsSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import type { ToolGuardVerdict } from '../defence/iron-dome/tool-action-guard.js';
import type { WorkerCall, WorkerMessage } from './action-guard-worker.js';

export type ActionGuardAnswer = Pick<
  ToolGuardVerdict,
  'decision' | 'signals' | 'severity' | 'family' | 'action' | 'reason'
>;

/** How long one call may be judged, from the moment a worker takes it. */
export const JUDGE_LIMIT_MS = 2_000;

/**
 * When the late answer is sent, counted from the start of the request: reading,
 * waiting for a worker and judging all count. It leaves room: a timer can fire
 * late on a busy machine, and the client's own clock can start before the
 * server has the connection.
 */
export const ANSWER_LIMIT_MS = 3_200;

const WORKERS = 2;
/**
 * Starting a worker takes CPU time, so none is started while an answer is due
 * this soon. A missing worker waits for that no longer than this in total.
 */
const QUIET_BEFORE_ANSWER_MS = 500;
/** A worker that is not ready by then counts as one that failed to start. */
const START_LIMIT_MS = 10_000;
const FAILED_STARTS_BEFORE_PAUSE = 3;
const PAUSE_BETWEEN_STARTS_MS = 30_000;
/** A call is not handed to a worker any more when it is due within this time. */
const DUE_TOLERANCE_MS = 5;
/**
 * The late answer waits this long after the limit of a call, because the message
 * of its worker can still be on its way. The verdict in it counts only when it
 * was ready within the limit.
 */
const DELIVERY_MS = 10;
const clockStart = (): number => Number(process.hrtime.bigint()) / 1e6 - performance.now();
// The first reading can be a millisecond off, so it is not used.
clockStart();
/** The start of this thread's `performance.now()` on the clock that all threads share. */
const CLOCK_START_MS = clockStart();

export const TIME_LIMIT_SIGNAL = 'guard-time-limit';
export const TIME_LIMIT_REASON =
  'The check took too long. Try again, and split a large command or file into smaller parts.';

export interface ActionGuardCall {
  tool: string;
  args: Record<string, unknown>;
  /** The start of the request, on the `performance.now()` clock. */
  startedAt: number;
  /** Bytes of the request, for the log. */
  bytes: number;
  /** The late answer of this call is `block`. */
  refused: boolean;
}

/** What a call without a verdict needs; known as soon as the request has been read. */
export type LateCall = Pick<ActionGuardCall, 'startedAt' | 'bytes' | 'refused' | 'tool'>;

interface Slot {
  worker: Worker;
  ready: boolean;
  job: Job | null;
  startTimer: ReturnType<typeof setTimeout>;
}

interface Job {
  id: number;
  tool: string;
  /** Null once a worker has its own copy. */
  args: Record<string, unknown> | null;
  /** What the late answer and its log line need. */
  call: LateCall;
  dueAt: number;
  slot: Slot | null;
  /** Null once the client is gone: the worker finishes, nobody is told. */
  reply: ((answer: ActionGuardAnswer) => void) | null;
}

/** A tool name that is safe in a log line. */
export function toolNameForLog(tool: string): string {
  // Cut before and after the characters are taken out.
  const plain = tool.slice(0, 1_024).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu, '');
  return [...plain].slice(0, 64).join('');
}

export function lateAnswer(refused: boolean): ActionGuardAnswer {
  return {
    decision: refused ? 'block' : 'require_approval',
    signals: [TIME_LIMIT_SIGNAL],
    severity: 'dangerous',
    family: 'unknown',
    action: 'unknown',
    reason: TIME_LIMIT_REASON,
  };
}

/** One line per late answer. It never holds any text of the call. */
function logLateAnswer(call: LateCall): void {
  const ms = Math.round(performance.now() - call.startedAt);
  console.warn(`[action-guard] Answered without a verdict: ${ms} ms, tool ${JSON.stringify(call.tool)}, ${call.bytes} bytes`);
}

/** The late answer for a call that is not judged at all, with its log line. */
export function answerWithoutVerdict(call: LateCall): ActionGuardAnswer {
  logLateAnswer({ ...call, tool: toolNameForLog(call.tool) });
  return lateAnswer(call.refused);
}

function workerFile(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const built = join(here, 'action-guard-worker.js');
  // Run from the sources, the worker still comes from the build of the same tree.
  return existsSync(built) ? built : join(here, '..', '..', 'dist', 'api', 'action-guard-worker.js');
}

export class ActionGuardWorkers {
  private readonly slots = new Set<Slot>();
  /** Every call without an answer, in the order of arrival. */
  private readonly open = new Set<Job>();
  private queue: Job[] = [];
  private nextId = 1;
  private failedStarts = 0;
  private pausedUntil = 0;
  /** Since when a worker is missing, or null: the wait for a quiet moment counts from here. */
  private missingSince: number | null = null;
  private stopped = false;
  private dueTimer: ReturnType<typeof setTimeout> | undefined;
  private startTimer: ReturnType<typeof setTimeout> | undefined;

  constructor(private readonly file: string | URL = workerFile()) {}

  /** Start the workers, so that the first call does not wait for them. */
  start(): void {
    this.fill();
  }

  /** End every worker and answer every open call. */
  stop(): void {
    this.stopped = true;
    clearTimeout(this.dueTimer);
    clearTimeout(this.startTimer);
    for (const slot of [...this.slots]) this.end(slot);
    this.answerLate([...this.open]);
  }

  /**
   * Judge a call. `reply` is called exactly once, possibly before this returns,
   * unless the returned function is called first (the client is gone).
   */
  judge(call: ActionGuardCall, reply: (answer: ActionGuardAnswer) => void): () => void {
    const { tool, args, startedAt, bytes, refused } = call;
    const job: Job = {
      id: this.nextId++,
      tool,
      args,
      call: { tool: toolNameForLog(tool), startedAt, bytes, refused },
      dueAt: startedAt + ANSWER_LIMIT_MS,
      slot: null,
      reply,
    };
    this.open.add(job);
    if (!this.stopped && !this.isDue(job, performance.now())) {
      this.queue.push(job);
      this.fill();
      this.assign();
      this.setDueTimer();
    }
    // Too late already, or no worker is there and none may be started yet.
    if (job.slot === null && (!this.queue.includes(job) || this.cannotJudge())) this.answerLate([job]);
    return () => this.abandon(job);
  }

  private cannotJudge(): boolean {
    return this.slots.size === 0 && performance.now() < this.pausedUntil;
  }

  private isDue(job: Job, now: number): boolean {
    return now >= job.dueAt - DUE_TOLERANCE_MS;
  }

  private abandon(job: Job): void {
    job.reply = null;
    if (job.slot === null) {
      this.close(job);
      this.setDueTimer();
    }
  }

  private close(job: Job): void {
    this.open.delete(job);
    const at = this.queue.indexOf(job);
    if (at >= 0) this.queue.splice(at, 1);
  }

  /** Hand waiting calls to free workers. A call whose time is up is left to `onDue`. */
  private assign(): void {
    for (const slot of this.slots) {
      if (!slot.ready || slot.job) continue;
      const now = performance.now();
      const job = this.queue.find((waiting) => !this.isDue(waiting, now));
      if (!job) return;
      this.queue.splice(this.queue.indexOf(job), 1);
      const message: WorkerCall = { id: job.id, tool: job.tool, args: job.args ?? {} };
      try {
        slot.worker.postMessage(message);
      } catch {
        // Not a value that can be sent, so nothing reached the worker.
        this.answerLate([job]);
        this.assign();
        return;
      }
      job.args = null;
      job.slot = slot;
      slot.job = job;
      job.dueAt = Math.min(job.dueAt, now + JUDGE_LIMIT_MS);
    }
  }

  private setDueTimer(): void {
    clearTimeout(this.dueTimer);
    if (this.stopped || this.open.size === 0) return;
    let next = Infinity;
    for (const job of this.open) next = Math.min(next, job.dueAt + DELIVERY_MS);
    // The event loop runs its timers before it delivers messages. The late answers
    // wait for that delivery, so a verdict that was ready in time is used. Other work
    // can run in between, so the time is read before it: a call that becomes due
    // meanwhile waits for the next delivery.
    this.dueTimer = setTimeout(() => {
      const now = performance.now();
      setImmediate(() => this.onDue(now));
    }, Math.max(0, Math.ceil(next - performance.now())));
  }

  /**
   * Everything that is due at `now` goes in one pass, in this order: end the workers of
   * the due calls, so they stop using CPU time; send all answers; only then
   * start new workers.
   */
  private onDue(now: number): void {
    const due = [...this.open].filter((job) => now >= job.dueAt + DELIVERY_MS);
    for (const job of due) if (job.slot) this.end(job.slot);
    this.answerLate(due);
    this.fill();
    this.assign();
    this.setDueTimer();
  }

  /** Send the late answer to every one of these calls, then write their log lines. */
  private answerLate(jobs: Job[]): void {
    const told: Job[] = [];
    for (const job of jobs) {
      this.close(job);
      if (this.tell(job, lateAnswer(job.call.refused))) told.push(job);
    }
    for (const job of told) logLateAnswer(job.call);
  }

  private tell(job: Job, answer: ActionGuardAnswer): boolean {
    const { reply } = job;
    job.reply = null;
    if (!reply) return false;
    try {
      reply(answer);
    } catch (error) {
      // One answer that cannot be sent must not hold up the others.
      console.error('[action-guard] An answer could not be sent:', (error as Error).name);
    }
    return true;
  }

  // ── Workers ───────────────────────────────────────────────

  /** Start the missing workers, now or as soon as that is allowed. */
  private fill(): void {
    clearTimeout(this.startTimer);
    if (this.stopped || this.slots.size >= WORKERS) return;
    const now = performance.now();
    this.missingSince ??= now;
    const longestWait = this.missingSince + QUIET_BEFORE_ANSWER_MS - now;
    let quiet = 0;
    for (const job of this.open) {
      const left = job.dueAt + DELIVERY_MS - now;
      if (job.reply && left < QUIET_BEFORE_ANSWER_MS) quiet = Math.max(quiet, left + 1);
    }
    const wait = Math.max(this.pausedUntil - now, Math.min(quiet, longestWait));
    if (wait > 0) {
      this.startTimer = setTimeout(() => this.fill(), Math.ceil(wait));
      this.startTimer.unref();
      // During the pause nobody can judge the waiting calls.
      if (this.cannotJudge()) this.answerLate([...this.queue]);
      return;
    }
    this.missingSince = null;
    while (this.slots.size < WORKERS) {
      if (this.startOne()) continue;
      this.onFailedStart();
      if (this.slots.size === 0) this.answerLate([...this.queue]);
      this.fill();
      return;
    }
  }

  /** False when the thread could not even be created. */
  private startOne(): boolean {
    let worker: Worker;
    try {
      // No flags of the parent: a loader or a debugger there is not for a worker.
      worker = new Worker(this.file, { execArgv: [] });
    } catch {
      return false;
    }
    const slot: Slot = {
      worker,
      ready: false,
      job: null,
      startTimer: setTimeout(() => this.onGone(slot), START_LIMIT_MS),
    };
    slot.startTimer.unref();
    this.slots.add(slot);
    worker.on('message', (message: WorkerMessage) => this.onMessage(slot, message));
    // An 'exit' always follows; without a listener the error would end the server.
    worker.on('error', () => {});
    worker.on('exit', () => this.onGone(slot));
    // Last: a new 'message' listener would keep the process alive again.
    worker.unref();
    return true;
  }

  private onMessage(slot: Slot, message: WorkerMessage): void {
    // A worker that was ended can still have a message on its way.
    if (!this.slots.has(slot)) return;
    if (message.type === 'ready') {
      clearTimeout(slot.startTimer);
      slot.ready = true;
      this.failedStarts = 0;
      this.pausedUntil = 0;
      this.fill();
    } else {
      const job = slot.job;
      if (!job || job.id !== message.id) return;
      slot.job = null;
      job.slot = null;
      if (message.type === 'verdict' && message.at - CLOCK_START_MS <= job.dueAt) {
        this.close(job);
        this.tell(job, message.answer);
      } else {
        this.answerLate([job]);
      }
    }
    this.assign();
    this.setDueTimer();
  }

  /** Forget a worker and stop its thread, also in the middle of a check. */
  private end(slot: Slot): void {
    this.slots.delete(slot);
    clearTimeout(slot.startTimer);
    if (slot.job) slot.job.slot = null;
    slot.job = null;
    slot.worker.terminate().catch(() => {});
  }

  /** A worker ended by itself, or did not become ready in time. */
  private onGone(slot: Slot): void {
    if (!this.slots.has(slot)) return;
    const { job, ready } = slot;
    this.end(slot);
    if (!ready) this.onFailedStart();
    if (job) this.answerLate([job]);
    // Nobody is left to judge the waiting calls, and starting one just failed.
    if (!ready && this.slots.size === 0) this.answerLate([...this.queue]);
    this.fill();
    this.setDueTimer();
  }

  private onFailedStart(): void {
    this.failedStarts++;
    if (this.failedStarts < FAILED_STARTS_BEFORE_PAUSE) return;
    this.pausedUntil = performance.now() + PAUSE_BETWEEN_STARTS_MS;
    if (this.failedStarts === FAILED_STARTS_BEFORE_PAUSE) {
      console.error(
        '[action-guard] The worker threads cannot be started. Tool calls need approval until one runs. ' +
          'A new try is made every 30 seconds. If this stays, reinstall ShieldCortex.',
      );
    }
  }
}
