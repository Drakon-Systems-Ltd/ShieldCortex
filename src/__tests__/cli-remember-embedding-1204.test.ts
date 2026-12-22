/**
 * #1204: `shieldcortex remember` wrote the row and exited 0, but the row had no
 * vector.
 *
 * The write schedules its embedding in the background. The CLI then disposed
 * the embedding worker straight away (the #633 fix), which cancels that
 * embedding, so `embedding` stayed NULL even though the model was loaded and
 * the vector was milliseconds away.
 *
 * Inserts only. The command's other write, the in-place update of a near
 * duplicate, needs its dedupe search to score an existing row above 0.9, and
 * that search always runs on the RRF ranker (`remember` passes no config, and
 * the default one pins the engine), whose scores for an identical title top
 * out near 0.03. The command cannot reach that branch, so nothing here drives
 * it.
 *
 * What is real here: the CLI entry (`handleRememberCommand`), the store, the
 * SQLite file on disk (closed by the command, reopened to read the result) and
 * the embedding generator with its lifecycle and disposal. What is not: the
 * thread. `worker_threads.Worker` is replaced, for the embedding worker only,
 * by a test-owned stand-in that speaks the worker's message protocol and
 * answers an embed when the test says so. No ONNX, no model, no network.
 *
 * Timers are fake, so the only way the command's bounded wait can end is the
 * embedding finishing or the test advancing the clock. A command that exits
 * with a vector therefore waited for the embedding, not for a timeout.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { EventEmitter } from 'events';
import { Worker as RealWorker } from 'node:worker_threads';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';

const DIMS = 384;
const VECTOR_BYTES = DIMS * 4;
const PROJECT = 'sc1204-synthetic';

/**
 * A deterministic stand-in vector: non-zero, and dependent on the text, so the
 * bytes on disk say which text was embedded.
 */
function vectorFor(text: string): number[] {
  const out = new Array<number>(DIMS);
  out[0] = 1;
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 16777619) >>> 0;
  for (let i = 1; i < DIMS; i++) {
    h = (Math.imul(h, 1664525) + 1013904223) >>> 0;
    out[i] = (h % 1000) / 100000;
  }
  return out;
}

function vectorBytes(text: string): Buffer {
  return Buffer.from(new Float32Array(vectorFor(text)).buffer);
}

interface EmbedMessage { id: number; type: string; text?: string }

const events: string[] = [];
/** Embeds the test answers by hand; everything else answers on the next turn. */
let heldText: string | null = null;
let held: { worker: FakeEmbeddingWorker; msg: EmbedMessage } | null = null;
let onHeld: (() => void) | null = null;
/** When set, the worker has no model: every embed fails with this message. */
let noModel: string | null = null;
let workersStarted = 0;

class FakeEmbeddingWorker extends EventEmitter {
  private terminated = false;
  private outstanding = new Set<number>();

  constructor() {
    super();
    workersStarted += 1;
    setImmediate(() => this.emit('message', { type: 'ready' }));
  }

  postMessage(msg: EmbedMessage): void {
    if (msg.type !== 'embed') {
      setImmediate(() => this.reply({ id: msg.id, ok: true }));
      return;
    }
    this.outstanding.add(msg.id);
    if (heldText !== null && msg.text === heldText) {
      events.push('row-embed-requested');
      held = { worker: this, msg };
      onHeld?.();
      return;
    }
    setImmediate(() => this.answer(msg));
  }

  /** Finish one embed. A thread that was terminated cannot answer. */
  answer(msg: EmbedMessage): boolean {
    if (this.terminated) return false;
    this.outstanding.delete(msg.id);
    if (noModel !== null) this.reply({ id: msg.id, ok: false, error: noModel });
    else this.reply({ id: msg.id, ok: true, data: vectorFor(msg.text ?? '') });
    return true;
  }

  private reply(message: unknown): void {
    if (!this.terminated) this.emit('message', message);
  }

  terminate(): Promise<number> {
    events.push(`terminate:outstanding=${this.outstanding.size}`);
    this.terminated = true;
    return new Promise((resolve) => {
      setImmediate(() => {
        this.emit('exit', 1);
        resolve(1);
      });
    });
  }
}

const EMBEDDING_WORKER = path.join('embeddings', 'worker.js');

jest.unstable_mockModule('worker_threads', () => ({
  // Only the embedding worker is replaced; any other thread is the real thing.
  Worker: function Worker(file: string, options?: ConstructorParameters<typeof RealWorker>[1]) {
    if (String(file).endsWith(EMBEDDING_WORKER)) return new FakeEmbeddingWorker();
    return new RealWorker(file, options);
  },
}));

/** What the command's cloud-sync drain waits for. Settled unless a test holds it. */
let cloudDrain: Promise<void> = Promise.resolve();
let releaseDrain: (() => void) | null = null;
function holdCloudDrain(): void {
  cloudDrain = new Promise<void>((resolve) => { releaseDrain = resolve; });
}
/** The command a test started, until it has finished. */
let activeRun: Promise<void> | null = null;
const realCloudSync = await import('../cloud/sync.js');
jest.unstable_mockModule('../cloud/sync.js', () => ({
  ...realCloudSync,
  flushPendingCloudSync: () => {
    events.push('drain-started');
    return cloudDrain;
  },
}));

const { handleRememberCommand } = await import('../cli/remember.js');
const { closeDatabase, getDatabase, initDatabase } = await import('../database/init.js');
const { disposeModel } = await import('../embeddings/index.js');
const { clearQueryEmbeddingCache } = await import('../memory/embedding.js');

class ExitCalled extends Error {
  constructor(readonly code: number | undefined) {
    super(`process.exit(${code})`);
  }
}

const exited = (): boolean => events.some((e) => e.startsWith('exit:'));
const turn = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

/**
 * Enough event-loop turns for the command to get as far as it can without the
 * held embed. Nothing on that path does I/O once the row is written, so this
 * is a count of turns, not a wall-clock margin.
 */
const QUIET_TURNS = 50;

/**
 * Run the command until it has exited, or until it is parked waiting for the
 * embed the test is holding.
 */
async function runUntilExitOrParked(): Promise<'exited' | 'parked'> {
  for (let i = 0; i < QUIET_TURNS && !exited(); i++) await turn();
  return exited() ? 'exited' : 'parked';
}

function useFakeTimersForTimeoutsOnly(): void {
  jest.useFakeTimers({
    doNotFake: [
      'Date', 'hrtime', 'nextTick', 'performance', 'queueMicrotask',
      'requestAnimationFrame', 'cancelAnimationFrame',
      'requestIdleCallback', 'cancelIdleCallback',
      'setImmediate', 'clearImmediate',
    ],
  });
}

interface Row { id: number; title: string; content: string; embedding: Buffer | null }

/** Reopen the file the command closed and read what it left there. */
function readRows(): Row[] {
  // initDatabase() hands back an open connection, so prove there is none: the
  // rows below then come from the file, not from the command's own handle.
  expect(() => getDatabase()).toThrow('Database not initialized');
  initDatabase();
  try {
    return getDatabase()
      .prepare('SELECT id, title, content, embedding FROM memories WHERE project = ? ORDER BY id')
      .all(PROJECT) as Row[];
  } finally {
    closeDatabase();
  }
}

const terminateEvents = (): string[] => events.filter((e) => e.startsWith('terminate:'));
const exitEvents = (): string[] => events.filter((e) => e.startsWith('exit:'));

describe('#1204 remember leaves a usable vector behind', () => {
  let dir: string;
  let errorSpy: jest.SpiedFunction<typeof console.error>;
  const savedDb = process.env.CLAUDE_MEMORY_DB;
  const savedSkip = process.env.SHIELDCORTEX_SKIP_EMBEDDINGS;

  beforeEach(() => {
    events.length = 0;
    heldText = null;
    held = null;
    onHeld = null;
    noModel = null;
    workersStarted = 0;
    cloudDrain = Promise.resolve();
    clearQueryEmbeddingCache();
    delete process.env.SHIELDCORTEX_SKIP_EMBEDDINGS;
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-1204-'));
    process.env.CLAUDE_MEMORY_DB = path.join(dir, 'memories.db');
    jest.spyOn(process, 'exit').mockImplementation(((code?: number) => {
      events.push(`exit:${code}`);
      throw new ExitCalled(code);
    }) as typeof process.exit);
    jest.spyOn(console, 'log').mockImplementation(() => {});
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    errorSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(async () => {
    // A failed assertion can leave the command parked. Let it finish while
    // process.exit is still a stub, or it would take the Jest worker with it.
    if (activeRun && !exited()) {
      releaseDrain?.();
      held?.worker.answer(held.msg);
      await jest.advanceTimersByTimeAsync(60_000);
      await activeRun.catch(() => {});
    }
    activeRun = null;
    releaseDrain = null;
    jest.useRealTimers();
    await disposeModel();
    jest.restoreAllMocks();
    try { closeDatabase(); } catch { /* already closed */ }
    if (savedDb === undefined) delete process.env.CLAUDE_MEMORY_DB;
    else process.env.CLAUDE_MEMORY_DB = savedDb;
    if (savedSkip === undefined) delete process.env.SHIELDCORTEX_SKIP_EMBEDDINGS;
    else process.env.SHIELDCORTEX_SKIP_EMBEDDINGS = savedSkip;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  /**
   * Start the command and wait until its row embed is with the worker. The
   * command's promise comes back wrapped: returned bare from an async function
   * it would be adopted, and its exit would surface here instead.
   */
  async function startHoldingRowEmbed(title: string, content: string): Promise<{ run: Promise<void> }> {
    heldText = `${title} ${content}`;
    const requested = new Promise<void>((resolve) => { onHeld = resolve; });
    const run = handleRememberCommand([title, '--content', content, '--project', PROJECT, '--json']);
    run.catch(() => {}); // observed by the caller; avoid an unhandled rejection meanwhile
    activeRun = run;
    await requested;
    return { run };
  }

  /** The worker finishes the held embed now. False when it was already terminated. */
  function completeHeldEmbed(): boolean {
    const answered = held!.worker.answer(held!.msg);
    events.push(answered ? 'row-embed-answered' : 'row-embed-lost');
    return answered;
  }

  it('a new memory has its vector on disk once the command has exited', async () => {
    const title = 'sc1204 synthetic insert';
    const content = 'synthetic note whose embedding finishes after the write returns';
    useFakeTimersForTimeoutsOnly();

    const { run } = await startHoldingRowEmbed(title, content);
    const state = await runUntilExitOrParked();
    completeHeldEmbed();
    await expect(run).rejects.toBeInstanceOf(ExitCalled);

    const rows = readRows();
    expect({
      state,
      exits: exitEvents(),
      terminations: terminateEvents(),
      rows: rows.length,
      embeddingBytes: rows[0]?.embedding?.length ?? null,
    }).toEqual({
      state: 'parked',
      exits: ['exit:0'],
      terminations: ['terminate:outstanding=0'],
      rows: 1,
      embeddingBytes: VECTOR_BYTES,
    });
    // The vector is the worker's answer for this row's own text.
    expect(rows[0].embedding!.equals(vectorBytes(`${title} ${content}`))).toBe(true);
    // Answered, then disposed, then exited: #633's order is intact.
    expect(events.indexOf('row-embed-answered')).toBeLessThan(events.indexOf('terminate:outstanding=0'));
    expect(events.indexOf('terminate:outstanding=0')).toBeLessThan(events.indexOf('exit:0'));
    // The wait ended because the embed did, and left no timer behind.
    expect(jest.getTimerCount()).toBe(0);
  });

  it('an embed that never finishes delays the exit by a bounded time only', async () => {
    const title = 'sc1204 synthetic stuck';
    const content = 'synthetic note whose embedding never comes back';
    useFakeTimersForTimeoutsOnly();

    const { run } = await startHoldingRowEmbed(title, content);
    // The model works (the dedupe search got its vector), so the command is
    // waiting for the row embed: not exited, and the worker not yet disposed.
    expect({ state: await runUntilExitOrParked(), terminations: terminateEvents() })
      .toEqual({ state: 'parked', terminations: [] });
    // Never answered. One millisecond short of the 5 s bound it is still
    // waiting; at the bound it gives up. The generator's 30 s inference
    // timeout, which would otherwise end the wait, never comes into play.
    await jest.advanceTimersByTimeAsync(4999);
    expect({ state: await runUntilExitOrParked(), terminations: terminateEvents() })
      .toEqual({ state: 'parked', terminations: [] });
    await jest.advanceTimersByTimeAsync(1);
    expect(await runUntilExitOrParked()).toBe('exited');
    await expect(run).rejects.toBeInstanceOf(ExitCalled);

    const rows = readRows();
    expect({
      exits: exitEvents(),
      terminations: terminateEvents(),
      rows: rows.length,
      embedding: rows[0]?.embedding ?? null,
    }).toEqual({
      exits: ['exit:0'],
      // Disposed with the embed still in flight: cancelled, as #633 does.
      terminations: ['terminate:outstanding=1'],
      rows: 1,
      embedding: null,
    });
    expect(events.indexOf('terminate:outstanding=1')).toBeLessThan(events.indexOf('exit:0'));
    expect(jest.getTimerCount()).toBe(0);
    // A cancelled embed is a disposal, not a failure.
    expect(errorSpy.mock.calls.map((c) => String(c[0])).filter((m) => m.includes('embedding'))).toEqual([]);
  });

  it('the embedding wait and the cloud drain overlap; they do not add up', async () => {
    holdCloudDrain();
    useFakeTimersForTimeoutsOnly();

    const { run } = await startHoldingRowEmbed('sc1204 synthetic overlap', 'synthetic note with a slow drain and a stuck embed');
    expect(await runUntilExitOrParked()).toBe('parked');
    // The clock has not moved and the drain is already under way, so it did
    // not wait for the embedding.
    expect(events).toContain('drain-started');
    // Nor the other way round. The drain ends at 4 s and the embed is never
    // answered, so only its own bound can end the wait: at 5 s if it started
    // with the drain, at 9 s if it started after it.
    await jest.advanceTimersByTimeAsync(4000);
    releaseDrain!();
    expect({ state: await runUntilExitOrParked(), terminations: terminateEvents() })
      .toEqual({ state: 'parked', terminations: [] });
    await jest.advanceTimersByTimeAsync(1000);
    expect(await runUntilExitOrParked()).toBe('exited');
    await expect(run).rejects.toBeInstanceOf(ExitCalled);
    expect({ exits: exitEvents(), terminations: terminateEvents() })
      .toEqual({ exits: ['exit:0'], terminations: ['terminate:outstanding=1'] });
    expect(jest.getTimerCount()).toBe(0);
  });

  it('an embed that arrives after the bound, while the cloud drain still runs, is kept', async () => {
    const title = 'sc1204 synthetic late';
    const content = 'synthetic note whose embedding lands during a slow cloud drain';
    holdCloudDrain();
    useFakeTimersForTimeoutsOnly();

    const { run } = await startHoldingRowEmbed(title, content);
    expect(await runUntilExitOrParked()).toBe('parked');
    // Past the 5 s bound with the drain still going: the bound cancelled
    // nothing, so the worker has not been disposed and can still answer.
    await jest.advanceTimersByTimeAsync(6000);
    expect({ state: await runUntilExitOrParked(), terminations: terminateEvents() })
      .toEqual({ state: 'parked', terminations: [] });
    expect(completeHeldEmbed()).toBe(true);
    await runUntilExitOrParked();
    releaseDrain!();
    await expect(run).rejects.toBeInstanceOf(ExitCalled);

    const rows = readRows();
    expect({ exits: exitEvents(), terminations: terminateEvents(), rows: rows.length })
      .toEqual({ exits: ['exit:0'], terminations: ['terminate:outstanding=0'], rows: 1 });
    expect(rows[0].embedding!.equals(vectorBytes(`${title} ${content}`))).toBe(true);
    expect(jest.getTimerCount()).toBe(0);
  });

  it('with no usable model the command does not wait and reports nothing new', async () => {
    const title = 'sc1204 synthetic no model';
    const content = 'synthetic note written while the model cannot be loaded';
    noModel = 'synthetic: model files are not available';
    useFakeTimersForTimeoutsOnly();

    const { run } = await startHoldingRowEmbed(title, content);
    const state = await runUntilExitOrParked();
    completeHeldEmbed();
    await expect(run).rejects.toBeInstanceOf(ExitCalled);

    const rows = readRows();
    expect({
      state,
      exits: exitEvents(),
      rows: rows.length,
      embedding: rows[0]?.embedding ?? null,
    }).toEqual({ state: 'exited', exits: ['exit:0'], rows: 1, embedding: null });
    expect(terminateEvents()).toHaveLength(1);
    expect(events.indexOf(terminateEvents()[0])).toBeLessThan(events.indexOf('exit:0'));
    expect(jest.getTimerCount()).toBe(0);
    expect(errorSpy.mock.calls.map((c) => String(c[0])).filter((m) => m.includes('Failed to generate embedding'))).toEqual([]);
  });

  it('with embeddings disabled no worker is started and the command exits at once', async () => {
    process.env.SHIELDCORTEX_SKIP_EMBEDDINGS = '1';
    useFakeTimersForTimeoutsOnly();

    await expect(handleRememberCommand([
      'sc1204 synthetic disabled',
      '--content', 'synthetic note written with embeddings switched off',
      '--project', PROJECT,
      '--json',
    ])).rejects.toBeInstanceOf(ExitCalled);

    const rows = readRows();
    expect({
      workersStarted,
      exits: exitEvents(),
      rows: rows.length,
      embedding: rows[0]?.embedding ?? null,
    }).toEqual({ workersStarted: 0, exits: ['exit:0'], rows: 1, embedding: null });
    expect(jest.getTimerCount()).toBe(0);
  });
});
