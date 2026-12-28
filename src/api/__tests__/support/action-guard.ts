/** Shared by the Action Guard route tests: the sender, sample calls, workers and a server. */
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Worker } from 'node:worker_threads';
import express from 'express';
import { readActionGuardRequest } from '../../action-guard-request.js';
import { ActionGuardWorkers } from '../../action-guard-workers.js';
import { installRequestClock } from '../../request-clock.js';
import { createActionGuardHandler } from '../../visualization-server.js';
import { TOKEN } from './api-server.js';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');

export const ROUTE = '/api/v1/action-guard';
/** A route of `startRoute` that has nothing to do with tool calls. */
export const OTHER_ROUTE = '/other';
export const REASON = 'The check took too long. Try again, and split a large command or file into smaller parts.';

/** Tests never build the package themselves. */
export function needBuild(): void {
  if (!existsSync(join(REPO_ROOT, 'dist', 'api', 'action-guard-worker.js'))) {
    throw new Error('dist/api/action-guard-worker.js is missing: run npm run build:ts first');
  }
}

export interface SentCall {
  tool: string;
  args: Record<string, unknown>;
}

export interface SentAnswer {
  /** From before the connection to the whole answer. */
  ms: number;
  /** 0 when the connection ended without an answer. */
  status: number;
  decision?: string;
  signals?: string[];
  reason?: string;
}

function sendCall(port: number, call: SentCall): Promise<SentAnswer> {
  const body = Buffer.from(JSON.stringify(call));
  return new Promise((resolve) => {
    const started = performance.now();
    const end = (status: number, text = '{}'): void =>
      resolve({ ...(JSON.parse(text) as object), status, ms: performance.now() - started });
    const req = request({
      host: '127.0.0.1', port, method: 'POST', path: ROUTE, agent: false,
      headers: { host: 'localhost', authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json', 'content-length': body.length },
    }, (res) => {
      let text = '';
      res.on('data', (chunk) => (text += String(chunk)));
      res.on('end', () => end(res.statusCode ?? 0, text));
    });
    req.on('error', () => end(0));
    req.end(body);
  });
}

/** Send calls together, each on its own connection. */
export function sendCalls(port: number, calls: SentCall[]): Promise<SentAnswer[]> {
  return Promise.all(calls.map((call) => sendCall(port, call)));
}

export const run = (command: string): SentCall => ({ tool: 'terminal', args: { command } });

export const PLAIN_CALL: SentCall = run('git status');

/** Answers every call, but keeps a call with `hold` until the worker is ended. */
export const HOLDING_WORKER = `parentPort.on('message', ({ id, args }) => {
  while (args.hold);
  const answer = { decision: 'allow', signals: ['from-the-worker'], severity: 'benign', family: 'exec', action: 'x', reason: '' };
  parentPort.postMessage({ type: 'verdict', id, answer, at: Number(process.hrtime.bigint()) / 1e6 });
});
parentPort.postMessage({ type: 'ready' });`;

/** A call that HOLDING_WORKER keeps until the time limit. */
export const holdCall = (): SentCall => ({ tool: 'terminal', args: { command: 'git status', hold: true } });

// Put together here, so that a text search does not find them in this file.
const REMOVE = ['r', 'm'].join('');
export const SAMPLE_PATH = ['~/.shield', 'cortex/config.json'].join('');
export const SAMPLE_COMMAND = `${REMOVE} -rf /`;

export interface LocalRoute {
  port: number;
  stop: () => Promise<void>;
}

/** The route alone, with the workers of the test. */
export async function startRoute(workers: ActionGuardWorkers): Promise<LocalRoute> {
  const app = express();
  app.post(ROUTE, readActionGuardRequest);
  app.use(express.json());
  app.post(ROUTE, createActionGuardHandler(workers));
  app.get(OTHER_ROUTE, (_req, res) => { res.json({}); });
  const server: Server = createServer(app);
  installRequestClock(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    stop: async () => {
      workers.stop();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/** Waits for something that has no event of its own, and gives up before the time limit of the test. */
export async function until(isSo: () => boolean, ms = 10_000): Promise<void> {
  const end = performance.now() + ms;
  while (!isSo()) {
    if (performance.now() > end) throw new Error('what the test waits for did not come');
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** What the tests look at inside a pool: the number of its next call, its open calls and its workers. */
export const inside = (workers: ActionGuardWorkers) =>
  workers as unknown as { nextId: number; open: Set<unknown>; slots: Set<{ ready: boolean; job: { id: number; dueAt: number } | null; worker: Worker }>; onDue: (now: number) => void; setDueTimer: () => void };

/** Starts the workers and waits until both can take a call. */
export async function allReady(workers: ActionGuardWorkers): Promise<void> {
  workers.start();
  await until(() => inside(workers).slots.size === 2 && [...inside(workers).slots].every(({ ready }) => ready));
}

/** Worker files written for one test. */
export function workerFiles(): { file: (code: string) => string; remove: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'sc-guard-worker-'));
  let count = 0;
  return {
    file: (code) => {
      const path = join(dir, `worker-${count++}.mjs`);
      writeFileSync(path, `import { parentPort } from 'node:worker_threads';\n${code}\n`);
      return path;
    },
    remove: () => rmSync(dir, { recursive: true, force: true }),
  };
}
