/**
 * Makes the guard report on a worker thread, with a time limit.
 *
 * The report reads files in the agents' own folders, which the background worker
 * reads nowhere else, and those reads are synchronous. One on a network drive
 * that has gone away may not return. On a thread it holds up neither the
 * background worker nor the check-in.
 */
import { existsSync } from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { Worker } from 'worker_threads';
import type { GuardReport } from './guard-report.js';

/** Well under the 8 s that flushPendingCloudSync waits. A normal report takes well under one. */
const TIME_LIMIT_MS = 5_000;

/** The thread that has not ended yet. A read that hangs keeps its thread until it returns. */
let reading: Worker | null = null;

/** The report, or null when there is none in time. Never rejects. */
export async function readGuardReport(): Promise<GuardReport | null> {
  // One thread at most: a read that hung last time is not joined by another.
  if (reading) return null;
  try {
    const worker = new Worker(workerFile(), { execArgv: [], env: process.env, workerData: { home: os.homedir() } });
    reading = worker;
    return await new Promise((resolve) => {
      let report: GuardReport | null = null;
      const timer = setTimeout(() => {
        // Ends the thread as soon as the read returns, and does not keep this
        // process running for it.
        void worker.terminate();
        worker.unref();
        resolve(report);
      }, TIME_LIMIT_MS);
      worker.on('message', (made: GuardReport | null) => { report = made; });
      worker.on('error', () => { /* no report; `exit` follows */ });
      worker.on('exit', () => {
        reading = null;
        clearTimeout(timer);
        resolve(report);
      });
    });
  } catch {
    return null;
  }
}

/** Beside this file when built; tests run the sources, so they use dist. */
function workerFile(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const built = path.join(here, 'guard-report-worker.js');
  return existsSync(built) ? built : path.join(here, '..', '..', 'dist', 'cloud', 'guard-report-worker.js');
}
