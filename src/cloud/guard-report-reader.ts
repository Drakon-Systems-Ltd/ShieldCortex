/**
 * Makes the guard report in a short-lived process of its own, with a time limit.
 *
 * The report reads files in the agents' own folders, which the background worker
 * reads nowhere else, and those reads are synchronous. One on a network drive
 * that has gone away may not return. In another process it holds up neither the
 * background worker, nor the check-in, nor the end of this process: a thread
 * would, because process.exit waits for it.
 */
import { spawn, type ChildProcess } from 'child_process';
import { existsSync } from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { isGateRuntime } from '../posture/posture-record.js';
import type { GuardReport, GuardState } from './guard-report.js';

/** Well under the 8 s that flushPendingCloudSync waits. A normal report takes well under one. */
const TIME_LIMIT_MS = 5_000;

/** The report process that has not ended yet. */
let reading: ChildProcess | null = null;

/** The report, or null when there is none in time. Never rejects. */
export async function readGuardReport(): Promise<GuardReport | null> {
  // One process at most, even if the last one could not be ended.
  if (reading) return null;
  try {
    const child = spawn(process.execPath, [childFile(), os.homedir()], {
      // It needs no Node options, and must not load what they may name.
      env: { ...process.env, NODE_OPTIONS: undefined },
      stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
      windowsHide: true,
    });
    reading = child;
    const kill = () => { child.kill('SIGKILL'); };
    process.once('exit', kill);
    return await new Promise((resolve) => {
      let report: GuardReport | null = null;
      const ended = () => {
        reading = null;
        process.off('exit', kill);
        clearTimeout(timer);
        resolve(report);
      };
      const timer = setTimeout(() => {
        kill();
        // Nothing of it keeps this process running.
        if (child.connected) child.disconnect();
        child.unref();
        resolve(null);
      }, TIME_LIMIT_MS);
      child.on('message', (made) => { report = onlyTheReport(made); });
      // The report can arrive after `exit`, but not after `disconnect`.
      child.once('exit', () => {
        if (child.connected) child.once('disconnect', ended);
        else ended();
      });
      // Without a pid it never started, and no `exit` follows.
      child.on('error', () => { if (child.pid === undefined) ended(); });
    });
  } catch {
    return null;
  }
}

const GUARD_STATES: readonly unknown[] = ['on', 'off', 'unknown'] satisfies GuardState[];

/**
 * The message made again from the fields of a report and nothing else, or null
 * when it is not a report. What this returns is sent to Cloud.
 */
function onlyTheReport(made: unknown): GuardReport | null {
  const { guard_version, agents } = (made ?? {}) as Record<string, unknown>;
  // The child has already checked the version's form; this bounds what is sent.
  if (typeof guard_version !== 'string' || !/^[0-9A-Za-z.-]{1,64}$/.test(guard_version) || !Array.isArray(agents)) return null;
  const checked: GuardReport['agents'] = [];
  for (const agent of agents as unknown[]) {
    const { kind, guard } = (agent ?? {}) as Record<string, unknown>;
    if (!isGateRuntime(kind) || !GUARD_STATES.includes(guard) || checked.some((a) => a.kind === kind)) return null;
    checked.push({ kind, guard: guard as GuardState });
  }
  return { guard_version, agents: checked };
}

/** Beside this file when built; tests run the sources, so they use dist. */
function childFile(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const built = path.join(here, 'guard-report-child.js');
  return existsSync(built) ? built : path.join(here, '..', '..', 'dist', 'cloud', 'guard-report-child.js');
}
