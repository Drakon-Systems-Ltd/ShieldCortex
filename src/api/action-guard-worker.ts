/**
 * Worker thread of the Action Guard route: takes one tool call, returns its
 * verdict. It only judges. The database, audit entries, approvals and the log
 * stay with the server.
 */
import { parentPort } from 'worker_threads';
import { evaluateToolCall } from '../defence/iron-dome/tool-action-guard.js';
import type { ActionGuardAnswer } from './action-guard-workers.js';

export interface WorkerCall {
  id: number;
  tool: string;
  args: Record<string, unknown>;
}

export type WorkerMessage =
  | { type: 'ready' }
  | {
      type: 'verdict';
      id: number;
      answer: ActionGuardAnswer;
      /** When the verdict was ready, in ms on the `process.hrtime` clock: all threads share it. */
      at: number;
    }
  | { type: 'failed'; id: number };

const port = parentPort;
if (port) {
  const send = (message: WorkerMessage): void => port.postMessage(message);
  port.on('message', ({ id, tool, args }: WorkerCall) => {
    let answer: ActionGuardAnswer;
    try {
      const { decision, signals, severity, family, action, reason } = evaluateToolCall(tool, args);
      answer = { decision, signals, severity, family, action, reason };
    } catch {
      send({ type: 'failed', id });
      return;
    }
    send({ type: 'verdict', id, answer, at: Number(process.hrtime.bigint()) / 1e6 });
  });
  send({ type: 'ready' });
}
