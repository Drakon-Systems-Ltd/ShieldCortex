/** `POST /api/v1/action-guard`: its time limit over HTTP. Every command here is made up and only judged. */
import { afterAll, afterEach, beforeAll, describe, expect, it, jest } from '@jest/globals';
import { Agent, request } from 'node:http';
import { connect, type Socket } from 'node:net';
import {
  allReady, HOLDING_WORKER, holdCall, inside, needBuild, OTHER_ROUTE, PLAIN_CALL, REASON, ROUTE, sendCalls, startRoute, until, workerFiles,
  type LocalRoute, type SentCall,
} from './support/action-guard.js';
import { ActionGuardWorkers, ANSWER_LIMIT_MS, JUDGE_LIMIT_MS } from '../action-guard-workers.js';

/** The time limit, and what a busy machine may add. Less than reading and judging one after the other. */
const LIMIT_MS = ANSWER_LIMIT_MS + 1_200;
const LATE = { decision: 'require_approval', signals: ['guard-time-limit'], reason: REASON };
const JUDGED = { decision: 'allow', signals: ['from-the-worker'] };
const wait = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

interface Verdict {
  decision: string;
  signals: string[];
  reason: string;
}

const files = workerFiles();
const pool = new ActionGuardWorkers(files.file(HOLDING_WORKER));
let route: LocalRoute;
let warnings: string[] = [];
beforeAll(async () => {
  jest.spyOn(console, 'warn').mockImplementation((...line) => { warnings.push(line.join(' ')); });
  route = await startRoute(pool);
});
afterAll(async () => {
  await route?.stop();
  jest.restoreAllMocks();
  files.remove();
});

const sockets: Socket[] = [];
afterEach(() => {
  for (const socket of sockets.splice(0)) socket.destroy();
  warnings = [];
});

/** Send the headers at once and the body in pieces over `ms`; the clock starts before the connection. */
async function sendOver(call: SentCall, ms: number): Promise<{ ms: number; answer: Verdict }> {
  const started = performance.now();
  const body = Buffer.from(JSON.stringify(call));
  const socket = connect(route.port, '127.0.0.1');
  sockets.push(socket);
  let received = '';
  const done = new Promise<void>((resolve, reject) => {
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => (received += String(chunk)));
    socket.on('close', () => resolve());
    socket.on('error', reject);
  });
  socket.write([
    `POST ${ROUTE} HTTP/1.1`, 'Host: localhost', 'Connection: close',
    'Content-Type: application/json', `Content-Length: ${body.length}`, '', '',
  ].join('\r\n'));
  const pieces = 10;
  const size = Math.ceil(body.length / pieces);
  for (let i = 0; i < pieces; i++) {
    if (i > 0) await wait(ms / (pieces - 1));
    socket.write(body.subarray(i * size, (i + 1) * size));
  }
  await done;
  return { ms: performance.now() - started, answer: JSON.parse(received.slice(received.indexOf('\r\n\r\n') + 4)) as Verdict };
}

/** One request on a connection that stays open. */
function ask(agent: Agent, call: SentCall): Promise<Verdict> {
  return new Promise((resolve, reject) => {
    const req = request({
      host: '127.0.0.1', port: route.port, method: 'POST', path: ROUTE, agent,
      headers: { host: 'localhost', 'content-type': 'application/json' },
    }, (res) => {
      let body = '';
      res.on('data', (chunk) => (body += String(chunk)));
      res.on('end', () => resolve(JSON.parse(body) as Verdict));
    });
    req.on('error', reject);
    req.end(JSON.stringify(call));
  });
}

describe('Action Guard route', () => {
  it.each([6, 10])('answers calls that come together within the time limit: %i', async (count) => {
    const answers = await sendCalls(route.port, Array.from({ length: count }, holdCall));
    expect(answers).toHaveLength(count);
    for (const answer of answers) {
      expect(answer).toEqual(expect.objectContaining({ ...LATE, status: 200 }));
      expect(answer.ms).toBeLessThan(LIMIT_MS);
    }
    expect(await sendCalls(route.port, [PLAIN_CALL])).toEqual([expect.objectContaining(JUDGED)]);
  }, 30_000);

  it('needs approval for a call that waited until the time limit', async () => {
    await allReady(pool);
    // These are in front of it and keep both workers until after its time limit, also when the machine pauses here for a moment.
    const startedAt = performance.now() + 1_000;
    const held = Array.from({ length: 6 }, () => new Promise((resolve) => {
      pool.judge({ ...holdCall(), startedAt, bytes: 0, refused: false }, resolve);
    }));
    const [waited] = await sendCalls(route.port, [PLAIN_CALL]);
    expect(waited).toEqual(expect.objectContaining({ ...LATE, status: 200 }));
    expect(waited!.ms).toBeLessThan(LIMIT_MS);
    await Promise.all(held);
  }, 30_000);

  it('answers other requests while calls are judged', async () => {
    // The machine can pause the test at any moment, so one of a few tries counts.
    let order: string[] = [];
    let took = Infinity;
    for (let i = 0; i < 3 && !(order[0] === 'other' && took < JUDGE_LIMIT_MS); i++) {
      await allReady(pool);
      order = [];
      took = Infinity;
      // Taken before the calls, so that any wait on the server counts.
      const asked = performance.now();
      const judged = sendCalls(route.port, [holdCall(), holdCall()]).then(() => { order.push('judged'); });
      try {
        const seen = await until(() => [...inside(pool).slots].filter(({ job }) => job).length === 2, 1_000).then(() => true, () => false);
        // Not seen in time: this try does not count.
        if (!seen) continue;
        const other = await fetch(`http://127.0.0.1:${route.port}${OTHER_ROUTE}`);
        expect(other.status).toBe(200);
        order.push('other');
        took = performance.now() - asked;
      } finally {
        await judged;
      }
    }
    expect(order).toEqual(['other', 'judged']);
    expect(took).toBeLessThan(JUDGE_LIMIT_MS);
  }, 30_000);

  it.each([2_500, 3_200])('counts the reading (%#)', async (ms) => {
    const { ms: took, answer } = await sendOver(holdCall(), ms);
    expect(answer).toEqual(expect.objectContaining(LATE));
    expect(took).toBeLessThan(LIMIT_MS);
  }, 30_000);

  it('gives each request of a connection its own time', async () => {
    const agent = new Agent({ keepAlive: true, maxSockets: 1 });
    try {
      const opened: Socket[] = [];
      agent.on('free', (socket: Socket) => opened.push(socket));
      const started = performance.now();
      expect(await ask(agent, holdCall())).toEqual(expect.objectContaining(LATE));
      await wait(Math.max(0, ANSWER_LIMIT_MS + 400 - (performance.now() - started)));
      expect(await ask(agent, PLAIN_CALL)).toEqual(expect.objectContaining(JUDGED));
      await wait(50);
      expect(new Set(opened).size).toBe(1);
    } finally {
      agent.destroy();
    }
  }, 30_000);

  it('judges the first request of a connection that was idle', async () => {
    const agent = new Agent({ keepAlive: true, maxSockets: 1 });
    const idle = connect(route.port, '127.0.0.1');
    sockets.push(idle);
    await new Promise((resolve) => idle.once('connect', resolve));
    await wait(5_000);
    (agent as Agent & { createConnection: () => Socket }).createConnection = () => idle;
    try {
      expect(await ask(agent, PLAIN_CALL)).toEqual(expect.objectContaining(JUDGED));
    } finally {
      agent.destroy();
    }
  }, 30_000);

  it('writes no text of a call to the log', async () => {
    const marker = 'made-up-marker-text';
    const call = holdCall();
    call.args = { ...call.args, note: marker, command: `echo ${marker}` };
    expect(await sendCalls(route.port, [call])).toEqual([expect.objectContaining(LATE)]);
    await sendCalls(route.port, [{ tool: 'terminal', args: { command: `echo ${marker}` } }]);
    expect(warnings).toEqual([expect.stringMatching(/^\[action-guard\] Answered without a verdict: \d+ ms, tool "terminal", \d+ bytes$/)]);
  }, 30_000);
});

describe('Action Guard handler', () => {
  beforeAll(needBuild);

  it('leaves the judging to the workers', async () => {
    const workers = new ActionGuardWorkers();
    let asked = 0;
    workers.judge = (_call, reply) => {
      asked++;
      reply({ decision: 'allow', signals: ['given'], severity: 'benign', family: 'unknown', action: 'x', reason: '' });
      return () => {};
    };
    const own = await startRoute(workers);
    try {
      const [answer] = await sendCalls(own.port, [PLAIN_CALL]);
      expect({ asked, answer }).toEqual({ asked: 1, answer: expect.objectContaining({ signals: ['given'] }) });
    } finally {
      await own.stop();
    }
  });
});
