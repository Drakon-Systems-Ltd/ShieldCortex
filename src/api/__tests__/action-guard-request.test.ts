/** The body parser of the Action Guard route. Every command here is made up and only judged. */
import { afterAll, afterEach, beforeAll, describe, expect, it } from '@jest/globals';
import { request } from 'node:http';
import { EventEmitter } from 'node:events';
import { connect, type Socket } from 'node:net';
import { gzipSync } from 'node:zlib';
import type { NextFunction, Request, Response } from 'express';
import { evaluateToolCall } from '../../defence/iron-dome/tool-action-guard.js';
import { CallFieldReader, PARSED_LIMIT_BYTES, READ_LIMIT_BYTES, READ_LIMIT_MS, readActionGuardRequest, type CallFields } from '../action-guard-request.js';
import { isLateBlock, SELECTED_FIELDS_LIMIT, selectedText } from '../action-guard-refusals.js';
import { ActionGuardWorkers, ANSWER_LIMIT_MS, type ActionGuardCall } from '../action-guard-workers.js';
import { allReady, needBuild, PLAIN_CALL, REASON, ROUTE, run, SAMPLE_COMMAND, SAMPLE_PATH, sendCalls, startRoute, until, type SentCall } from './support/action-guard.js';
import { startApi, TOKEN, type ApiServer } from './support/api-server.js';

/** The time limit, and what a busy machine may add. */
const LIMIT_MS = ANSWER_LIMIT_MS + 800;
const wait = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

describe('reads a request in pieces', () => {
  function read(body: string, size: number): CallFields {
    const bytes = Buffer.from(body);
    const reader = new CallFieldReader();
    for (let i = 0; i < bytes.length; i += size) reader.push(bytes.subarray(i, i + size));
    return reader.end();
  }

  /** What the server does with the same body when it is parsed as a whole. */
  function parsed(body: string): { tool: string; text: string | null; refused: boolean } {
    const { tool, args } = JSON.parse(body) as { tool?: unknown; args?: unknown };
    const name = typeof tool === 'string' ? tool : '';
    const given = (typeof args === 'object' && args !== null && !Array.isArray(args) ? args : {}) as Record<string, unknown>;
    return { tool: name, text: selectedText(given), refused: isLateBlock(name, given) };
  }

  const BODIES: Array<[string, string]> = [
    ['a command', JSON.stringify({ tool: 'terminal', args: { command: 'git status' } })],
    ['the tool name last', '{ "args" : { "path" : "/w/a" , "content" : "x" } , "tool" : "write_file" }'],
    ['escapes and other alphabets', JSON.stringify({ tool: 'terminal', args: { command: 'say "é \\ \u{1F600} \n\t" \\\\', path: '\u20ac' } })],
    ['unicode escapes', '{"to\\u006fl":"t\\u00e9\\ud83d\\ude00","args":{"comm\\u0061nd":"\\u006c\\u0073 \\ud83d\\ude00"}}'],
    ['lists', JSON.stringify({ tool: 't', args: { command: ['git', 7, ['nested'], { command: 'inner' }, 'status', ''], input: [], run: ['a'] } })],
    ['fields that are not selected', JSON.stringify({ tool: 't', args: { content: SAMPLE_COMMAND, note: { command: SAMPLE_COMMAND }, command: 'ls' } })],
    ['the same names elsewhere', JSON.stringify({ command: SAMPLE_COMMAND, source: { tool: 'x', args: { command: SAMPLE_COMMAND } }, tool: 't', args: { x: [{ path: SAMPLE_PATH }] }, list: ['tool', { args: 1 }] })],
    ['a name that is given twice', `{"tool":"a","args":{"command":"${SAMPLE_COMMAND}","path":"/w"},"tool":"b","args":{"cmd":"x","cmd":"ls","cmd":["y"]}}`],
    ['a second value that is no text', `{"tool":"a","tool":7,"args":{"command":"${SAMPLE_COMMAND}","command":null}}`],
    ['args that are a list', JSON.stringify({ tool: 't', args: ['command', SAMPLE_COMMAND] })],
    ['a list as the body', JSON.stringify([{ tool: 't', args: { command: SAMPLE_COMMAND } }])],
    ['a command before the tool name', JSON.stringify({ args: { command: SAMPLE_COMMAND }, tool: 'terminal' })],
    ['a path after another field', JSON.stringify({ tool: 'write_file', args: { content: '{}', path: SAMPLE_PATH } })],
    ['characters outside the basic plane', JSON.stringify({ tool: 't', args: { command: '\u{1F600}'.repeat(4_096) } })],
    ['two selected fields', JSON.stringify({ tool: 't', args: { command: 'a'.repeat(4_000), path: 'b'.repeat(100) } })],
    ['a list of empty texts', JSON.stringify({ tool: 't', args: { command: Array.from({ length: 5_000 }, () => '') } })],
    ['many levels', `{"tool":"t","x":${'['.repeat(500)}"tool"${']'.repeat(500)},"args":{"command":"ls"}}`],
  ];

  it.each(BODIES)('finds the same as a whole parse: %s', (_name, body) => {
    const expected = parsed(body);
    for (const size of [1, 2, 3, 7, 64, body.length * 4]) {
      const { tool, args, incomplete } = read(body, size);
      expect({ tool, text: incomplete ? null : selectedText(args), refused: incomplete || isLateBlock(tool, args) }).toEqual(expected);
    }
  });

  it('holds no more than the selected fields', () => {
    const body = JSON.stringify({ tool: 't', args: { content: 'c'.repeat(300_000), command: 'a'.repeat(300_000), path: '/w/a' } });
    const fields = read(body, 1_000);
    expect(fields.incomplete).toBe(true);
    expect(JSON.stringify(fields).length).toBeLessThan(50_000);
    const entries = read(JSON.stringify({ tool: 't', args: { command: Array.from({ length: 100_000 }, () => '') } }), 1_000);
    expect(entries.incomplete).toBe(true);
    expect((entries.args.command as string[]).length).toBeLessThan(5_000);
  });
});

describe('Action Guard route: the body', () => {
  let api: ApiServer;
  beforeAll(async () => {
    needBuild();
    api = await startApi({});
  }, 60_000);
  afterAll(async () => api?.stop());

  const sockets: Socket[] = [];
  afterEach(() => {
    for (const socket of sockets.splice(0)) socket.destroy();
  });

  interface Answer {
    status: number;
    body: Record<string, unknown>;
  }

  function post(body: string | Buffer, headers: Record<string, string> = {}, path = ROUTE): Promise<Answer> {
    return new Promise((resolve, reject) => {
      const req = request({
        host: '127.0.0.1', port: api.port, method: 'POST', path, agent: false,
        headers: {
          host: 'localhost', authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(body)), ...headers,
        },
      }, (res) => {
        let text = '';
        res.on('data', (chunk) => (text += String(chunk)));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: JSON.parse(text) as Record<string, unknown> }));
      });
      req.on('error', reject);
      req.end(body);
    });
  }

  /** Send the headers and a part of the body; resolves with all that comes back once the connection is closed. */
  function sendPart(length: number, part: string, token: string | null): { socket: Socket; received: () => string; closed: Promise<void> } {
    const socket = connect(api.port, '127.0.0.1');
    sockets.push(socket);
    let received = '';
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => (received += String(chunk)));
    socket.on('error', () => {});
    const closed = new Promise<void>((resolve) => socket.on('close', () => resolve()));
    socket.write([
      `POST ${ROUTE} HTTP/1.1`, 'Host: localhost', ...(token === null ? [] : [`Authorization: Bearer ${token}`]),
      'Content-Type: application/json', `Content-Length: ${length}`, '', part,
    ].join('\r\n'));
    return { socket, received: () => received, closed };
  }

  const BAD_REQUEST = { error: 'Bad request', code: 'BAD_REQUEST' };

  it('answers a body that is not a tool call', async () => {
    const encoded = { 'content-encoding': 'gzip' };
    const call = JSON.stringify(PLAIN_CALL);
    const answers = {
      'broken JSON': await post('{"tool":'),
      'a JSON text': await post('"tool"'),
      spaces: await post('  '),
      empty: await post(''),
      'another charset': await post(call, { 'content-type': 'application/json; charset=latin1' }),
      'another type': await post(call, { 'content-type': 'text/plain' }),
      'no tool': await post('{"args":{}}'),
      'no args object': await post('{"tool":"t","args":[]}'),
      'encoded, broken JSON': await post(gzipSync('{"tool":'), encoded),
      'encoded, limit of the other routes': await post(gzipSync(JSON.stringify({ tool: 't', args: { content: 'a'.repeat(200_000) } })), encoded),
    };
    const noTool = { status: 400, body: { error: 'tool (string) is required' } };
    expect(answers).toEqual({
      'broken JSON': { status: 400, body: BAD_REQUEST },
      'a JSON text': { status: 400, body: BAD_REQUEST },
      spaces: { status: 400, body: BAD_REQUEST },
      empty: noTool,
      'another charset': { status: 415, body: BAD_REQUEST },
      'another type': noTool,
      'no tool': noTool,
      'no args object': { status: 400, body: { error: 'args must be an object' } },
      'encoded, broken JSON': { status: 400, body: BAD_REQUEST },
      'encoded, limit of the other routes': { status: 413, body: BAD_REQUEST },
    });
  });

  it('judges every form of a JSON body', async () => {
    const call = JSON.stringify(run('git branch -D old'));
    const verdict = await post(call);
    expect(verdict).toEqual({ status: 200, body: expect.objectContaining({ decision: 'require_approval', family: 'exec' }) });
    expect((verdict.body.signals as string[])).not.toContain('guard-time-limit');
    expect(await post(gzipSync(call), { 'content-encoding': 'gzip' })).toEqual(verdict);
    expect(await post(call, { 'content-encoding': 'identity' })).toEqual(verdict);
    expect(await post(call, { 'content-type': 'application/json; charset="UTF-8"' })).toEqual(verdict);
    expect(await post(`\ufeff${call}`)).toEqual(verdict);
    // Other parameters, also one whose text looks like a charset: the general parser takes these.
    const wide = Buffer.from(call, 'utf16le');
    expect(await post(wide, { 'content-type': 'application/json; charset=utf-16le' })).toEqual(verdict);
    expect(await post(wide, { 'content-type': 'application/json; note="a; charset=utf-8"; charset=utf-16le' })).toEqual(verdict);
    expect(await post(call, { 'content-type': 'application/json; note="a; charset=utf-16le"' })).toEqual(verdict);
    expect(await post(call, {}, `${ROUTE}/`)).toEqual(verdict);
  });

  it.each([
    ['application/json', 200],
    ['application/json; charset=utf-8', 200],
    ['application/json;charset="UTF-8"', 200],
    ['Application/JSON ; Charset = utf-8', 200],
    ['application/json;', 413],
    ['application/json; note=1', 413],
    ['application/json; charset=utf-8; note=1', 413],
    ['application/json; note="; charset=utf-8"', 413],
    ['application/json; charset=utf-16le', 413],
  ])('takes the plain forms of the type, and leaves the others to the general parser: %s', async (type, status) => {
    // The limit shows which parser it was.
    const answer = await post(JSON.stringify({ tool: 'write_file', args: { path: '/w/a', content: 'a'.repeat(200_000) } }), { 'content-type': type });
    expect(answer.status).toBe(status);
  });

  it('keeps the limit of the other routes', async () => {
    const answer = await post(JSON.stringify({ content: 'a'.repeat(200_000) }), {}, '/api/v1/scan');
    expect(answer).toEqual({ status: 413, body: BAD_REQUEST });
  });

  it('reads no body without a valid token', async () => {
    // The answer comes although the body never does.
    for (const token of [null, 'not-the-token']) {
      const sent = sendPart(500_000, '{', token);
      for (let i = 0; i < 100 && sent.received() === ''; i++) await wait(20);
      expect(sent.received()).toMatch(/^HTTP\/1\.1 401 /);
    }
    expect(await post('{"tool":', { authorization: 'Bearer not-the-token' })).toEqual({
      status: 401, body: { error: 'Invalid token', code: 'AUTH_INVALID' },
    });
    const known = sendPart(500_000, '{', TOKEN);
    await wait(500);
    expect(known.received()).toBe('');
  });

  it('closes the connection when the body is not there in time', async () => {
    const started = performance.now();
    const sent = sendPart(500_000, '{"tool":"t",', TOKEN);
    await sent.closed;
    expect(sent.received()).toBe('');
    // The start of the first request can lie before its headers.
    expect(performance.now() - started).toBeGreaterThan(READ_LIMIT_MS - 2_000 - 5);
    expect((await post(JSON.stringify(PLAIN_CALL))).body.decision).toBe('allow');
  }, 20_000);

  it('goes on when a client leaves', async () => {
    const parts = Array.from({ length: 20 }, () => sendPart(3_000_000, `{"tool":"t","args":{"content":"${'a'.repeat(100_000)}`, TOKEN));
    await wait(300);
    for (const { socket } of parts) socket.destroy();
    await wait(100);
    expect((await post(JSON.stringify(PLAIN_CALL))).body.decision).toBe('allow');
    expect(api.running()).toBe(true);
  });

  describe('that is not held as a whole', () => {
    const LATE = { status: 200, signals: ['guard-time-limit'], reason: REASON };

    /** A call with a file, and `bytes` in its body. */
    function fileCall(bytes: number): SentCall {
      const made = (content: string): SentCall => ({ tool: 'write_file', args: { path: '/w/notes.md', content } });
      return made('a'.repeat(bytes - JSON.stringify(made('')).length));
    }

    it('hands on a request that is parsed as a whole', async () => {
      // Here a call is answered at once, without a worker, so only the parser decides.
      const calls: ActionGuardCall[] = [];
      const answer = { decision: 'allow', signals: ['from-the-test'], severity: 'benign', family: 'exec', action: 'x', reason: '' };
      const route = await startRoute({
        judge: (call: ActionGuardCall, reply: (given: typeof answer) => void) => { calls.push(call); reply(answer); return () => {}; },
        stop: () => {},
      } as unknown as ActionGuardWorkers);
      try {
        const sent = fileCall(PARSED_LIMIT_BYTES);
        expect(await sendCalls(route.port, [sent])).toEqual([expect.objectContaining({ ...answer, status: 200 })]);
        expect(calls).toHaveLength(1);
        expect(calls[0]!.bytes).toBe(PARSED_LIMIT_BYTES);
        // Not with toEqual: a difference would print the whole text.
        expect(JSON.stringify(calls[0]!.args) === JSON.stringify(sent.args)).toBe(true);
      } finally {
        await route.stop();
      }
    }, 30_000);

    it('judges a request by its whole body', async () => {
      const pool = new ActionGuardWorkers();
      const route = await startRoute(pool);
      try {
        await allReady(pool);
        const plain = fileCall(PARSED_LIMIT_BYTES);
        const spare = SAMPLE_PATH.length - String(plain.args.path).length;
        const calls: SentCall[] = [
          plain,
          { tool: 'write_file', args: { content: String(plain.args.content).slice(spare), path: SAMPLE_PATH } },
        ];
        for (const { tool, args } of calls) {
          expect(Buffer.byteLength(JSON.stringify({ tool, args }))).toBe(PARSED_LIMIT_BYTES);
          const { decision, signals, severity, family, action, reason } = evaluateToolCall(tool, args);
          expect(await sendCalls(route.port, [{ tool, args }])).toEqual([
            expect.objectContaining({ status: 200, decision, signals, severity, family, action, reason }),
          ]);
        }
      } finally {
        await route.stop();
      }
    }, 30_000);

    it.each([PARSED_LIMIT_BYTES + 1, 3 * PARSED_LIMIT_BYTES, 40 * PARSED_LIMIT_BYTES])('answers a request that is read in pieces (%#)', async (bytes) => {
      const before = api.log().length;
      const [answer] = await sendCalls(api.port, [fileCall(bytes)]);
      expect(answer).toEqual(expect.objectContaining({ ...LATE, decision: 'require_approval' }));
      expect(answer!.ms).toBeLessThan(LIMIT_MS);
      const line = new RegExp(`Answered without a verdict: \\d+ ms, tool "write_file", ${bytes} bytes\\n`);
      await until(() => line.test(api.log().slice(before)));
    }, 30_000);

    it('closes the connection at the read limit', async () => {
      const [answer] = await sendCalls(api.port, [fileCall(READ_LIMIT_BYTES + 1)]);
      expect(answer!.status).toBe(0);
      expect((await post(JSON.stringify(PLAIN_CALL))).body.decision).toBe('allow');
    }, 60_000);

    it('closes the connection as soon as the read limit is passed', () => {
      // A request without a network. No timer can run in between, so a pause of the machine does not count.
      let closed = 0;
      let handedOn = 0;
      const req = Object.assign(new EventEmitter(), {
        headers: { 'content-type': 'application/json' },
        is: () => 'application/json',
        socket: { destroy: () => { closed++; } },
      });
      const res = new EventEmitter();
      readActionGuardRequest(req as unknown as Request, res as unknown as Response, (() => { handedOn++; }) as NextFunction);
      try {
        const piece = Buffer.alloc(PARSED_LIMIT_BYTES, 'a');
        for (let sent = 0; sent < READ_LIMIT_BYTES; sent += piece.length) req.emit('data', piece);
        expect(closed).toBe(0);
        req.emit('data', Buffer.from('a'));
        expect(closed).toBe(1);
        // Nothing more is read, and the call goes no further.
        expect(req.listenerCount('data')).toBe(0);
        req.emit('end');
        expect(handedOn).toBe(0);
      } finally {
        // Ends the timer for reading, also when an expectation fails.
        res.emit('close');
      }
    }, 30_000);

    it('chooses the answer by the rows', async () => {
      const content = 'a'.repeat(PARSED_LIMIT_BYTES);
      const calls: SentCall[] = [
        { tool: 'terminal', args: { note: content, command: SAMPLE_COMMAND } },
        { tool: 'write_file', args: { path: SAMPLE_PATH, content } },
        { tool: 'write_file', args: { content, path: SAMPLE_PATH } },
        { tool: 'terminal', args: { note: content, command: 'a'.repeat(SELECTED_FIELDS_LIMIT + 1) } },
        { tool: 'terminal', args: { note: content, command: 'a'.repeat(SELECTED_FIELDS_LIMIT) } },
        { tool: 'write_file', args: { path: '/w/notes.md', content } },
      ];
      const answers = await sendCalls(api.port, calls);
      for (const answer of answers) expect(answer).toEqual(expect.objectContaining(LATE));
      expect(answers.map(({ decision }) => decision)).toEqual(calls.map(({ tool, args }) => (isLateBlock(tool, args) ? 'block' : 'require_approval')));
      expect(new Set(answers.map(({ decision }) => decision)).size).toBe(2);
    }, 30_000);
  });

  it('writes no text of a body to the log', async () => {
    const marker = 'made-up-marker-text';
    const content = marker.repeat(60_000);
    await post(`{"tool":"terminal","args":{"command":"echo ${marker}`);
    await post(JSON.stringify({ tool: 'terminal', args: { command: `echo ${marker}`, content } }));
    await post(JSON.stringify({ tool: `a\nb${'x'.repeat(100)}`, args: { command: marker, content } }));
    const gone = sendPart(3_000_000, `{"tool":"t","args":{"command":"${marker}`, TOKEN);
    await wait(200);
    gone.socket.destroy();
    await wait(200);
    const line = new RegExp(`Answered without a verdict: \\d+ ms, tool "abx{62}", \\d+ bytes\\n`);
    await until(() => line.test(api.log()));
    expect(api.log()).not.toContain(marker);
  });
});
