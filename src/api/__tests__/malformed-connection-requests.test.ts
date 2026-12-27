/**
 * Malformed connection requests on the event connection.
 *
 * Boots the real API server in a child process and talks to it over a plain
 * socket, so every byte is sent exactly as written.
 */

import { afterAll, afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { connect, type Socket } from 'node:net';
import { WS_MAX_CONNECTIONS, WS_MAX_PAYLOAD } from '../visualization-server.js';
import { EVENTS, startApi, type ApiServer } from './support/api-server.js';
import { UPGRADE_HEADERS } from './support/raw-http.js';

const NO_QUERY = '/ws/events';

const tooLong = Buffer.alloc(14);
tooLong.set([0x82, 0xff]);
tooLong.writeBigUInt64BE(BigInt(WS_MAX_PAYLOAD + 1), 2);

const MALFORMED: Array<[string, Buffer]> = [
  ['reserved bits', Buffer.from([0xf1, 0x80, 0, 0, 0, 0])],
  ['no mask', Buffer.from([0x81, 0x01, 0x61])],
  ['a length over the limit', tooLong],
];
const MOMENTS = ['in the same packet', 'a moment later'] as const;
const CASES = MALFORMED.flatMap(([what, data]) => MOMENTS.map((when) => [what, when, data] as const));

async function until(condition: () => boolean, ms = 5_000): Promise<boolean> {
  for (const end = Date.now() + ms; Date.now() < end; ) {
    if (condition()) return true;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return condition();
}

interface EventSocket {
  socket: Socket;
  status: () => number;
  /** The code of the close frame, once the server has sent one. */
  closeCode: () => number | undefined;
  closed: () => boolean;
}

const sockets: Socket[] = [];

function open(api: ApiServer, path: string, host = 'localhost', data: Buffer = Buffer.alloc(0)): EventSocket {
  const socket = connect(api.port, '127.0.0.1');
  sockets.push(socket);
  let received = Buffer.alloc(0);
  let closed = false;
  socket.on('data', (chunk) => (received = Buffer.concat([received, chunk])));
  socket.on('error', () => {});
  socket.on('close', () => (closed = true));
  const head = [`GET ${path} HTTP/1.1`, `Host: ${host}`, ...UPGRADE_HEADERS].join('\r\n');
  socket.write(Buffer.concat([Buffer.from(`${head}\r\n\r\n`), data]));
  return {
    socket,
    status: () => (received.includes('\r\n\r\n') ? Number(received.toString('latin1').split(' ')[1]) : 0),
    closeCode: () => {
      let at = received.indexOf('\r\n\r\n') + 4;
      while (at >= 4 && at + 4 <= received.length) {
        if (received[at] === 0x88) return received.readUInt16BE(at + 2);
        const short = received[at + 1]!;
        if (short === 126) at += 4 + received.readUInt16BE(at + 2);
        else if (short < 126) at += 2 + short;
        else return undefined;
      }
      return undefined;
    },
    closed: () => closed,
  };
}

const lines = (log: string, text: string): string[] => log.split('\n').filter((line) => line.includes(text));

/** The server answers, and it is the process that was started. */
async function expectAnswers(api: ApiServer): Promise<void> {
  const health = await api.ask({ path: '/api/health', host: 'localhost' }).catch(() => ({ status: 0 }));
  expect(health.status).toBe(200);
  expect(api.running()).toBe(true);
}

/** Sends `data` at that moment to a connection the server does not accept. */
async function sendRefused(
  api: ApiServer, path: string, code: number, when: (typeof MOMENTS)[number], data: Buffer,
): Promise<void> {
  const event = open(api, path, 'localhost', when === 'in the same packet' ? data : undefined);
  expect(await until(() => event.closeCode() !== undefined)).toBe(true);
  expect(event.closeCode()).toBe(code);
  if (when === 'a moment later') event.socket.write(data);
  expect(await until(event.closed)).toBe(true);
}

let api: ApiServer | undefined;

async function running(settings: NodeJS.ProcessEnv): Promise<ApiServer> {
  if (!api?.running()) {
    await api?.stop();
    api = await startApi(settings);
  }
  return api;
}

function closeSockets(): void {
  for (const socket of sockets.splice(0)) socket.destroy();
}

async function stopApi(): Promise<void> {
  closeSockets();
  await api?.stop();
  api = undefined;
}

describe('malformed connection requests', () => {
  let server: ApiServer;
  beforeEach(async () => {
    server = await running({});
  }, 60_000);
  afterEach(closeSockets);
  afterAll(stopApi);

  it.each(CASES)('handles malformed connection requests: %s, %s', async (_what, when, data) => {
    const before = server.log().length;
    await sendRefused(server, NO_QUERY, 4401, when, data);
    await expectAnswers(server);
    expect(lines(server.log().slice(before), '[WS]')).toEqual([]);
  });

  it.each(CASES)('handles malformed connection requests on an open connection: %s, %s', async (_what, when, data) => {
    const before = server.log().length;
    const log = (): string => server.log().slice(before);
    const other = open(server, EVENTS);
    expect(await until(() => lines(log(), 'Client connected. Total: 1').length === 1)).toBe(true);

    const event = open(server, EVENTS, 'localhost', when === 'in the same packet' ? data : undefined);
    expect(await until(() => lines(log(), 'Client connected. Total: 2').length === 1)).toBe(true);
    if (when === 'a moment later') event.socket.write(data);
    expect(await until(() => event.closeCode() !== undefined)).toBe(true);
    event.socket.end();
    expect(await until(() => lines(log(), 'Client disconnected').length > 0)).toBe(true);
    // The error line arrives on a different stream.
    expect(await until(() => lines(log(), '[WS] Error').length > 0)).toBe(true);
    await expectAnswers(server);

    expect(lines(log(), '[WS] Error')).toHaveLength(1);
    expect(lines(log(), 'Client disconnected')).toEqual(['[WS] Client disconnected. Total: 1']);
    const next = open(server, EVENTS);
    expect(await until(() => lines(log(), 'Client connected. Total: 2').length === 2)).toBe(true);
    expect(other.closed()).toBe(false);

    for (const { socket } of [other, next]) socket.destroy();
    expect(await until(() => lines(log(), 'Client disconnected. Total: 0').length === 1)).toBe(true);
  });
});

describe('malformed connection requests while other connections are open', () => {
  let server: ApiServer;
  beforeEach(async () => {
    server = await running({});
    const before = server.log().length;
    const others = Array.from({ length: WS_MAX_CONNECTIONS }, () => open(server, EVENTS));
    const full = `Client connected. Total: ${WS_MAX_CONNECTIONS}`;
    expect(await until(() => server.log().slice(before).includes(full))).toBe(true);
    // The log and the answers arrive on different streams.
    expect(await until(() => others.every((other) => other.status() === 101))).toBe(true);
    expect(others.filter((other) => other.closed())).toEqual([]);
  }, 60_000);
  afterEach(async () => {
    const before = server.log().length;
    closeSockets();
    if (server.running()) {
      expect(await until(() => server.log().slice(before).includes('Client disconnected. Total: 0'))).toBe(true);
    }
  });
  afterAll(stopApi);

  it.each(CASES)(
    'handles malformed connection requests while other connections are open: %s, %s',
    async (_what, when, data) => {
      const before = server.log().length;
      await sendRefused(server, EVENTS, 4429, when, data);
      await expectAnswers(server);
      expect(lines(server.log().slice(before), '[WS]')).toEqual([
        `[WS] Connection cap (${WS_MAX_CONNECTIONS}) reached — rejecting new client.`,
      ]);
    },
  );
});

describe('malformed connection requests on a network address', () => {
  let server: ApiServer;
  beforeEach(async () => {
    server = await running({ SHIELDCORTEX_HOST: '0.0.0.0', SHIELDCORTEX_ALLOW_NON_LOOPBACK: '1' });
  }, 60_000);
  afterEach(closeSockets);
  afterAll(stopApi);

  it.each(['', '[', 'a b', 'name:port', 'http://name/'])(
    'handles malformed connection requests: Host line %j',
    async (host) => {
      const refused = open(server, NO_QUERY, host);
      const accepted = open(server, EVENTS, host);
      expect(await until(() => refused.status() !== 0 || refused.closed())).toBe(true);
      expect(await until(() => accepted.status() !== 0 || accepted.closed())).toBe(true);
      await expectAnswers(server);
      expect(await until(() => refused.closeCode() !== undefined)).toBe(true);
      expect(refused.closeCode()).toBe(4401);
      expect(accepted.status()).toBe(101);
      expect(accepted.closed()).toBe(false);
    },
  );
});
