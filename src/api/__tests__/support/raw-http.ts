/**
 * Requests over a plain socket, so a missing, doubled or unusual `Host` line is
 * sent exactly as written. `http.request` and `fetch` both rewrite it.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { connect, createServer } from 'node:net';

export interface RawAnswer {
  status: number;
  /** Everything before the empty line, as received. */
  head: string;
  body: string;
}

export interface RawRequest {
  method?: string;
  path?: string;
  /** One `Host` line per entry; an empty array sends none. */
  host: string | string[];
  headers?: string[];
  body?: string;
  version?: '1.0' | '1.1';
}

export const UPGRADE_HEADERS = [
  'Connection: Upgrade',
  'Upgrade: websocket',
  'Sec-WebSocket-Version: 13',
  'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
];

export function send(port: number, request: RawRequest, address = '127.0.0.1'): Promise<RawAnswer> {
  const { method = 'GET', path = '/', host, headers = ['Connection: close'], body, version = '1.1' } = request;
  const lines = [
    `${method} ${path} HTTP/${version}`,
    ...[host].flat().map((value) => `Host: ${value}`),
    ...headers,
    ...(body === undefined ? [] : ['Content-Type: application/json', `Content-Length: ${Buffer.byteLength(body)}`]),
  ];
  return new Promise((resolve, reject) => {
    const socket = connect(port, address);
    let received = '';
    const finish = (): void => {
      const end = received.indexOf('\r\n\r\n');
      const head = end < 0 ? received : received.slice(0, end);
      resolve({ status: Number(head.split(' ')[1] ?? 0), head, body: end < 0 ? '' : received.slice(end + 4) });
      socket.destroy();
    };
    socket.setTimeout(10_000, () => {
      socket.destroy();
      reject(new Error(`no complete answer to ${method} ${path}: ${received.slice(0, 200)}`));
    });
    socket.setEncoding('utf8');
    socket.on('data', (chunk: string) => {
      received += chunk;
      // An accepted upgrade stays open; its answer ends with the empty line.
      if (received.startsWith('HTTP/1.1 101') && received.includes('\r\n\r\n')) finish();
    });
    socket.on('close', finish);
    socket.on('error', reject);
    socket.write(`${lines.join('\r\n')}\r\n\r\n${body ?? ''}`);
  });
}

/** A port nothing is listening on, chosen by the kernel and then released. */
export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.on('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      probe.close(() => (address && typeof address === 'object' ? resolve(address.port) : reject(new Error('no port'))));
    });
  });
}

export interface RunningServer {
  child: ChildProcess;
  /** Everything the process has written so far. */
  log: () => string;
  stop: () => Promise<void>;
}

export interface StartOptions {
  cwd: string;
  env: NodeJS.ProcessEnv;
  /** Where the server listens; 127.0.0.1 unless given. */
  address?: string;
  /** For a command that starts the server as a child of its own, like npm: `stop` ends them all. */
  group?: boolean;
}

/** Start a server process and wait until it answers any HTTP request at all. */
export async function startServer(
  port: number,
  command: string,
  args: string[],
  { cwd, env, address, group = false }: StartOptions,
): Promise<RunningServer> {
  const child = spawn(command, args, { cwd, env, detached: group, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  for (const stream of [child.stdout, child.stderr]) {
    stream.setEncoding('utf8');
    stream.on('data', (chunk: string) => (output += chunk));
  }
  const exited = new Promise<void>((resolve) => child.once('exit', () => resolve()));
  const stop = async (): Promise<void> => {
    if (group && child.pid !== undefined) {
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        /* the whole group is gone already */
      }
    }
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await exited;
    }
    child.stdout.destroy();
    child.stderr.destroy();
  };
  for (let attempt = 0; attempt < 150; attempt++) {
    if (child.exitCode !== null) break;
    try {
      if ((await send(port, { host: 'localhost' }, address)).status > 0) return { child, log: () => output, stop };
    } catch {
      /* not listening yet */
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  await stop();
  throw new Error(`the server on port ${port} never answered:\n${output.slice(-2000)}`);
}
