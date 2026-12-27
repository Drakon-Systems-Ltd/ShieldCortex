/**
 * Which host names are allowed, and the check in front of a plain HTTP server.
 *
 * The last part starts a child process with the compiled check loaded the way
 * the dashboard page server loads it. It uses dist/, which `npm test` builds.
 */

import { afterEach, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { isHostAllowed, parseHostHeader, readAllowedHosts } from '../host-check.js';
import { pageServerCommand } from '../page-server-command.js';
import { freePort, send, startServer, UPGRADE_HEADERS, type RunningServer } from './support/raw-http.js';

const LOCAL = readAllowedHosts(undefined).names;
const allowed = (host: string, names = LOCAL): boolean => isHostAllowed(['Accept', '*/*', 'Host', host], names);

describe('host names', () => {
  it.each([
    'localhost', 'localhost:3001', 'localhost:1', 'localhost:65535', 'LOCALHOST', 'LocalHost:3030',
    '127.0.0.1', '127.0.0.1:3001', '[::1]', '[::1]:3030',
  ])('allows %s', (host) => {
    expect(allowed(host)).toBe(true);
  });

  it.each([
    'other.example', 'other.example:3001', 'localhost.', 'localhost.:3001', 'localhost.example',
    '127.0.0.1.example', '127.0.0.1.', 'my-localhost', 'example.localhost', '127.1', '2130706433', '0x7f000001',
    '0177.0.0.1', '127.0.0.2', '0.0.0.0', '[0:0:0:0:0:0:0:1]', '[::ffff:127.0.0.1]', '[::]', '[::1', '::1]', '::1',
    '::1:3001', 'user@localhost', 'user:word@localhost', 'localhost@other.example', 'http://localhost',
    'localhost/', 'localhost/path', 'localhost?x', 'localhost#x', '', ' ', '\t', ' localhost', 'localhost ',
    'local host', 'localhost,other.example', 'localhost:', 'localhost:x', 'localhost:-1', 'localhost:123456',
    'localhost:3001:3001', 'localhost: 3001', ':3001', '*', 'localhost\u0000', 'localhos\u0165', '%6cocalhost',
  ])('refuses %j', (host) => {
    expect(allowed(host)).toBe(false);
  });

  it('refuses a request without a Host line', () => {
    expect(isHostAllowed(['Accept', '*/*'], LOCAL)).toBe(false);
    expect(isHostAllowed([], LOCAL)).toBe(false);
  });

  it.each([
    [['Host', 'localhost', 'Host', 'other.example']],
    [['Host', 'other.example', 'Host', 'localhost']],
    [['Host', 'localhost', 'host', 'localhost']],
    [['HOST', '', 'Host', 'localhost']],
  ])('refuses more than one Host line: %j', (rawHeaders) => {
    expect(isHostAllowed(rawHeaders, LOCAL)).toBe(false);
  });

  it('does not take a header value for a header name', () => {
    expect(isHostAllowed(['X-Name', 'Host', 'Host', 'localhost'], LOCAL)).toBe(true);
    expect(isHostAllowed(['X-Name', 'Host', 'localhost', 'x'], LOCAL)).toBe(false);
  });

  it('reads the name without changing its spelling, except upper case', () => {
    expect(parseHostHeader('Dash.Example:80')).toBe('dash.example');
    expect(parseHostHeader('127.1')).toBe('127.1');
    expect(parseHostHeader('2130706433')).toBe('2130706433');
  });
});

describe('the list of extra host names', () => {
  it('is empty when the setting is missing or blank', () => {
    for (const setting of [undefined, '', '  ']) {
      const { names, valid } = readAllowedHosts(setting);
      expect({ setting, valid, names: [...names] }).toEqual({
        setting,
        valid: true,
        names: ['localhost', '127.0.0.1', '[::1]'],
      });
    }
  });

  it('adds one name', () => {
    const { names, valid } = readAllowedHosts('Dash.Example');
    expect(valid).toBe(true);
    expect(allowed('dash.example', names)).toBe(true);
    expect(allowed('DASH.example:443', names)).toBe(true);
    expect(allowed('localhost', names)).toBe(true);
    for (const host of ['a.dash.example', 'dash.example.', 'dash.example.other', 'xdash.example', 'example']) {
      expect({ host, allowed: allowed(host, names) }).toEqual({ host, allowed: false });
    }
  });

  it('adds several names', () => {
    const { names, valid } = readAllowedHosts('dash.example, my_box ,192.168.1.5');
    expect(valid).toBe(true);
    for (const host of ['dash.example', 'my_box:3030', '192.168.1.5']) {
      expect({ host, allowed: allowed(host, names) }).toEqual({ host, allowed: true });
    }
  });

  it.each([
    '*', '*.example', 'other.example:3030', 'http://other.example', 'other.example/path', 'other example',
    'other.example.', '.example', '-x.example', 'user@other.example', '::1', '[fe80::1]', 'a,', ',', 'a,,b', 'a;b',
  ])('is empty when an entry is not a plain host name: %j', (entry) => {
    const { names, valid } = readAllowedHosts(`dash.example,${entry}`);
    expect({ valid, names: [...names] }).toEqual({ valid: false, names: ['localhost', '127.0.0.1', '[::1]'] });
  });
});

describe('the check loaded into a server process', () => {
  // The dashboard page server is started with these same first two arguments.
  const [flag, checkUrl] = pageServerCommand('/unused', '/unused').args as [string, string];
  const PLAIN_SERVER = `
    const server = require('http').createServer((req, res) => res.end('page'));
    server.on('upgrade', (req, socket) => socket.end('HTTP/1.1 101 Switching Protocols\\r\\n\\r\\n'));
    server.listen(Number(process.env.PORT), process.env.LISTEN_ON);
  `;
  let running: RunningServer | undefined;

  afterEach(async () => {
    await running?.stop();
    running = undefined;
  });

  async function start(listenOn: string, setting?: string): Promise<number> {
    const port = await freePort();
    const env: NodeJS.ProcessEnv = { ...process.env, NODE_OPTIONS: '', PORT: String(port), LISTEN_ON: listenOn };
    delete env.SHIELDCORTEX_ALLOWED_HOSTS;
    if (setting !== undefined) env.SHIELDCORTEX_ALLOWED_HOSTS = setting;
    running = await startServer(port, process.execPath, [flag, checkUrl, '-e', PLAIN_SERVER], { cwd: '/', env });
    return port;
  }

  it('is a file URL to a compiled file', () => {
    expect(flag).toBe('--import');
    expect(checkUrl).toMatch(/^file:\/\/\/.*\/dist\/api\/page-server-host-check\.js$/);
    expect(existsSync(fileURLToPath(checkUrl))).toBe(true);
  });

  it('answers requests and upgrades under a local name only', async () => {
    const port = await start('127.0.0.1');
    for (const host of ['localhost', `127.0.0.1:${port}`, '[::1]']) {
      expect({ host, ...(await send(port, { host })) }).toMatchObject({ host, status: 200, body: expect.stringContaining('page') });
      expect((await send(port, { host, headers: UPGRADE_HEADERS })).status).toBe(101);
    }
    for (const headers of [['Connection: close'], UPGRADE_HEADERS]) {
      const answer = await send(port, { host: 'other.example', headers });
      expect(answer.status).toBe(403);
      expect(answer.head).toMatch(/^connection: close$/im);
      expect(answer.head).toMatch(/^content-type: text\/plain/im);
      expect(answer.body).toBe(
        'This host name is not allowed. To allow it, add it to SHIELDCORTEX_ALLOWED_HOSTS and restart.',
      );
    }
  });

  it('refuses a request that waits for "100 Continue"', async () => {
    const port = await start('127.0.0.1');
    const answer = await send(port, { host: 'other.example', headers: ['Connection: close', 'Expect: 100-continue'] });
    // Node sends the interim answer itself; the final one follows it.
    expect(answer.status).toBe(100);
    expect(answer.body).toMatch(/^HTTP\/1\.1 403 Forbidden/);
  });

  it('refuses a doubled, an empty and a missing Host line', async () => {
    const port = await start('127.0.0.1');
    expect((await send(port, { host: ['localhost', 'other.example'] })).status).toBe(403);
    expect((await send(port, { host: '' })).status).toBe(403);
    expect((await send(port, { host: [], version: '1.0' })).status).toBe(403);
    // Without a Host line, HTTP/1.1 is already answered by Node itself.
    expect((await send(port, { host: [] })).status).toBe(400);
  });

  it('checks every request of a connection that stays open', async () => {
    const port = await start('127.0.0.1');
    const second = '\r\n\r\nGET / HTTP/1.1\r\nHost: other.example\r\nConnection: close';
    const answer = await send(port, { host: 'localhost', headers: [`Connection: keep-alive${second}`] });
    expect(answer.status).toBe(200);
    expect(answer.body).toContain('HTTP/1.1 403 Forbidden');
  });

  it('answers under an extra name', async () => {
    const port = await start('127.0.0.1', 'dash.example');
    expect((await send(port, { host: 'dash.example' })).status).toBe(200);
    expect((await send(port, { host: 'other.example' })).status).toBe(403);
  });

  it('ignores a list with an unusable entry and says so once, without the entry', async () => {
    const port = await start('127.0.0.1', 'dash.example,*.other.example');
    expect((await send(port, { host: 'dash.example' })).status).toBe(403);
    const lines = running!.log().split('\n').filter((line) => line.includes('SHIELDCORTEX_ALLOWED_HOSTS'));
    expect(lines).toHaveLength(1);
    expect(running!.log()).not.toContain('.example');
  });

  it('leaves a server on a network address alone', async () => {
    const port = await start('0.0.0.0');
    expect((await send(port, { host: 'other.example' })).status).toBe(200);
    expect((await send(port, { host: 'other.example', headers: UPGRADE_HEADERS })).status).toBe(101);
  });

  it('does not start the server when it cannot be loaded', () => {
    const missing = checkUrl.replace('page-server-host-check', 'no-such-file');
    const result = spawnSync(process.execPath, [flag, missing, '-e', 'console.log("started")'], {
      encoding: 'utf8',
      env: { ...process.env, NODE_OPTIONS: '' },
    });
    expect(result.status).not.toBe(0);
    expect(result.stdout).toBe('');
  });
});
