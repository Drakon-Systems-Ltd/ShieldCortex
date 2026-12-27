/**
 * The API server answers only under the allowed host names.
 *
 * Boots the real server in a child process with its own HOME on a free port.
 */

import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  freePort,
  send,
  startServer,
  UPGRADE_HEADERS,
  type RawAnswer,
  type RawRequest,
  type RunningServer,
} from './support/raw-http.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(HERE, '..', '..', '..');
const BOOT_SCRIPT = join(HERE, 'support', 'boot-auth-server.ts');
const TSX_LOADER = pathToFileURL(join(REPO_ROOT, 'node_modules', 'tsx', 'dist', 'loader.mjs')).href;

const TOKEN = 'host-name-test-value-0123456789abcdef';
const AUTHED = ['Connection: close', `Authorization: Bearer ${TOKEN}`];
const EVENTS = `/ws/events?token=${TOKEN}`;
const PAGE_ORIGIN = 'Origin: http://localhost:3030';

interface ApiServer {
  ask: (request: RawRequest) => Promise<RawAnswer>;
  log: () => string;
  stop: () => Promise<void>;
}

async function startApi(settings: NodeJS.ProcessEnv, address?: string): Promise<ApiServer> {
  const port = await freePort();
  const home = mkdtempSync(join(tmpdir(), 'sc-host-names-'));
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    SHIELDCORTEX_CONFIG_DIR: join(home, 'config'),
    SHIELDCORTEX_AUDIT_DIR: join(home, 'audit'),
    SHIELDCORTEX_SKIP_EMBEDDINGS: '1',
    SHIELDCORTEX_API_TOKEN: TOKEN,
    PORT: String(port),
    NODE_OPTIONS: '',
  };
  for (const name of ['SHIELDCORTEX_ALLOWED_HOSTS', 'SHIELDCORTEX_HOST', 'SHIELDCORTEX_ALLOW_NON_LOOPBACK', 'CORTEX_CORS_ORIGINS']) {
    delete env[name];
  }
  let server: RunningServer;
  try {
    server = await startServer(port, process.execPath, ['--import', TSX_LOADER, BOOT_SCRIPT, join(home, 'test.db')], {
      cwd: REPO_ROOT,
      env: { ...env, ...settings },
      address,
    });
  } catch (error) {
    rmSync(home, { recursive: true, force: true });
    throw error;
  }
  return {
    ask: (request) => send(port, request, address),
    log: server.log,
    stop: async () => {
      await server.stop();
      rmSync(home, { recursive: true, force: true });
    },
  };
}

function expectRefused(answer: RawAnswer, name: string, method = 'GET'): void {
  expect(answer.status).toBe(403);
  expect(answer.head).toMatch(/^connection: close$/im);
  expect(answer.head).toMatch(/^content-type: application\/json/im);
  expect(answer.head).not.toMatch(/^access-control-/im);
  expect(answer.head + answer.body).not.toContain(name);
  if (method === 'HEAD') {
    expect(answer.body).toBe('');
  } else {
    expect(JSON.parse(answer.body)).toEqual({
      code: 'HOST_NOT_ALLOWED',
      error: 'This host name is not allowed. To allow it, add it to SHIELDCORTEX_ALLOWED_HOSTS and restart.',
    });
  }
}

describe('API server on a local address', () => {
  let api: ApiServer;
  beforeAll(async () => {
    api = await startApi({});
  }, 60_000);
  afterAll(() => api?.stop());

  const requests: Array<[string, Omit<RawRequest, 'host'>]> = [
    ['GET on a listed path', { path: '/api/auth/session-token' }],
    ['the health endpoint', { path: '/api/health' }],
    ['GET on another path', { path: '/api/memories', headers: AUTHED }],
    ['POST with a body', { method: 'POST', path: '/api/memories', headers: AUTHED, body: '{"title":"made up","content":"made up"}' }],
    ['a body that is not JSON', { method: 'POST', path: '/api/memories', headers: AUTHED, body: '{' }],
    ['OPTIONS', { method: 'OPTIONS', path: '/api/memories', headers: ['Connection: close', PAGE_ORIGIN, 'Access-Control-Request-Method: GET'] }],
    ['HEAD', { method: 'HEAD', path: '/api/memories', headers: AUTHED }],
    ['an upper-case path', { path: '/API/MEMORIES', headers: AUTHED }],
    ['an unknown path', { path: '/no-such-path' }],
    ['a request with an allowed origin', { path: '/api/health', headers: ['Connection: close', PAGE_ORIGIN] }],
    ['a request with another origin', { path: '/api/health', headers: ['Connection: close', 'Origin: http://other.example'] }],
    ['the event connection', { path: EVENTS, headers: UPGRADE_HEADERS }],
    ['an upgrade without a query', { path: '/ws/events', headers: UPGRADE_HEADERS }],
    ['an upgrade on an unknown path', { path: '/no-such-path', headers: UPGRADE_HEADERS }],
  ];

  it.each(requests)('refuses another host name: %s', async (_what, request) => {
    expectRefused(await api.ask({ ...request, host: 'other.example:3001' }), 'other.example', request.method);
  });

  it.each(['localhost.', 'localhost.example', '127.0.0.1.example', '127.1', '2130706433', '127.0.0.2', '[::ffff:127.0.0.1]', ''])(
    'refuses the host name %j',
    async (host) => {
      expect((await api.ask({ path: '/api/health', host })).status).toBe(403);
      expect((await api.ask({ path: EVENTS, host, headers: UPGRADE_HEADERS })).status).toBe(403);
    },
  );

  it('refuses two Host lines, and an upgrade without one', async () => {
    const host = ['localhost', 'other.example'];
    expect((await api.ask({ path: '/api/health', host })).status).toBe(403);
    expect((await api.ask({ path: EVENTS, host, headers: UPGRADE_HEADERS })).status).toBe(403);
    expect((await api.ask({ path: EVENTS, host: [], headers: UPGRADE_HEADERS })).status).toBe(403);
  });

  it('a refused write changes nothing', async () => {
    const body = '{"title":"refused entry","content":"a made-up sentence"}';
    await api.ask({ method: 'POST', path: '/api/memories', headers: AUTHED, body, host: 'other.example' });
    const list = await api.ask({ path: '/api/memories', headers: AUTHED, host: 'localhost' });
    expect(list.status).toBe(200);
    expect(list.body).not.toContain('refused entry');
  });

  it.each(['localhost', 'LOCALHOST:3001', '127.0.0.1:3001', '[::1]:3001'])('answers as before under %s', async (host) => {
    const session = await api.ask({ path: '/api/auth/session-token', host });
    expect(session.status).toBe(200);
    expect(session.body).toContain(TOKEN);
    expect((await api.ask({ path: '/api/memories', host })).status).toBe(401);
    expect((await api.ask({ path: '/api/memories', headers: AUTHED, host })).status).toBe(200);
    const preflight = await api.ask({
      method: 'OPTIONS', path: '/api/memories', host,
      headers: ['Connection: close', PAGE_ORIGIN, 'Access-Control-Request-Method: GET'],
    });
    expect(preflight.status).toBe(204);
    expect(preflight.head).toMatch(/^access-control-allow-origin: http:\/\/localhost:3030$/im);
    expect((await api.ask({ path: EVENTS, headers: UPGRADE_HEADERS, host })).status).toBe(101);
  });
});

describe('API server with extra host names', () => {
  it('answers under the extra name as under localhost', async () => {
    const api = await startApi({ SHIELDCORTEX_ALLOWED_HOSTS: 'dash.example' });
    try {
      const host = 'dash.example';
      expect((await api.ask({ path: '/api/health', host })).status).toBe(200);
      expect((await api.ask({ path: '/api/memories', host })).status).toBe(401);
      expect((await api.ask({ path: '/api/memories', headers: AUTHED, host })).status).toBe(200);
      expect((await api.ask({ path: EVENTS, headers: UPGRADE_HEADERS, host })).status).toBe(101);
      expectRefused(await api.ask({ path: '/api/health', host: 'other.example' }), 'other.example');
    } finally {
      await api.stop();
    }
  }, 60_000);

  it('ignores a list with an unusable entry and says so once, without the entry', async () => {
    const api = await startApi({ SHIELDCORTEX_ALLOWED_HOSTS: 'dash.example,http://box.example' });
    try {
      expectRefused(await api.ask({ path: '/api/health', host: 'dash.example' }), 'dash.example');
      expect((await api.ask({ path: '/api/health', host: 'localhost' })).status).toBe(200);
      const lines = api.log().split('\n').filter((line) => line.includes('SHIELDCORTEX_ALLOWED_HOSTS'));
      expect(lines).toHaveLength(1);
      expect(api.log()).not.toContain('.example');
    } finally {
      await api.stop();
    }
  }, 60_000);
});

// Only Linux has every 127.x.x.x address without extra setup.
const linux = process.platform === 'linux';
(linux ? describe : describe.skip)(`API server on 127.0.0.2${linux ? '' : ' [SKIPPED: only on Linux]'}`, () => {
  it('does not answer under 127.0.0.2, only under the local names', async () => {
    const api = await startApi({ SHIELDCORTEX_HOST: '127.0.0.2' }, '127.0.0.2');
    try {
      expectRefused(await api.ask({ path: '/api/health', host: '127.0.0.2' }), '127.0.0.2');
      expect((await api.ask({ path: '/api/health', host: 'localhost' })).status).toBe(200);
      expect((await api.ask({ path: '/api/health', host: '127.0.0.1' })).status).toBe(200);
    } finally {
      await api.stop();
    }
  }, 60_000);
});

describe('the address the API server listens on decides', () => {
  it('answers another host name as before on a network address', async () => {
    const api = await startApi({ SHIELDCORTEX_HOST: '0.0.0.0', SHIELDCORTEX_ALLOW_NON_LOOPBACK: '1' });
    try {
      const host = 'other.example';
      expect((await api.ask({ path: '/api/health', host })).status).toBe(200);
      expect((await api.ask({ path: '/api/memories', host })).status).toBe(401);
      expect((await api.ask({ path: '/api/memories', headers: AUTHED, host })).status).toBe(200);
      expect((await api.ask({ path: EVENTS, headers: UPGRADE_HEADERS, host })).status).toBe(101);
    } finally {
      await api.stop();
    }
  }, 60_000);

  // `127.1` is another spelling of 127.0.0.1: the setting does not look like a
  // local address, the address the server ends up on is one.
  it('checks the host name on a local address, however the setting spells it', async () => {
    const api = await startApi({ SHIELDCORTEX_HOST: '127.1', SHIELDCORTEX_ALLOW_NON_LOOPBACK: '1' });
    try {
      expectRefused(await api.ask({ path: '/api/health', host: 'other.example' }), 'other.example');
      expect((await api.ask({ path: '/api/health', host: 'localhost' })).status).toBe(200);
    } finally {
      await api.stop();
    }
  }, 60_000);
});
