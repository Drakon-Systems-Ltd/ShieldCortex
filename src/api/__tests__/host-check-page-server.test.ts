/**
 * The dashboard page server answers only under the allowed host names.
 *
 * Starts the real page server with the command `startDashboard()` uses, and with
 * `npm run start` in dashboard/, on a free port. This needs the dashboard build.
 * Without it these cases are skipped and the suite says so; host-check.test.ts
 * covers the same check in front of a plain HTTP server. With
 * SHIELDCORTEX_TEST_REQUIRE_DASHBOARD_BUILD=1 a missing build fails the suite.
 */

import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pageServerCommand, type PageServerCommand } from '../page-server-command.js';
import {
  freePort,
  send,
  startServer,
  UPGRADE_HEADERS,
  type RawAnswer,
  type RawRequest,
  type RunningServer,
} from './support/raw-http.js';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const DASHBOARD = join(REPO_ROOT, 'dashboard');
const STANDALONE = join(DASHBOARD, '.next', 'standalone', 'dashboard');

const built = existsSync(join(STANDALONE, 'server.js')) && existsSync(join(STANDALONE, '.next', 'static', 'chunks'));
const sourceBuilt = existsSync(join(DASHBOARD, '.next', 'BUILD_ID')) && existsSync(join(DASHBOARD, 'node_modules', 'next'));
const MISSING = ' [SKIPPED: the dashboard build is missing, run "npm run build:dashboard"]';
const buildRequired = process.env.SHIELDCORTEX_TEST_REQUIRE_DASHBOARD_BUILD === '1';
const describeBuilt = built ? describe : describe.skip;
const describeSourceBuilt = sourceBuilt ? describe : describe.skip;

const REFUSAL = 'This host name is not allowed. To allow it, add it to SHIELDCORTEX_ALLOWED_HOSTS and restart.';

interface PageServer {
  port: number;
  ask: (request: RawRequest) => Promise<RawAnswer>;
  stop: () => Promise<void>;
}

/** `npm run start` in dashboard/, on a free port: the last `-p` counts. */
function npmStart(port: string): PageServerCommand {
  return { command: 'npm', args: ['run', 'start', '--', '-p', port], cwd: DASHBOARD, env: { ...process.env } };
}

/** On Linux a server on all addresses also accepts a connection to 127.0.0.2. */
function acceptsOnOtherAddress(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect(port, '127.0.0.2');
    socket.setTimeout(3_000, () => socket.destroy());
    socket.on('connect', () => { resolve(true); socket.destroy(); });
    socket.on('error', () => resolve(false));
    socket.on('close', () => resolve(false));
  });
}

function startPages(standaloneDir: string | null, settings: NodeJS.ProcessEnv = {}): Promise<PageServer> {
  return startWith((port) => pageServerCommand(standaloneDir, DASHBOARD, port), settings);
}

async function startWith(
  start: (port: string) => PageServerCommand,
  settings: NodeJS.ProcessEnv = {},
): Promise<PageServer> {
  const port = await freePort();
  const home = mkdtempSync(join(tmpdir(), 'sc-host-names-'));
  const { command, args, cwd, env } = start(String(port));
  const childEnv: NodeJS.ProcessEnv = { ...env, HOME: home, NEXT_TELEMETRY_DISABLED: '1', NODE_OPTIONS: '' };
  // Jest sets NODE_ENV=test; a user's shell does not.
  for (const name of ['NODE_ENV', 'SHIELDCORTEX_ALLOWED_HOSTS', 'SHIELDCORTEX_HOST']) delete childEnv[name];
  let server: RunningServer;
  try {
    server = await startServer(port, command, args, {
      cwd,
      env: { ...childEnv, ...settings },
      group: command === 'npm',
    });
  } catch (error) {
    rmSync(home, { recursive: true, force: true });
    throw error;
  }
  return {
    port,
    ask: (request) => send(port, request),
    stop: async () => {
      await server.stop();
      rmSync(home, { recursive: true, force: true });
    },
  };
}

function scriptFile(): string {
  const name = readdirSync(join(STANDALONE, '.next', 'static', 'chunks')).find((file) => file.endsWith('.js'));
  if (!name) throw new Error('the dashboard build has no script file');
  return `/_next/static/chunks/${name}`;
}

function expectRefused(answer: RawAnswer, name: string, method = 'GET'): void {
  expect(answer.status).toBe(403);
  expect(answer.head).toMatch(/^connection: close$/im);
  expect(answer.head).toMatch(/^content-type: text\/plain/im);
  expect(answer.head).not.toMatch(/^(access-control-|location:)/im);
  expect(answer.head + answer.body).not.toContain(name);
  expect(answer.body).toBe(method === 'HEAD' ? '' : REFUSAL);
}

if (buildRequired) {
  it('finds the dashboard build', () => {
    expect({ built, sourceBuilt }).toEqual({ built: true, sourceBuilt: true });
  });
}

describeBuilt(`dashboard page server${built ? '' : MISSING}`, () => {
  let pages: PageServer;
  beforeAll(async () => {
    pages = await startPages(STANDALONE);
  }, 60_000);
  afterAll(() => pages?.stop());

  const requests: Array<[string, () => Omit<RawRequest, 'host'>]> = [
    ['a page', () => ({ path: '/overview' })],
    ['a redirect', () => ({ path: '/' })],
    ['a static file', () => ({ path: scriptFile() })],
    ['the image route', () => ({ path: '/_next/image?url=%2Ficon.svg&w=64&q=75' })],
    ['a page that does not exist', () => ({ path: '/no-such-page' })],
    ['HEAD', () => ({ method: 'HEAD', path: '/overview' })],
    ['an upgrade', () => ({ path: '/_next/webpack-hmr', headers: UPGRADE_HEADERS })],
  ];

  it.each(requests)('refuses another host name: %s', async (_what, request) => {
    const { method } = request();
    expectRefused(await pages.ask({ ...request(), host: 'other.example:3030' }), 'other.example', method);
  });

  it.each(['localhost.', 'localhost.example', '127.0.0.1.example', '127.1', '2130706433', '127.0.0.2', ''])(
    'refuses the host name %j',
    async (host) => {
      expect((await pages.ask({ path: '/overview', host })).status).toBe(403);
    },
  );

  it('refuses two Host lines', async () => {
    expect((await pages.ask({ path: '/overview', host: ['localhost', 'other.example'] })).status).toBe(403);
  });

  it.each(['localhost', '127.0.0.1', '[::1]'])('loads under %s', async (name) => {
    const host = `${name}:${pages.port}`;
    const redirect = await pages.ask({ path: '/', host });
    expect(redirect.status).toBe(307);
    expect(redirect.head).toMatch(/^location: \/overview$/im);
    const page = await pages.ask({ path: '/overview', host });
    expect(page.status).toBe(200);
    expect(page.body).toContain('<html');
    expect((await pages.ask({ path: scriptFile(), host })).status).toBe(200);
    expect((await pages.ask({ path: '/no-such-page', host })).status).toBe(404);
    expect((await pages.ask({ method: 'HEAD', path: '/overview', host })).status).toBe(200);
  });

  it('answers under an extra name', async () => {
    const extra = await startPages(STANDALONE, { SHIELDCORTEX_ALLOWED_HOSTS: 'dash.example' });
    try {
      expect((await extra.ask({ path: '/overview', host: 'dash.example' })).status).toBe(200);
      expectRefused(await extra.ask({ path: '/overview', host: 'other.example' }), 'other.example');
    } finally {
      await extra.stop();
    }
  }, 60_000);
});

describeSourceBuilt(`dashboard page server from a source checkout${sourceBuilt ? '' : MISSING}`, () => {
  it('starts with the check loaded', async () => {
    const { args } = pageServerCommand(null, DASHBOARD);
    expect(args[0]).toBe('--import');
    expect(args[1]).toBe(pageServerCommand(STANDALONE, DASHBOARD).args[1]);
    const pages = await startPages(null);
    try {
      expect((await pages.ask({ path: '/overview', host: 'localhost' })).status).toBe(200);
    } finally {
      await pages.stop();
    }
  }, 60_000);

  it('listens on 127.0.0.1 only, whatever SHIELDCORTEX_HOST says', async () => {
    const pages = await startPages(null, { SHIELDCORTEX_HOST: '0.0.0.0' });
    try {
      expect((await pages.ask({ path: '/overview', host: 'localhost' })).status).toBe(200);
      expectRefused(await pages.ask({ path: '/overview', host: 'other.example' }), 'other.example');
      expect(await acceptsOnOtherAddress(pages.port)).toBe(false);
    } finally {
      await pages.stop();
    }
  }, 60_000);
});

describeSourceBuilt(`npm run start in dashboard/${sourceBuilt ? '' : MISSING}`, () => {
  let pages: PageServer;
  beforeAll(async () => {
    pages = await startWith(npmStart);
  }, 60_000);
  afterAll(() => pages?.stop());

  it('refuses another host name', async () => {
    expectRefused(await pages.ask({ path: '/overview', host: 'other.example:3030' }), 'other.example');
  });

  it('answers under localhost', async () => {
    expect((await pages.ask({ path: '/overview', host: 'localhost:3030' })).status).toBe(200);
  });

  it('listens on 127.0.0.1 only', async () => {
    expect(await acceptsOnOtherAddress(pages.port)).toBe(false);
  });
});

describe('the start command of a source checkout', () => {
  it('names the address 127.0.0.1', () => {
    const { args } = pageServerCommand(null, DASHBOARD);
    expect(args.slice(args.indexOf('start'))).toEqual(['start', '-H', '127.0.0.1', '-p', '3030']);
  });
});
