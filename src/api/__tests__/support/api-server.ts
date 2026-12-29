/** The real API server in a child process, with its own HOME, on a free port. */
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { freePort, send, startServer, type RawAnswer, type RawRequest, type RunningServer } from './raw-http.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(HERE, '..', '..', '..', '..');
const BOOT_SCRIPT = join(HERE, 'boot-auth-server.ts');
const TSX_LOADER = pathToFileURL(join(REPO_ROOT, 'node_modules', 'tsx', 'dist', 'loader.mjs')).href;

export const TOKEN = 'host-name-test-value-0123456789abcdef';
export const AUTHED = ['Connection: close', `Authorization: Bearer ${TOKEN}`];
export const EVENTS = `/ws/events?token=${TOKEN}`;

export interface ApiServer {
  port: number;
  ask: (request: RawRequest) => Promise<RawAnswer>;
  log: () => string;
  /** The process that was started is still there. */
  running: () => boolean;
  stop: () => Promise<void>;
}

export async function startApi(settings: NodeJS.ProcessEnv, address?: string): Promise<ApiServer> {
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
    port,
    ask: (request) => send(port, request, address),
    log: server.log,
    running: () => server.child.exitCode === null && server.child.signalCode === null,
    stop: async () => {
      await server.stop();
      rmSync(home, { recursive: true, force: true });
    },
  };
}
