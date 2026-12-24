import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import { createServer } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

/**
 * POST /api/skills/scan-all on the real server: a file that could not be read
 * says so in its row and is not counted as scanned.
 */

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, '..', '..', '..');
const TSX_LOADER = pathToFileURL(path.join(ROOT, 'node_modules', 'tsx', 'dist', 'loader.mjs')).href;
const TOKEN = 'scan-all-count-token';
/** Permission bits do not bind root, and Windows has no equivalent. */
const PERMISSIONS_BIND = process.platform !== 'win32' && process.getuid?.() !== 0;

const freePort = (): Promise<number> => new Promise((resolve, reject) => {
  const probe = createServer();
  probe.on('error', reject);
  probe.listen(0, '127.0.0.1', () => {
    const { port } = probe.address() as { port: number };
    probe.close(() => resolve(port));
  });
});

let home: string;
let port: number;
let server: ChildProcess | undefined;
let log = '';

beforeAll(async () => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-scan-all-'));
  port = await freePort();
  server = spawn(process.execPath, ['--import', TSX_LOADER, path.join(HERE, 'support', 'boot-auth-server.ts'), path.join(home, 'test.db')], {
    cwd: ROOT,
    env: {
      PATH: process.env.PATH ?? '', HOME: home, USERPROFILE: home, TMPDIR: os.tmpdir(),
      SHIELDCORTEX_CONFIG_DIR: path.join(home, 'config'), SHIELDCORTEX_AUDIT_DIR: path.join(home, 'audit'),
      SHIELDCORTEX_SKIP_EMBEDDINGS: '1', SHIELDCORTEX_HOST: '127.0.0.1', SHIELDCORTEX_API_TOKEN: TOKEN, PORT: String(port),
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  server.stderr!.on('data', (chunk) => { log += String(chunk); });
  for (const end = Date.now() + 60_000; ;) {
    if (await fetch(`http://127.0.0.1:${port}/api/health`).then(() => true, () => false)) break;
    if (Date.now() > end || server.exitCode !== null) throw new Error(`the server did not start: ${log.slice(-2_000)}`);
    await new Promise((r) => setTimeout(r, 200));
  }
}, 70_000);

afterAll(async () => {
  if (server && server.exitCode === null) {
    const gone = new Promise((r) => server!.once('exit', r));
    server.kill('SIGKILL');
    await gone;
  }
  fs.rmSync(home, { recursive: true, force: true });
});

(PERMISSIONS_BIND ? describe : describe.skip)('scan-all', () => {
  it('leaves a file it could not read out of the count, and marks its row', async () => {
    const dir = path.join(home, 'skills');
    for (const name of ['good', 'closed']) {
      fs.mkdirSync(path.join(dir, name), { recursive: true });
      fs.writeFileSync(path.join(dir, name, 'SKILL.md'), `---\nname: ${name}\ndescription: Formats tables.\n---\n\nFormats tables.\n`);
    }
    fs.chmodSync(path.join(dir, 'closed', 'SKILL.md'), 0);
    const res = await fetch(`http://127.0.0.1:${port}/api/skills/scan-all`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` },
      body: JSON.stringify({ dir }),
    });
    expect(res.status).toBe(200);
    const body = await res.json() as { totalScanned: number; threatCount: number; files: Array<{ path: string; notScanned?: string }> };
    expect(body.files.map((f) => [path.basename(path.dirname(f.path)), f.notScanned]).sort()).toEqual([['closed', 'failed'], ['good', undefined]]);
    expect(body.totalScanned).toBe(1);
    expect(body.threatCount).toBe(1);
  }, 30_000);
});
