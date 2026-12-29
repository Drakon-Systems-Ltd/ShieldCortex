/**
 * The bulk sync route on the REAL API server: a child process on a free
 * loopback port with its own home, config and database, and a receiver on
 * loopback in place of Cloud. The child may not open a socket off loopback.
 */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { spawn, type ChildProcess } from 'node:child_process';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request as httpRequest, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { setCloudConfig, setCloudSyncControls, clearCloudConfigCache } from '../../cloud/config.js';
import { closeDatabase, getDatabase, initDatabase } from '../../database/init.js';
import { approveQuarantineItem, rejectQuarantineItem } from '../../defence/quarantine/review.js';
import { expireQuarantineItems } from '../../defence/quarantine/auto-expire.js';
import {
  FLAG_LINE,
  GITHUB,
  GOOGLE,
  LINE,
  MemoryHome,
  POSITIONS,
  asEarlierRow,
  deleteAuditEntry,
  fileWith,
  keyPartIn,
  rewrittenByEarlierVersion,
  settled,
  type Row,
} from '../../cloud/__tests__/memory-file-row-fixture.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(HERE, '..', '..', '..');
const TSX_LOADER = pathToFileURL(join(REPO_ROOT, 'node_modules', 'tsx', 'dist', 'loader.mjs')).href;
const LOOPBACK_ONLY = pathToFileURL(join(HERE, 'support', 'loopback-only.mjs')).href;
const TOKEN = 'memory-row-test-token';
const AUTH = { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' };

const savedConfigDir = process.env.SHIELDCORTEX_CONFIG_DIR;
let home: MemoryHome;
let child: ChildProcess;
let receiver: Server;
/** Bodies posted to the quarantine ingest path. */
let received: string[] = [];
let api: string;
let refusedLog: string;
let childOutput = '';

const listen = (server: Server) => new Promise<number>((resolve) => {
  server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port));
});

async function freePort(): Promise<number> {
  const probe = createServer();
  const port = await listen(probe);
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

const emptyQueue = () => getDatabase().prepare('DELETE FROM quarantine').run();
const refused = () => readFileSync(refusedLog, 'utf-8');

type Reply = { status: number; body: Record<string, unknown> };

/** One request on its own connection: scans block this process long enough for a kept one to go stale. */
function call(method: string, path: string, headers: Record<string, string>): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(`${api}${path}`, { method, headers, agent: false }, (res) => {
      let text = '';
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode ?? 0, body: JSON.parse(text) }); } catch (error) { reject(error as Error); }
      });
    });
    req.on('error', reject);
    req.end(method === 'POST' ? '{}' : undefined);
  });
}

/** Cloud is on only while the route runs, so the scans in this process post nothing. */
async function bulkSync(headers: Record<string, string> = AUTH): Promise<Reply> {
  received = [];
  setCloudConfig({ cloudEnabled: true });
  try {
    return await call('POST', '/api/quarantine/sync-to-cloud', headers);
  } finally {
    setCloudConfig({ cloudEnabled: false });
  }
}

async function listed(): Promise<Array<Record<string, unknown>>> {
  return (await call('GET', '/api/v1/quarantine', AUTH)).body.items as Array<Record<string, unknown>>;
}

beforeAll(async () => {
  home = new MemoryHome();
  refusedLog = join(home.root, 'refused.log');
  writeFileSync(refusedLog, '');
  process.env.SHIELDCORTEX_CONFIG_DIR = join(home.root, 'cfg');
  clearCloudConfigCache();

  receiver = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      if (req.url === '/v1/quarantine/ingest') received.push(body);
      res.setHeader('Content-Type', 'application/json');
      res.end('{"ok":true}');
    });
  });
  const receiverPort = await listen(receiver);
  setCloudConfig({
    cloudEnabled: false,
    cloudApiKey: 'made-up-for-this-test',
    cloudBaseUrl: `http://127.0.0.1:${receiverPort}`,
  });

  const dbPath = join(home.root, 'memories.db');
  closeDatabase();
  initDatabase(dbPath);

  const port = await freePort();
  api = `http://127.0.0.1:${port}`;
  child = spawn(
    process.execPath,
    ['--import', TSX_LOADER, '--import', LOOPBACK_ONLY, join(HERE, 'support', 'boot-auth-server.ts'), dbPath],
    {
      cwd: home.root,
      env: {
        PATH: process.env.PATH,
        HOME: home.root,
        TMPDIR: home.root,
        SHIELDCORTEX_CONFIG_DIR: process.env.SHIELDCORTEX_CONFIG_DIR,
        SHIELDCORTEX_API_TOKEN: TOKEN,
        SHIELDCORTEX_HOST: '127.0.0.1',
        SHIELDCORTEX_SKIP_EMBEDDINGS: '1',
        LOOPBACK_ONLY_LOG: refusedLog,
        PORT: String(port),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  child.stdout?.on('data', (chunk) => { childOutput += chunk; });
  child.stderr?.on('data', (chunk) => { childOutput += chunk; });
  for (let attempt = 0; ; attempt++) {
    try {
      if ((await call('GET', '/api/health', {})).status === 200) break;
    } catch { /* not up yet */ }
    if (attempt >= 200 || child.exitCode !== null) throw new Error(`server did not start:\n${childOutput}`);
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
}, 60_000);

afterAll(async () => {
  if (child && child.exitCode === null) {
    const gone = new Promise((resolve) => child.once('exit', resolve));
    child.kill('SIGKILL');
    await gone;
  }
  await new Promise((resolve) => receiver.close(resolve));
  closeDatabase();
  rmSync(home.root, { recursive: true, force: true });
  if (savedConfigDir === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
  else process.env.SHIELDCORTEX_CONFIG_DIR = savedConfigDir;
  clearCloudConfigCache();
});

describe('POST /api/quarantine/sync-to-cloud with memory-file rows (real server)', () => {
  const rawKey = fileWith(GOOGLE, POSITIONS.across(GOOGLE));

  function queueKeyFiles(): number {
    let count = 0;
    for (const [name, key] of [['google', GOOGLE], ['github', GITHUB]] as const) {
      for (const [where, at] of Object.entries(POSITIONS)) {
        for (const audit of ['present', 'deleted']) {
          const row = home.queued(`${name}-${where}-${audit}.md`, fileWith(key, at(key)));
          if (audit === 'deleted') deleteAuditEntry(row);
          count++;
        }
      }
    }
    return count;
  }

  it('refuses without the token and sends nothing', async () => {
    emptyQueue();
    home.queued('clean.md', `${FLAG_LINE}${LINE}`);
    expect((await bulkSync({})).status).toBe(401);
    expect(received).toEqual([]);
  });

  it('files with a key: held by default; after opting in, sent with markers', async () => {
    emptyQueue();
    const count = queueKeyFiles();

    const byDefault = await bulkSync();
    const sentByDefault = received.join('\n');
    expect(keyPartIn(sentByDefault, GOOGLE)).toBeNull();
    expect(keyPartIn(sentByDefault, GITHUB)).toBeNull();
    expect(byDefault).toMatchObject({ status: 200, body: { synced: 0, skipped: count, heldForScan: 0, total: count } });
    expect(byDefault.body).not.toHaveProperty('message');

    setCloudSyncControls({ excludeSensitive: false });
    try {
      const optedIn = await bulkSync();
      expect(optedIn.body).toMatchObject({ synced: count, skipped: 0, heldForScan: 0, total: count });
      const sent = received.join('\n');
      expect(keyPartIn(sent, GOOGLE)).toBeNull();
      expect(keyPartIn(sent, GITHUB)).toBeNull();
    } finally {
      setCloudSyncControls({ excludeSensitive: true });
    }
    expect(refused()).toBe('');
  }, 60_000);

  it('rows without a record: held, counted, explained, and marked in the list', async () => {
    emptyQueue();
    home.queued('clean.md', `${FLAG_LINE}${LINE}`);
    const old = asEarlierRow(home.queued('old.md', rawKey), rawKey);

    expect((await bulkSync()).body).toMatchObject({
      synced: 1,
      skipped: 1,
      heldForScan: 1,
      total: 2,
      message: '1 memory-file row is held from Cloud sync until its file is scanned again. '
        + 'If a new scan does not clear it, review the row to close it.',
    });
    expect(received.map((r) => JSON.parse(r).original_title)).toEqual(['Memory file: clean.md']);

    const items = await listed();
    expect(items.filter((item) => 'held_for_scan' in item)).toMatchObject([{ id: old.id, held_for_scan: true }]);

    asEarlierRow(home.queued('old-2.md', rawKey), rawKey);
    expect((await bulkSync()).body).toMatchObject({
      heldForScan: 2,
      message: '2 memory-file rows are held from Cloud sync until their files are scanned again. '
        + 'If a new scan does not clear a row, review that row to close it.',
    });
    expect(refused()).toBe('');
  });

  it('in metadata mode a row without a record is not held for a scan, and no stored text is sent', async () => {
    emptyQueue();
    asEarlierRow(home.queued('old.md', rawKey), rawKey);
    setCloudSyncControls({ contentMode: 'metadata' });
    try {
      const { body } = await bulkSync();
      expect(body).toMatchObject({ synced: 1, heldForScan: 0 });
      expect(received[0]).not.toContain(LINE.trim());
      expect(keyPartIn(received[0], GOOGLE)).toBeNull();
      expect((await listed()).some((item) => 'held_for_scan' in item)).toBe(false);
    } finally {
      setCloudSyncControls({ contentMode: 'full' });
    }
  });

  it.each([true, false])('reviewed rows are never sent (excludeSensitive: %p)', async (excludeSensitive) => {
    emptyQueue();
    const reviews: Array<(id: number) => void> = [
      (id) => { approveQuarantineItem(id); },
      (id) => { rejectQuarantineItem(id); },
      (id) => {
        getDatabase().prepare("UPDATE quarantine SET expires_at = datetime('now', '-1 day') WHERE id = ?").run(id);
        expireQuarantineItems();
      },
    ];
    reviews.forEach((review, i) => {
      const rows: Row[] = [
        asEarlierRow(home.queued(`none-${i}.md`, rawKey), rawKey),
        rewrittenByEarlierVersion(home.queued(`other-${i}.md`, `${FLAG_LINE}${LINE}`), rawKey),
        home.queued(`yes-${i}.md`, rawKey),
      ];
      rows.forEach((row) => settled(() => review(row.id)));
    });
    const reviewed = getDatabase().prepare("SELECT COUNT(*) AS n FROM quarantine WHERE status <> 'pending'").get();
    expect(reviewed).toEqual({ n: 9 });

    setCloudSyncControls({ excludeSensitive });
    try {
      expect(await bulkSync()).toMatchObject({ status: 200, body: { synced: 0 } });
      expect(received).toEqual([]);
    } finally {
      setCloudSyncControls({ excludeSensitive: true });
    }
    expect(refused()).toBe('');
  }, 60_000);
});
