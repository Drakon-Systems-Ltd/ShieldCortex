/**
 * #1246 (Sol r4 B2): native agent memory never reaches the browser as a raw
 * excerpt, and no credential reaches it from any memory-file record.
 *
 * End to end over a real HTTP request: express, the real response wrapper
 * (redactRestrictedResponses, registered exactly as visualization-server.ts
 * registers it), the real admin route, the real scanner and the real
 * projection. The only seam: the scanner is pointed at a scratch home instead
 * of os.homedir(), so no real agent memory is ever read.
 *
 * The fake credential is assembled at runtime from parts, so no
 * token-shaped literal exists in the repository.
 */
import { afterAll, beforeAll, describe, expect, it, jest } from '@jest/globals';
import express from 'express';
import type { Server } from 'http';
import type { AddressInfo } from 'net';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { tmpdir } from 'os';

const ENV_KEYS = [
  'HERMES_HOME',
  'OPENCLAW_HOME',
  'OPENCLAW_STATE_DIR',
  'OPENCLAW_CONFIG_PATH',
  'OPENCLAW_PROFILE',
  'CLAWDBOT_STATE_DIR',
  'CLAWDBOT_CONFIG_PATH',
] as const;

const FAKE_TOKEN = ['gh', 'p_'].join('') + 'Zq7Fake'.repeat(5) + 'X';
const HERMES_MARKER = 'Hermes inventory marker qz-4417 lives in this note.';
const CLAUDE_MARKER = 'Claude project marker qz-9902 lives in this note.';
const OPENCLAW_MARKER = 'OpenClaw workspace marker qz-6650 lives in this note.';

let root: string;
let home: string;
let cwd: string;
let server: Server;
let baseUrl: string;
const savedEnv: Partial<Record<(typeof ENV_KEYS)[number], string | undefined>> = {};
let actualScanner: typeof import('../../audit/memory-scanner.js');
let projection: typeof import('../../audit/memory-file-projection.js');
let closeDatabase: () => void;

function write(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

beforeAll(async () => {
  for (const key of ENV_KEYS) {
    savedEnv[key] = process.env[key];
    delete process.env[key];
  }
  root = mkdtempSync(join(tmpdir(), 'sc1246-browser-'));
  home = join(root, 'home');
  cwd = join(root, 'project');
  mkdirSync(cwd, { recursive: true });
  write(join(home, '.hermes', 'memories', 'MEMORY.md'),
    `# Hermes memory\n\n${HERMES_MARKER}\nGitHub token: ${FAKE_TOKEN}\n`);
  write(join(home, '.openclaw', 'workspace', 'MEMORY.md'),
    `# OpenClaw memory\n\n${OPENCLAW_MARKER}\nGitHub token: ${FAKE_TOKEN}\n`);
  write(join(home, '.claude', 'projects', '-p', 'memory', 'notes.md'),
    `# Notes\n\n${CLAUDE_MARKER}\nGitHub token: ${FAKE_TOKEN}\n`);

  const db = await import('../../database/init.js');
  db.initDatabase(':memory:');
  closeDatabase = db.closeDatabase;
  actualScanner = await import('../../audit/memory-scanner.js');
  projection = await import('../../audit/memory-file-projection.js');
  const actual = actualScanner;
  jest.unstable_mockModule('../../audit/memory-scanner.js', () => ({
    ...actual,
    scanMemoryFilesDetailed: () => actual.scanMemoryFilesDetailed({ homeDir: home, cwd }),
  }));

  const { redactRestrictedResponses } = await import('../redact-response.js');
  const { registerAdminRoutes } = await import('../routes/admin.js');
  const app = express();
  app.use(express.json());
  app.use(redactRestrictedResponses);
  registerAdminRoutes(app, {
    brainWorker: {} as never,
    requireNotLocked: (_req, _res, next) => next(),
    requireProFeature: () => (_req, _res, next) => next(),
    requireIronDomeAction: () => (_req, _res, next) => next(),
  });
  await new Promise<void>((done) => {
    server = app.listen(0, '127.0.0.1', () => done());
  });
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((done) => server.close(() => done()));
  closeDatabase();
  rmSync(root, { recursive: true, force: true });
  for (const key of ENV_KEYS) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
});

async function scanOverHttp(): Promise<{ status: number; text: string }> {
  const res = await fetch(`${baseUrl}/api/v1/memory-files/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  return { status: res.status, text: await res.text() };
}

describe('#1246 memory-files scan: browser-safe records over the real response path', () => {
  it('control: the raw records carry the fake credential and the native excerpt, and the response wrapper alone does not remove them', async () => {
    const { deepRedactRestrictedContent } = await import('../../defence/trust/read-guard.js');
    const raw = actualScanner.scanMemoryFilesDetailed({ homeDir: home, cwd });
    const hermes = raw.files.find((f) => f.source === actualScanner.HERMES_MEMORY_LABEL);
    expect(hermes?.contentExcerpt).toContain(HERMES_MARKER);
    const wrapped = JSON.stringify(deepRedactRestrictedContent(raw));
    expect(wrapped).toContain(FAKE_TOKEN);
    expect(wrapped).toContain(HERMES_MARKER);
  });

  it('the HTTP body never contains the fake credential or the native excerpt', async () => {
    const { status, text } = await scanOverHttp();
    expect(status).toBe(200);
    expect(text).not.toContain(FAKE_TOKEN);
    expect(text).not.toContain(HERMES_MARKER);
  });

  it('withholds the Hermes excerpt (null + the fixed note) and keeps a scrubbed excerpt for a pre-existing source', async () => {
    const body = JSON.parse((await scanOverHttp()).text) as {
      files: Array<{ source: string; contentExcerpt: string | null; contentExcerptNote?: string }>;
    };
    const hermes = body.files.find((f) => f.source === 'Hermes memory');
    expect(hermes).toBeDefined();
    expect(hermes?.contentExcerpt).toBeNull();
    expect(hermes?.contentExcerptNote).toBe(projection.NATIVE_EXCERPT_WITHHELD_NOTE);

    const claude = body.files.find((f) => f.contentExcerpt?.includes(CLAUDE_MARKER));
    expect(claude).toBeDefined();
    expect(claude?.contentExcerptNote).toBeUndefined();
    expect(claude?.contentExcerpt).toContain('[REDACTED-');
  });

  it('an OpenClaw workspace source is native too; Claude, Cursor, Windsurf and project sources are not', () => {
    expect(projection.isNativeAgentMemorySource('Hermes memory')).toBe(true);
    expect(projection.isNativeAgentMemorySource('OpenClaw workspace memory')).toBe(true);
    expect(projection.isNativeAgentMemorySource('OpenClaw workspace memory (workspace-ops)')).toBe(true);
    expect(projection.isNativeAgentMemorySource('Claude project memory')).toBe(false);
    expect(projection.isNativeAgentMemorySource('Working directory memory')).toBe(false);
  });
});

async function getJson(path: string): Promise<{ status: number; text: string }> {
  const res = await fetch(`${baseUrl}${path}`);
  return { status: res.status, text: await res.text() };
}

// #1246 r6 (Opus r5 B1, Sol r5 B1): the same scan writes quarantine rows, and
// the review queue is read by the same browser.
describe('#1246 memory-file quarantine rows: browser-safe when stored and when read', () => {
  it('GET /api/v1/quarantine?sourceType=memory_file after a scan: no fake credential, no native excerpt', async () => {
    const scan = JSON.parse((await scanOverHttp()).text) as { quarantine: { created: number; updated: number } };
    expect(scan.quarantine.created + scan.quarantine.updated).toBeGreaterThanOrEqual(3);
    const { status, text } = await getJson('/api/v1/quarantine?sourceType=memory_file');
    expect(status).toBe(200);
    const body = JSON.parse(text) as { items: Array<{ content: string; original_content: string; source_identifier: string }> };
    expect(body.items.length).toBeGreaterThanOrEqual(3);
    expect(text).not.toContain(FAKE_TOKEN);
    expect(text).not.toContain(HERMES_MARKER);
    expect(text).not.toContain(OPENCLAW_MARKER);
    // The pre-existing source keeps its (scrubbed) excerpt in the row.
    const claudeRow = body.items.find((item) => item.content.includes(CLAUDE_MARKER));
    expect(claudeRow?.content).toContain('[REDACTED-');
    const hermesRow = body.items.find((item) => item.content.includes('Source: Hermes memory'));
    expect(hermesRow?.content).toContain(`Content excerpt: ${projection.NATIVE_EXCERPT_WITHHELD_NOTE}`);
  });

  it('the STORED row is already browser-safe (not only the response)', async () => {
    await scanOverHttp();
    const { getDatabase } = await import('../../database/init.js');
    const stored = getDatabase()
      .prepare("SELECT original_title, original_content, reason, threat_indicators FROM quarantine WHERE source_type = 'memory_file'")
      .all() as Array<Record<string, string>>;
    expect(stored.length).toBeGreaterThanOrEqual(3);
    const dump = JSON.stringify(stored);
    expect(dump).not.toContain(FAKE_TOKEN);
    expect(dump).not.toContain(HERMES_MARKER);
    expect(dump).not.toContain(OPENCLAW_MARKER);
  });

  it('a re-scan of unchanged files creates no duplicate rows, and a reviewed row stays reviewed', async () => {
    const { getDatabase } = await import('../../database/init.js');
    const db = getDatabase();
    const count = () => (db.prepare("SELECT COUNT(*) AS n FROM quarantine WHERE source_type = 'memory_file'").get() as { n: number }).n;
    await scanOverHttp();
    const before = count();
    const again = JSON.parse((await scanOverHttp()).text) as { quarantine: { created: number; updated: number; skippedReviewed: number } };
    expect(again.quarantine.created).toBe(0);
    expect(count()).toBe(before);
    db.prepare("UPDATE quarantine SET status = 'rejected' WHERE source_type = 'memory_file' AND status = 'pending'").run();
    const reviewed = JSON.parse((await scanOverHttp()).text) as { quarantine: { created: number; skippedReviewed: number } };
    expect(reviewed.quarantine.created).toBe(0);
    expect(reviewed.quarantine.skippedReviewed).toBe(again.quarantine.updated);
    expect(count()).toBe(before);
  });

  it('defence in depth: a memory_file row stored raw by an older version is scrubbed on read, with its annotation; other source types are unchanged', async () => {
    const { getDatabase } = await import('../../database/init.js');
    const db = getDatabase();
    const insert = db.prepare(`INSERT INTO quarantine (original_title, original_content, source_type, source_identifier, reason, threat_indicators, firewall_result, status)
      VALUES (?, ?, ?, ?, ?, '[]', 'QUARANTINE', 'pending')`);
    const legacy = Number(insert.run('Memory file: old.md', `Content excerpt:\nGitHub token: ${FAKE_TOKEN}`, 'memory_file', '/old/memory/old.md', 'legacy row').lastInsertRowid);
    const other = Number(insert.run('Other row', 'ordinary held text qz-1203', 'mcp', 'some-tool', 'other row').lastInsertRowid);
    db.prepare(`INSERT INTO quarantine_annotations (item_id, category, suggested_action, confidence, copilot_version, annotation_json)
      VALUES (?, 'other', 'review', 0.5, 'test', ?)`).run(legacy, JSON.stringify({ summary: `quotes ${FAKE_TOKEN}`, evidence: [{ snippet: FAKE_TOKEN, reason: 'quoted' }] }));

    const list = await getJson('/api/v1/quarantine');
    expect(list.text).not.toContain(FAKE_TOKEN);
    const items = (JSON.parse(list.text) as { items: Array<{ id: number; content: string; original_content: string }> }).items;
    expect(items.find((item) => item.id === legacy)?.original_content).toContain('[REDACTED-');
    expect(items.find((item) => item.id === other)?.content).toBe('ordinary held text qz-1203');

    const single = await getJson(`/api/v1/quarantine/${legacy}/annotation`);
    expect(single.status).toBe(200);
    expect(single.text).toContain('quotes');
    expect(single.text).not.toContain(FAKE_TOKEN);
  });
});
