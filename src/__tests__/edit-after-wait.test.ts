/**
 * An edit that waits for another writer works on the memory as it is after the
 * wait. The other writer is a second connection in a process of its own: it takes
 * the write lock, changes the memory, says so, and commits a little later. All
 * data is made up.
 *
 * The test leaves a signal file when the edit begins. The other writer commits
 * 700 ms after it has seen that file, and gives up when it has not seen it 30 s
 * after it took the lock. The edit waits for the lock for up to 45 s and not for
 * the usual 10 s, because the other writer can be slow. The time limit of a test
 * is longer than both together.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pinEnvironment } from './pinned-environment.js';

const restoreEnvironment = pinEnvironment();
jest.setTimeout(120_000);

let syncOn = false;
const gate = await import('../license/gate.js');
jest.unstable_mockModule('../license/gate.js', () => ({
  ...gate,
  isFeatureEnabled: (feature: Parameters<typeof gate.isFeatureEnabled>[0]) =>
    feature === 'cloud_sync' ? syncOn : gate.isFeatureEnabled(feature),
}));
// The store loads its Cloud modules through createRequire, which Jest cannot do
// for ES modules. Hand it the same real modules.
const cloudModules = new Map<string, unknown>();
const nodeModule = await import('node:module');
jest.unstable_mockModule('node:module', () => ({
  ...nodeModule,
  createRequire: (from: string | URL) => {
    const real = nodeModule.createRequire(from);
    return Object.assign((id: string) => cloudModules.get(id) ?? real(id), { resolve: real.resolve });
  },
}));
cloudModules.set('../cloud/memory-sync.js', await import('../cloud/memory-sync.js'));
cloudModules.set('../cloud/graph-sync.js', await import('../cloud/graph-sync.js'));

const { closeDatabase, getDatabase, initDatabase } = await import('../database/init.js');
const { clearCloudConfigCache, setCloudConfig, setCloudSyncControls } = await import('../cloud/config.js');
const { addMemory, getMemoryById, updateMemory } = await import('../memory/store.js');

type Row = Record<string, unknown>;
type Statement = [sql: string, ...values: unknown[]];
type Edit = Parameters<typeof updateMemory>[1];

const SQLITE = nodeModule.createRequire(import.meta.url).resolve('better-sqlite3');
const OTHER_WRITER = `
  const fs = require('node:fs');
  const [sqlite, file, statements] = process.argv.slice(1);
  const db = new (require(sqlite))(file);
  db.prepare('BEGIN IMMEDIATE').run();
  for (const [sql, ...values] of JSON.parse(statements)) db.prepare(sql).run(...values);
  process.stdout.write('locked ');
  const begins = setInterval(() => {
    if (!fs.existsSync(file + '.begins')) return;
    clearInterval(begins);
    clearTimeout(givesUp);
    setTimeout(() => {
      const releasedAt = Date.now();
      db.prepare('COMMIT').run();
      db.close();
      process.stdout.write(String(releasedAt));
    }, 700);
  }, 5);
  const givesUp = setTimeout(() => {
    clearInterval(begins);
    db.close();
    process.exitCode = 1;
    process.stderr.write('no edit began within 30 s');
  }, 30_000);
`;

let folder: string;
let file: string;
let writers: Array<Promise<unknown>>;
let sent: string[];
const realFetch = globalThis.fetch;

beforeEach(() => {
  for (const method of ['log', 'warn', 'error'] as const) jest.spyOn(console, method).mockImplementation(() => {});
  folder = fs.mkdtempSync(path.join(os.tmpdir(), 'shieldcortex-edit-after-wait-'));
  file = path.join(folder, 'memories.db');
  writers = [];
  sent = [];
  syncOn = false;
  globalThis.fetch = (async (_url: unknown, init?: { body?: unknown }) => {
    sent.push(String(init?.body));
    return new Response(null, { status: 503 });
  }) as typeof fetch;
  initDatabase(file);
});

afterEach(async () => {
  // The folder can only be removed when no process has the file open.
  await Promise.allSettled(writers);
  await new Promise((resolve) => setImmediate(resolve));
  setCloudConfig({ cloudEnabled: false });
  clearCloudConfigCache();
  closeDatabase();
  globalThis.fetch = realFetch;
  jest.restoreAllMocks();
  fs.rmSync(folder, { recursive: true, force: true });
});
afterAll(restoreEnvironment);

const all = (sql: string, ...values: unknown[]): Row[] => getDatabase().prepare(sql).all(...values) as Row[];
const rowOf = (id: number): Row | undefined =>
  all('SELECT title, content, tags, metadata, sensitivity_level AS level, pinned FROM memories WHERE id = ?', id)[0];

/** A saved memory with these columns. */
function add(columns: Row = {}): number {
  const { id } = addMemory({ title: 'Starter list', content: 'Ask at the desk about the start.', type: 'long_term' });
  const set: Row = {
    content: 'Write to anna@example.org about the start.', tags: '["old"]', metadata: '{}', sensitivity_level: 'INTERNAL', ...columns,
  };
  getDatabase().prepare(`UPDATE memories SET ${Object.keys(set).map((name) => `${name} = ?`).join(', ')} WHERE id = ?`)
    .run(...Object.values(set), id);
  return id;
}

/** Sync with a made-up key. Only once the memory is there, so that saving it queues nothing. */
function turnSyncOn(): void {
  setCloudConfig({ cloudEnabled: true, cloudApiKey: 'sc_test_key_not_real', cloudBaseUrl: 'https://example.invalid' });
  setCloudSyncControls({ excludeSensitive: false });
  syncOn = true;
}

const change = (id: number, columns: Row): Statement[] => [
  [`UPDATE memories SET ${Object.keys(columns).map((name) => `${name} = ?`).join(', ')} WHERE id = ?`, ...Object.values(columns), id],
];

/** Start the other writer. When this resolves, it holds the lock; `ended` gives the time at which it let go. */
async function otherWriter(statements: Statement[]): Promise<{ ended: Promise<number> }> {
  // What an earlier edit still has to queue would wait for the lock, and the signal with it.
  await new Promise((resolve) => setImmediate(resolve));
  // A signal from an earlier edit does not count.
  fs.rmSync(`${file}.begins`, { force: true });
  const child = spawn(process.execPath, ['-e', OTHER_WRITER, SQLITE, file, JSON.stringify(statements)], { stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  let errors = '';
  child.stderr.on('data', (data) => { errors += String(data); });
  const ended = new Promise<number>((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code) => (code === 0
      ? resolve(Number(output.replace('locked ', '')))
      : reject(new Error(`the other writer ended with ${code}: ${errors}`))));
  });
  writers.push(ended);
  const locked = new Promise<void>((resolve) => {
    child.stdout.on('data', (data) => {
      output += String(data);
      if (output.startsWith('locked ')) resolve();
    });
  });
  await Promise.race([locked, ended]);
  return { ended };
}

/** Edit a memory while the other writer holds the lock, and check that the edit waited for it. */
async function editBeside(statements: Statement[], id: number, edit: Edit): Promise<ReturnType<typeof updateMemory>> {
  const { ended } = await otherWriter(statements);
  getDatabase().pragma('busy_timeout = 45000');
  const startedAt = Date.now();
  fs.writeFileSync(`${file}.begins`, '');
  const result = updateMemory(id, edit);
  const finishedAt = Date.now();
  const releasedAt = await ended;
  expect(startedAt).toBeLessThan(releasedAt);
  expect(finishedAt).toBeGreaterThanOrEqual(releasedAt);
  return result;
}

const NEWER = 'The key has moved to the new locker.';
const LIST = '["office","NINO QQ123456C"]';
const LIST_REDACTED = '["office","NINO [REDACTED:ni-number]"]';
const DAMAGED = '["office",{"ssn":123456789}]';
const DAMAGED_REDACTED = '["office",{"ssn":"[REDACTED:ssn]"}]';
const SHELF = { metadata: { shelf: 'two' } };
const SHELF_STORED = '{"shelf":"two"}';

describe('the change of the other writer and the edit are both there', () => {
  const cases: Array<[name: string, before: Row, other: Row | null, edit: Edit, after: Row]> = [
    ['no other writer, nothing to redact', {}, null, SHELF,
      { title: 'Starter list', content: 'Write to anna@example.org about the start.', tags: '["old"]', metadata: SHELF_STORED, level: 'INTERNAL' }],
    ['new content, and the tags stay clean', {}, { content: NEWER }, SHELF,
      { title: 'Starter list', content: NEWER, tags: '["old"]', metadata: SHELF_STORED, level: 'INTERNAL' }],
    ['new content and a good list with an identifier', {}, { content: NEWER, tags: LIST }, SHELF,
      { title: 'Starter list', content: NEWER, tags: LIST_REDACTED, metadata: SHELF_STORED, level: 'CONFIDENTIAL' }],
    ['new content and a damaged list with an identifier', {}, { content: NEWER, tags: DAMAGED }, SHELF,
      { title: 'Starter list', content: NEWER, tags: DAMAGED_REDACTED, metadata: SHELF_STORED, level: 'CONFIDENTIAL' }],
    ['new content and a good list with an identifier, edit of the title', {}, { content: NEWER, tags: LIST }, { title: 'Locker list' },
      { title: 'Locker list', content: NEWER, tags: LIST_REDACTED, metadata: '{}', level: 'CONFIDENTIAL' }],
    ['new title and a good list with an identifier', { title: 'Ask ben@example.org', content: 'The rota is on the board.' }, { title: 'Ask at the desk', tags: LIST }, SHELF,
      { title: 'Ask at the desk', content: 'The rota is on the board.', tags: LIST_REDACTED, metadata: SHELF_STORED, level: 'CONFIDENTIAL' }],
    ['new metadata and a good list with an identifier', { metadata: '{"by":"ben@example.org"}' }, { metadata: '{"by":"the desk"}', tags: LIST }, { title: 'Locker list' },
      { title: 'Locker list', content: 'Write to [REDACTED:email] about the start.', tags: LIST_REDACTED, metadata: '{"by":"the desk"}', level: 'CONFIDENTIAL' }],
    ['only a higher level and a good list with an identifier', { content: NEWER }, { sensitivity_level: 'RESTRICTED', tags: LIST }, SHELF,
      { title: 'Starter list', content: NEWER, tags: LIST_REDACTED, metadata: SHELF_STORED, level: 'RESTRICTED' }],
    ['new content, and the tags had an identifier before', { tags: LIST }, { content: NEWER }, SHELF,
      { title: 'Starter list', content: NEWER, tags: LIST_REDACTED, metadata: SHELF_STORED, level: 'CONFIDENTIAL' }],
    ['new content and a higher level, and the tags had an identifier before', { tags: LIST }, { content: NEWER, sensitivity_level: 'RESTRICTED' }, SHELF,
      { title: 'Starter list', content: NEWER, tags: LIST_REDACTED, metadata: SHELF_STORED, level: 'RESTRICTED' }],
  ];

  it.each(cases)('%s', async (_name, before, other, edit, after) => {
    const id = add(before);
    const result = other ? await editBeside(change(id, other), id, edit) : updateMemory(id, edit);
    expect(rowOf(id)).toEqual({ ...after, pinned: 0 });
    expect(result).toEqual(getMemoryById(id));
  });
});

it('a level that the caller sends counts, also when the other writer raised it', async () => {
  const id = add();
  await editBeside(change(id, { sensitivity_level: 'RESTRICTED', tags: LIST }), id, { ...SHELF, sensitivityLevel: 'CONFIDENTIAL' });
  expect(rowOf(id)).toMatchObject({ level: 'CONFIDENTIAL', tags: LIST_REDACTED, metadata: SHELF_STORED });
});

it('an edit of the pin only waits for the other writer and is saved', async () => {
  const id = add();
  const result = await editBeside(change(id, { content: NEWER }), id, { pinned: true });
  expect(rowOf(id)).toMatchObject({ content: NEWER, pinned: 1 });
  expect(result).toEqual(getMemoryById(id));
});

it('an edit without any field gives the memory as it is, or null', () => {
  const id = add();
  const before = all('SELECT * FROM memories');
  expect(updateMemory(id, {})).toEqual(getMemoryById(id));
  expect(all('SELECT * FROM memories')).toEqual(before);
  getDatabase().prepare('DELETE FROM memories WHERE id = ?').run(id);
  expect(updateMemory(id, {})).toBeNull();
});

/** Texts with names that end up in the graph. */
const WITH_OLD_NAME = 'The rota is stored in PostgreSQL.';
const WITH_NEW_NAME = 'The rota is stored in Redis.';
const graphNames = (id: number): unknown[] =>
  all('SELECT e.name FROM memory_entities m JOIN entities e ON e.id = m.entity_id WHERE m.memory_id = ?', id).map(({ name }) => name);
const updatedEvents = (): Row[] => all("SELECT data FROM events WHERE type = 'memory_updated' ORDER BY id");
const updateRecords = (): Row[] =>
  all("SELECT id, sensitivity_level, content_hash, reason FROM defence_audit WHERE operation = 'update' ORDER BY id");
const queued = (kind: string): Row[] => all('SELECT payload, delivery_key FROM sync_queue ORDER BY id')
  .filter(({ delivery_key: key }) => String(key).startsWith(`${kind}:`));

describe('the other writer removes the memory: the edit gives null and leaves nothing behind', () => {
  const removed = (id: number): Statement[] => [['DELETE FROM memories WHERE id = ?', id]];
  const quarantined = (id: number): Statement[] => [
    [`INSERT INTO quarantine (original_title, original_content, source_type, source_identifier, reason, status, firewall_result, created_at)
      SELECT title, content, 'dashboard', 'suite', 'made up', 'pending', 'QUARANTINE', '2026-01-01T00:00:00.000Z' FROM memories WHERE id = ?`, id],
    ...removed(id),
  ];
  const cases: Array<[name: string, remove: (id: number) => Statement[], edit: Edit, held: number]> = [
    ['deleted, edit of the content', removed, { content: WITH_NEW_NAME }, 0],
    ['deleted, edit of the title', removed, { title: 'Redis rota' }, 0],
    ['deleted, edit of the metadata', removed, SHELF, 0],
    ['deleted, edit of the tags', removed, { tags: ['pier'] }, 0],
    ['deleted, edit of the pin only', removed, { pinned: true }, 0],
    ['moved to quarantine, edit of the content', quarantined, { content: WITH_NEW_NAME }, 1],
  ];

  it.each(cases)('%s', async (_name, remove, edit, held) => {
    const id = add();
    turnSyncOn();
    // The same edit with the memory still there is queued and sent, so that nothing below is empty for another reason.
    updateMemory(id, { content: WITH_OLD_NAME });
    expect(graphNames(id)).toContain('PostgreSQL');
    // The scan before the wait has a record of its own that names no memory, so look for this one.
    const { uuid } = getMemoryById(id)!;
    const traces = () => ({
      events: updatedEvents(),
      records: updateRecords(),
      queue: all('SELECT id, payload FROM sync_queue WHERE instr(payload, ?) > 0 ORDER BY id', uuid),
      sent: sent.filter((body) => body.includes(uuid)),
    });
    const before = traces();
    // The memory and its graph.
    expect(Object.values(before).map((each) => each.length)).toEqual([1, 1, 2, 2]);

    expect(await editBeside(remove(id), id, edit)).toBeNull();

    expect(rowOf(id)).toBeUndefined();
    expect(all('SELECT id FROM quarantine')).toHaveLength(held);
    expect(traces()).toEqual(before);
    expect(graphNames(id)).toEqual([]);
    expect(all('SELECT * FROM memory_entities WHERE memory_id = ?', id)).toEqual([]);
    expect(all('SELECT * FROM triples WHERE source_memory_id = ?', id)).toEqual([]);
  });
});

it('what follows a write is about the memory as it was written', async () => {
  const id = add({ content: 'Ask anna@example.org, the rota is stored in PostgreSQL.' });
  turnSyncOn();
  const other = change(id, { content: WITH_NEW_NAME, tags: LIST, sensitivity_level: 'RESTRICTED' });
  const result = await editBeside(other, id, { title: 'Locker list' });

  const written = { title: 'Locker list', content: WITH_NEW_NAME, tags: JSON.parse(LIST_REDACTED) as unknown };
  expect(rowOf(id)).toMatchObject({ ...written, tags: LIST_REDACTED, level: 'RESTRICTED' });
  expect(result).toMatchObject({ ...written, sensitivityLevel: 'RESTRICTED' });
  const events = updatedEvents();
  expect(events).toHaveLength(1);
  expect(JSON.parse(String(events[0].data))).toMatchObject({ memory: { id, ...written, sensitivityLevel: 'RESTRICTED' } });
  const records = updateRecords();
  expect(records).toHaveLength(1);
  // Only the title was written, so the record has no digest of the content.
  expect(records[0]).toMatchObject({ sensitivity_level: 'RESTRICTED', content_hash: null, reason: `updated memory #${id} (title)` });
  expect(graphNames(id)).toContain('Redis');
  expect(graphNames(id)).not.toContain('PostgreSQL');
  const outbox = queued('memory');
  expect(outbox).toHaveLength(1);
  expect(String(outbox[0].payload)).toContain(WITH_NEW_NAME);
  expect(String(outbox[0].payload)).toContain('RESTRICTED');
  for (const { payload } of [...outbox, ...queued('graph')]) expect(String(payload)).not.toContain('PostgreSQL');
  expect(sent.join()).toContain(WITH_NEW_NAME);
  expect(sent.join()).not.toContain('PostgreSQL');
});
