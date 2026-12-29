/**
 * Delete notices are sent with a fixed title and text and without the memory's
 * title, content, tags, source and metadata.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { mkdtempSync, rmSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import type { Memory } from '../../memory/types.js';
import { acceptsMemoryEnvelope } from './memory-envelope-receiver.js';

const actualGate = await import('../../license/gate.js');
jest.unstable_mockModule('../../license/gate.js', () => ({
  ...actualGate,
  isFeatureEnabled: () => true,
}));

// The store loads its cloud modules through createRequire, which Jest cannot do
// for ES modules. Hand it the same real modules, imported below.
const cloudModules = new Map<string, unknown>();
const actualModule = await import('node:module');
jest.unstable_mockModule('node:module', () => ({
  ...actualModule,
  createRequire: (from: string | URL) => {
    const real = actualModule.createRequire(from);
    return Object.assign((id: string) => cloudModules.get(id) ?? real(id), { resolve: real.resolve });
  },
}));

const { closeDatabase, getDatabase, initDatabase } = await import('../../database/init.js');
const { setCloudConfig } = await import('../config.js');
const memorySync = await import('../memory-sync.js');
const { syncMemoryDeleteToCloud, syncMemoryUpsertToCloud } = memorySync;
const { claimRetryBatch, processRetryQueue } = await import('../sync-queue.js');
cloudModules.set('../cloud/memory-sync.js', memorySync);
cloudModules.set('../cloud/graph-sync.js', await import('../graph-sync.js'));
const { addMemory, deleteMemory, mergeMemories } = await import('../../memory/store.js');
const { executeForget } = await import('../../tools/forget.js');

const NOTICE_TEXT = '[Deleted memory]';
const DEVICE = {
  device_id: '22222222-2222-4222-8222-222222222222',
  device_name: 'unit-test-host',
  platform: 'linux/arm64',
};

function memory(over: Partial<Memory> = {}): Memory {
  return {
    id: 42,
    uuid: '11111111-1111-4111-8111-111111111111',
    type: 'long_term',
    category: 'note',
    title: 'Falcon rollout',
    content: 'Quartz lantern beside Meridian harbour',
    project: 'demo',
    tags: ['umbra', 'zephyr'],
    salience: 0.9,
    createdAt: new Date('2026-01-02T03:04:05.000Z'),
    updatedAt: new Date('2026-01-03T03:04:05.000Z'),
    metadata: { nimbus: 'cobalt', nested: { saffron: ['indigo'] } },
    scope: 'project',
    transferable: true,
    trustScore: 0.8,
    sensitivityLevel: 'INTERNAL',
    source: 'cli:walnut',
    cloudExcluded: false,
    ...over,
  } as Memory;
}

function words(value: unknown): string[] {
  return JSON.stringify(value).toLowerCase().match(/[a-z0-9]{3,}/g) ?? [];
}

describe('sending a delete notice', () => {
  const UUID = '11111111-1111-4111-8111-111111111111';
  const OTHER_UUID = '33333333-3333-4333-8333-333333333333';
  let dir: string;
  let previousConfigDir: string | undefined;
  let previousFetch: typeof globalThis.fetch;
  let requests: Array<{ path: string; body: any; status: number }>;
  /** Status the server answers with instead of applying its rules. */
  let answer: number | null;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'sc-delete-notice-'));
    previousConfigDir = process.env.SHIELDCORTEX_CONFIG_DIR;
    process.env.SHIELDCORTEX_CONFIG_DIR = dir;
    initDatabase(join(dir, 'memories.db'));
    setCloudConfig({ cloudEnabled: true, cloudApiKey: 'sc_test_key_not_real', cloudBaseUrl: 'https://example.invalid' });
    requests = [];
    answer = null;
    previousFetch = globalThis.fetch;
    globalThis.fetch = (async (url: string, init: { body: string }) => {
      const body = JSON.parse(init.body);
      const path = new URL(String(url)).pathname;
      const accepted = path !== '/v1/sync/memories' || acceptsMemoryEnvelope(body).ok;
      const status = answer ?? (accepted ? 200 : 400);
      requests.push({ path, body, status });
      return { ok: status === 200, status };
    }) as unknown as typeof globalThis.fetch;
  });

  afterEach(() => {
    globalThis.fetch = previousFetch;
    closeDatabase();
    if (previousConfigDir === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
    else process.env.SHIELDCORTEX_CONFIG_DIR = previousConfigDir;
    rmSync(dir, { recursive: true, force: true });
  });

  type Row = {
    id: number;
    payload: string;
    status: string;
    attempts: number;
    last_error: string | null;
    next_retry_at: string;
  };
  const rows = (like = 'memory:%') =>
    getDatabase()
      .prepare('SELECT id, payload, status, attempts, last_error, next_retry_at FROM sync_queue WHERE delivery_key LIKE ? ORDER BY id')
      .all(like) as Row[];
  const memoryRequests = () => requests.filter((r) => r.path === '/v1/sync/memories');
  const sentIds = () => memoryRequests().map((r) => r.body.memories[0].external_id);
  const storedRecord = (row: Row) => JSON.parse(row.payload).entry.record;

  async function waitFor(what: string, done: () => boolean): Promise<void> {
    const deadline = Date.now() + 5000;
    while (!done()) {
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
  }

  function storeMemory(uuid: string): void {
    getDatabase()
      .prepare(`INSERT INTO memories (uuid, type, category, title, content) VALUES (?, 'long_term', 'note', 't', 'c')`)
      .run(uuid);
  }

  /** Queue a notice whose first send got a 503, so that it waits for a retry. */
  async function queueUnsentNotice(uuid: string): Promise<void> {
    answer = 503;
    const before = requests.length;
    syncMemoryDeleteToCloud(memory({ uuid }));
    await waitFor('the first send', () => requests.length > before);
    answer = null;
  }

  /** Run `body` with `hook` called whenever a statement that matches is prepared. */
  async function atStatement(pattern: RegExp, hook: () => void, body: () => unknown): Promise<void> {
    const db = getDatabase();
    const prepare = db.prepare;
    db.prepare = ((sql: string) => {
      if (pattern.test(sql)) hook();
      return prepare.call(db, sql);
    }) as unknown as typeof db.prepare;
    try {
      await body();
    } finally {
      db.prepare = prepare;
    }
  }
  const LOCAL_LOOKUP = /FROM memories WHERE uuid/;
  const NOTICE_REMOVAL = /^\s*DELETE FROM sync_queue\s+WHERE id = \?/;

  it("has a fixed title and text and nothing from the memory's text fields", () => {
    const m = memory();
    syncMemoryDeleteToCloud(m);
    const [notice] = requests[0].body.memories;
    expect(notice.title).toBe(NOTICE_TEXT);
    expect(notice.content).toBe(NOTICE_TEXT);

    const sent = new Set(words(notice));
    const own = words([m.title, m.content, m.tags, m.source, m.metadata]);
    expect(own).toEqual(expect.arrayContaining(['falcon', 'quartz', 'umbra', 'walnut', 'nimbus', 'indigo']));
    expect(own.filter((word) => sent.has(word))).toEqual([]);
  });

  it('keeps the ids, type, category, project, scope and timestamps', () => {
    syncMemoryDeleteToCloud(memory());
    const { deleted_at: deletedAt, ...rest } = requests[0].body.memories[0];
    expect(new Date(deletedAt).toISOString()).toBe(deletedAt);
    expect(rest).toEqual({
      external_id: UUID,
      local_id: 42,
      type: 'long_term',
      category: 'note',
      title: NOTICE_TEXT,
      content: NOTICE_TEXT,
      project: 'demo',
      tags: [],
      salience: 0,
      scope: 'project',
      transferable: false,
      trust_score: null,
      sensitivity_level: null,
      source: null,
      metadata: {},
      cloud_excluded: false,
      created_at: '2026-01-02T03:04:05.000Z',
      updated_at: '2026-01-03T03:04:05.000Z',
    });
  });

  it("passes the receiver's field rules, which require a title and text", () => {
    syncMemoryDeleteToCloud(memory());
    const { device, memories: [notice] } = requests[0].body;
    const check = (record: object) => acceptsMemoryEnvelope({ device, memories: [record] });
    expect(check(notice)).toEqual({ ok: true, paths: [] });
    expect(check({ ...notice, title: '' })).toEqual({ ok: false, paths: ['memories.0.title'] });
    expect(check({ ...notice, content: '' })).toEqual({ ok: false, paths: ['memories.0.content'] });
  });

  it('is sent in the same form by the retry pass, while the stored row stays empty', async () => {
    await queueUnsentNotice(UUID);
    const [waiting] = rows();
    expect(storedRecord(waiting)).toMatchObject({ title: '', content: '' });

    await processRetryQueue();
    const sent = memoryRequests();
    expect(sent.map((r) => r.status)).toEqual([503, 200]);
    expect(sent[1].body).toEqual(sent[0].body);
    expect(rows()).toMatchObject([{ status: 'synced', payload: waiting.payload }]);
  });

  it('is sent without text that is stored with it', async () => {
    const record = {
      external_id: UUID,
      local_id: 42,
      type: 'long_term',
      category: 'note',
      title: 'Falcon rollout',
      content: 'Quartz lantern beside Meridian harbour',
      project: 'demo',
      tags: ['umbra'],
      salience: 0.9,
      scope: 'project',
      transferable: true,
      trust_score: 0.8,
      sensitivity_level: 'INTERNAL',
      source: 'cli:walnut',
      metadata: { nimbus: 'cobalt' },
      created_at: '2026-01-02T03:04:05.000Z',
      updated_at: '2026-01-03T03:04:05.000Z',
      deleted_at: '2026-01-04T03:04:05.000Z',
    };
    memorySync.writeMemorySyncOutbox(record, { op: 'delete' });
    await processRetryQueue();
    expect(memoryRequests().map((r) => r.status)).toEqual([200]);
    expect(requests[0].body.memories[0]).toMatchObject({ title: NOTICE_TEXT, deleted_at: record.deleted_at });
    expect(JSON.stringify(requests)).not.toMatch(/Falcon|Quartz|umbra|walnut|nimbus|cobalt|INTERNAL/);
  });

  it('of a memory deleted through the store is accepted, and its queue row ends synced', async () => {
    const added = addMemory({
      title: 'Harbour timetable',
      content: 'The ferry leaves the north pier at seven.',
      type: 'long_term',
      category: 'note',
      project: 'demo',
    });
    await waitFor('the first sync', () => rows('memory:%:upsert:%')[0]?.status === 'synced');
    expect(memoryRequests().map((r) => r.status)).toEqual([200]);

    expect(deleteMemory(added.id)).toBe(true);
    const sent = memoryRequests();
    expect(sent.map((r) => r.status)).toEqual([200, 200]);
    await waitFor('the notice', () => rows('memory:%:delete:%')[0]?.status === 'synced');
    const [record] = sent[1].body.memories;
    expect(record.external_id).toBe(added.uuid);
    expect(record.deleted_at).toBeTruthy();
    expect(record.title).toBe(NOTICE_TEXT);
    const [row] = rows('memory:%:delete:%');
    expect(row).toMatchObject({ status: 'synced', last_error: null });
    expect(storedRecord(row)).toMatchObject({ external_id: added.uuid, title: '', content: '' });
  });

  it('is dropped by the retry pass when its memory is stored again, and other notices are sent', async () => {
    await queueUnsentNotice(UUID);
    await queueUnsentNotice(OTHER_UUID);
    expect(rows()).toMatchObject([{ status: 'pending' }, { status: 'pending' }]);
    storeMemory(UUID);
    requests = [];

    const result = await processRetryQueue();
    expect(sentIds()).toEqual([OTHER_UUID]);
    expect(rows()).toMatchObject([{ status: 'synced' }]);
    expect(result).toEqual({ processed: 2, succeeded: 1, failed: 0, permanentlyFailed: 0 });
  });

  it('is not sent directly when its memory is stored; the retry pass removes the row', async () => {
    storeMemory(UUID);
    syncMemoryDeleteToCloud(memory());
    // The request, if any, is made before the call returns.
    expect(requests).toEqual([]);
    expect(rows()).toMatchObject([{ status: 'pending', attempts: 0 }]);

    await processRetryQueue();
    expect(requests).toEqual([]);
    expect(rows()).toEqual([]);
  });

  it('does not affect an ordinary record of a stored memory', async () => {
    storeMemory(UUID);
    const { id } = getDatabase().prepare('SELECT id FROM memories WHERE uuid = ?').get(UUID) as { id: number };
    answer = 503;
    syncMemoryUpsertToCloud(memory({ id }));
    await waitFor('the first send', () => requests.length === 1);
    answer = null;
    await processRetryQueue();
    expect(sentIds()).toEqual([UUID, UUID]);
    const [row] = rows();
    expect(row.status).toBe('synced');
    expect(storedRecord(row)).toMatchObject({ title: 't', content: 'c', deleted_at: null });
    expect(requests.map((r) => r.body.memories[0])).toEqual([storedRecord(row), storedRecord(row)]);
  });

  it('waits when the local look-up fails', async () => {
    const fail = () => { throw new Error('look-up failed'); };
    await atStatement(LOCAL_LOOKUP, fail, () => syncMemoryDeleteToCloud(memory()));
    expect(requests).toEqual([]);
    expect(rows()).toMatchObject([{ status: 'pending', attempts: 0, last_error: null }]);

    const before = new Date().toISOString();
    await atStatement(LOCAL_LOOKUP, fail, async () => {
      expect(await processRetryQueue()).toEqual({ processed: 1, succeeded: 0, failed: 1, permanentlyFailed: 0 });
    });
    expect(requests).toEqual([]);
    const [row] = rows();
    expect(row).toMatchObject({ status: 'pending', attempts: 1, last_error: 'look-up failed' });
    expect(row.next_retry_at > before).toBe(true);
  });

  it('is neither removed nor sent by a worker that lost its lease while the memory is stored', async () => {
    await queueUnsentNotice(UUID);
    storeMemory(UUID);
    requests = [];
    await atStatement(
      NOTICE_REMOVAL,
      () => getDatabase().prepare(`UPDATE sync_queue SET lease_token = 'another worker'`).run(),
      () => processRetryQueue(),
    );
    expect(requests).toEqual([]);
    expect(rows()).toMatchObject([{ status: 'pending' }]);
    expect(claimRetryBatch(1)).toEqual([]);
  });

  it('is sent when its memory disappears before the row is removed', async () => {
    await queueUnsentNotice(UUID);
    storeMemory(UUID);
    requests = [];
    let removed = 0;
    await atStatement(
      NOTICE_REMOVAL,
      () => { removed += getDatabase().prepare('DELETE FROM memories WHERE uuid = ?').run(UUID).changes; },
      () => processRetryQueue(),
    );
    expect(removed).toBe(1);
    expect(memoryRequests().map((r) => r.status)).toEqual([200]);
    expect(rows()).toMatchObject([{ status: 'synced' }]);
  });

  describe('when the delete is part of a larger change', () => {
    const uuids = [1, 2, 3].map((i) => `11111111-1111-4111-8111-00000000000${i}`);
    const forgetAll = () => executeForget({ project: 'demo', confirm: true, dryRun: false });
    const notices = () => memoryRequests().filter((r) => r.body.memories[0].deleted_at);
    const storedUuids = () =>
      getDatabase().prepare('SELECT uuid FROM memories ORDER BY uuid').all().map((row) => (row as { uuid: string }).uuid);
    const queued = () => (getDatabase().prepare('SELECT COUNT(*) AS n FROM sync_queue').get() as { n: number }).n;

    /** Store three memories; the last one gets `lastCreatedAt`. */
    function storeThree(lastCreatedAt = '2026-01-02 03:04:05'): number[] {
      const insert = getDatabase().prepare(`
        INSERT INTO memories (uuid, type, category, title, content, project, created_at)
        VALUES (?, 'long_term', 'note', ?, ?, 'demo', ?)
      `);
      return uuids.map((uuid, i) =>
        Number(insert.run(uuid, `Title ${i}`, `Text number ${i}`, i === 2 ? lastCreatedAt : '2026-01-02 03:04:05').lastInsertRowid));
    }

    it('no notice is sent or queued by a bulk forget that fails at a later row', async () => {
      storeThree('');
      const result = await forgetAll();
      expect(result).toMatchObject({ success: false, error: expect.stringContaining('Invalid time value') });
      expect(memoryRequests()).toEqual([]);
      expect(storedUuids()).toEqual(uuids);
      expect(queued()).toBe(0);
    });

    it('the notices of a bulk forget are sent by the next retry pass', async () => {
      storeThree();
      expect(await forgetAll()).toMatchObject({ success: true, deleted: 3 });
      expect(notices()).toEqual([]);
      expect(rows().map((row) => row.status)).toEqual(['pending', 'pending', 'pending']);

      await processRetryQueue({ maxRows: 20 });
      expect(notices().map((r) => [r.body.memories[0].external_id, r.status]).sort()).toEqual(uuids.map((uuid) => [uuid, 200]));
      expect(rows().map((row) => row.status)).toEqual(['synced', 'synced', 'synced']);
    });

    it('no notice is sent by a merge whose commit fails', async () => {
      const [kept, removed] = storeThree();
      // A deferred foreign key that a trigger breaks: the DELETE succeeds, the commit does not.
      for (const sql of [
        'CREATE TABLE parent (id INTEGER PRIMARY KEY)',
        'CREATE TABLE child (p INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)',
        'CREATE TRIGGER no_commit AFTER DELETE ON memories BEGIN INSERT INTO child VALUES (99); END',
      ]) getDatabase().prepare(sql).run();
      expect(() => mergeMemories(kept, removed)).toThrow(/FOREIGN KEY/);
      expect(notices()).toEqual([]);
      expect(storedUuids()).toEqual(uuids);
      expect(rows()).toEqual([]);
    });
  });
});
