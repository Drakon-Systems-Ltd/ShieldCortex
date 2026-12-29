/**
 * Failed delete notices in the retry queue: which rows get another attempt, what
 * is sent and stored, and what the claim, the purge and the size cap do.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { mkdtempSync, rmSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import { closeDatabase, getDatabase, initDatabase } from '../../database/init.js';
import { setCloudConfig } from '../config.js';
import { claimRetryBatch, enforceQueueCap, processRetryQueue, purgeOldEntries } from '../sync-queue.js';
import { acceptsMemoryEnvelope } from './memory-envelope-receiver.js';

const NOTICE_TEXT = '[Deleted memory]';
const UUID = '11111111-1111-4111-8111-111111111111';
const DEVICE = {
  device_id: '22222222-2222-4222-8222-222222222222',
  device_name: 'unit-test-host',
  platform: 'linux/arm64',
};
const DAY_MS = 24 * 60 * 60 * 1000;
const MEMORIES = '/v1/sync/memories';
const AUDIT = '/v1/audit/ingest';

type Row = Record<string, unknown> & { id: number; payload: string; status: string };

/** A delete record as the queue stores it. */
function storedNotice(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    external_id: UUID,
    local_id: 42,
    type: 'long_term',
    category: 'note',
    title: '',
    content: '',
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
    deleted_at: '2026-01-04T03:04:05.000Z',
    ...over,
  };
}

const sentNotice = (over: Record<string, unknown> = {}) =>
  storedNotice({ title: NOTICE_TEXT, content: NOTICE_TEXT, ...over });
const ordinaryMemory = () => storedNotice({ title: 'Harbour', content: 'Ferry at seven', deleted_at: null });
const memoryPayload = (record: unknown) => JSON.stringify({ kind: 'memory', entry: { record, ...DEVICE } });
const auditPayload = (reason = 'unit test') => JSON.stringify({ kind: 'audit', entry: { reason } });

describe('failed delete notices in the retry queue', () => {
  let dir: string;
  let previousConfigDir: string | undefined;
  let previousFetch: typeof globalThis.fetch;
  let requests: Array<{ path: string; body: any; status: number }>;
  /** Status the server answers a path with instead of applying its rules. */
  let answers: Record<string, number>;
  let onRequest: () => void;
  let keys: number;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'sc-queued-notice-'));
    previousConfigDir = process.env.SHIELDCORTEX_CONFIG_DIR;
    process.env.SHIELDCORTEX_CONFIG_DIR = dir;
    initDatabase(join(dir, 'memories.db'));
    setCloudConfig({ cloudEnabled: true, cloudApiKey: 'sc_test_key_not_real', cloudBaseUrl: 'https://example.invalid' });
    requests = [];
    answers = {};
    onRequest = () => {};
    keys = 0;
    previousFetch = globalThis.fetch;
    globalThis.fetch = (async (url: string, init: { body: string }) => {
      const body = JSON.parse(init.body);
      const path = new URL(String(url)).pathname;
      const accepted = path !== MEMORIES || acceptsMemoryEnvelope(body).ok;
      const status = answers[path] ?? (accepted ? 200 : 400);
      requests.push({ path, body, status });
      onRequest();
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

  /** Insert a row; by default one that failed with HTTP 400. */
  function put(payload: string, over: Record<string, unknown> = {}): number {
    const row: Record<string, unknown> = {
      payload,
      attempts: 1,
      next_retry_at: new Date(Date.now() - 60_000).toISOString(),
      status: 'failed',
      last_error: 'HTTP 400',
      delivery_key: `key-${++keys}`,
      ...over,
    };
    const names = Object.keys(row);
    const info = getDatabase()
      .prepare(`INSERT INTO sync_queue (${names.join(', ')}) VALUES (${names.map((n) => `@${n}`).join(', ')})`)
      .run(row);
    return Number(info.lastInsertRowid);
  }

  const get = (id: number) => getDatabase().prepare('SELECT * FROM sync_queue WHERE id = ?').get(id) as Row;
  const exists = (id: number) => get(id) !== undefined;
  const recordOf = (row: Row) => JSON.parse(row.payload).entry.record;
  const statuses = () => requests.map((r) => r.status);
  const sqliteTime = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
  const daysAgo = (days: number) => ({ created_at: sqliteTime(Date.now() - days * DAY_MS) });
  const later = () => ({ next_retry_at: new Date(Date.now() + DAY_MS).toISOString() });
  const storeMemory = () => {
    getDatabase()
      .prepare(`INSERT INTO memories (uuid, type, category, title, content) VALUES (?, 'long_term', 'note', 't', 'c')`)
      .run(UUID);
  };
  const uuid = (i: number) => `11111111-1111-4111-8111-${String(i).padStart(12, '0')}`;

  describe('another attempt', () => {
    it('sends the fixed form once and ends synced', async () => {
      const id = put(memoryPayload(storedNotice()), daysAgo(2));
      const before = get(id);
      let during: Row | undefined;
      onRequest = () => { during = get(id); };

      const result = await processRetryQueue();
      expect(result).toEqual({ processed: 1, succeeded: 1, failed: 0, permanentlyFailed: 0 });
      expect(requests).toEqual([{ path: MEMORIES, body: { device: DEVICE, memories: [sentNotice()] }, status: 200 }]);
      // Only the lease changes until the outcome is known.
      expect(during).toEqual({
        ...before,
        lease_owner: expect.any(String),
        lease_token: expect.any(String),
        lease_expires_at: expect.any(String),
      });
      expect(get(id)).toMatchObject({ status: 'synced', attempts: 2, last_error: null, payload: before.payload });

      await processRetryQueue();
      expect(requests).toHaveLength(1);
    });

    it('that gets a 400 stays failed with the record that was sent, and is not repeated', async () => {
      const id = put(memoryPayload(storedNotice()), daysAgo(2));
      const before = get(id);
      answers[MEMORIES] = 400;
      await processRetryQueue();
      expect(statuses()).toEqual([400]);
      const failed = get(id);
      expect(failed).toEqual({ ...before, attempts: 2, payload: memoryPayload(sentNotice()) });

      await processRetryQueue();
      await processRetryQueue();
      expect(requests).toHaveLength(1);
      expect(get(id)).toEqual(failed);
    });

    it('that gets a 503 leaves an ordinary waiting row, which is sent later', async () => {
      const id = put(memoryPayload(storedNotice()), daysAgo(2));
      const before = get(id);
      answers[MEMORIES] = 503;
      await processRetryQueue();
      expect(get(id)).toMatchObject({
        status: 'pending',
        last_error: 'HTTP 503',
        attempts: 2,
        payload: before.payload,
        created_at: before.created_at,
        lease_token: null,
      });
      await processRetryQueue();
      expect(statuses()).toEqual([503]);

      answers = {};
      getDatabase().prepare('UPDATE sync_queue SET next_retry_at = ? WHERE id = ?').run(new Date().toISOString(), id);
      await processRetryQueue();
      expect(statuses()).toEqual([503, 200]);
      expect(get(id).status).toBe('synced');
    });

    it('that gets a 401 stays failed and is not repeated', async () => {
      const id = put(memoryPayload(storedNotice()));
      answers[MEMORIES] = 401;
      await processRetryQueue();
      await processRetryQueue();
      expect(statuses()).toEqual([401]);
      expect(get(id)).toMatchObject({ status: 'failed', last_error: 'HTTP 401', payload: memoryPayload(sentNotice()) });
    });

    it('is not given to a waiting notice that fails with 400 in the fixed form', async () => {
      const id = put(memoryPayload(storedNotice()), { status: 'pending', attempts: 0, last_error: null });
      answers[MEMORIES] = 400;
      await processRetryQueue();
      await processRetryQueue();
      expect(statuses()).toEqual([400]);
      expect(get(id)).toMatchObject({ status: 'failed', attempts: 1, payload: memoryPayload(sentNotice()) });
    });

    it('neither sends nor keeps text that is stored with the notice', async () => {
      const id = put(memoryPayload(storedNotice({
        content: 'quartz lantern',
        tags: ['umbra'],
        source: 'cli:walnut',
        metadata: { nimbus: 'cobalt' },
        remark: 'indigo',
      })));
      answers[MEMORIES] = 400;
      await processRetryQueue();
      expect(requests).toHaveLength(1);
      const stray = /quartz|lantern|umbra|walnut|nimbus|cobalt|indigo|remark/;
      expect(JSON.stringify(requests)).not.toMatch(stray);
      expect(get(id).payload).not.toMatch(stray);
      expect(recordOf(get(id)).deleted_at).toBe('2026-01-04T03:04:05.000Z');
    });

    it('comes after the rows that are due, within one budget', async () => {
      const notices = [1, 2, 3].map((i) => put(memoryPayload(storedNotice({ external_id: uuid(i) }))));
      const due = { status: 'pending', last_error: null };
      put(auditPayload(), due);
      put(auditPayload(), due);

      expect((await processRetryQueue({ maxRows: 3 })).processed).toBe(3);
      expect(requests.map((r) => r.path)).toEqual([AUDIT, AUDIT, MEMORIES]);
      expect(notices.map((id) => get(id).status)).toEqual(['synced', 'failed', 'failed']);

      expect((await processRetryQueue({ maxRows: 3 })).processed).toBe(2);
      expect(notices.map((id) => get(id).status)).toEqual(['synced', 'synced', 'synced']);
    });

    it('reaches 25 notices at 10 per pass, each once', async () => {
      const uuids = Array.from({ length: 25 }, (_, i) => uuid(i));
      for (const external_id of uuids) put(memoryPayload(storedNotice({ external_id })));
      for (let pass = 0; pass < 3; pass++) await processRetryQueue();
      expect(requests.map((r) => r.body.memories[0].external_id)).toEqual(uuids);
      expect(new Set(statuses())).toEqual(new Set([200]));
    });

    it('is not made when the memory is stored locally: the row is removed', async () => {
      storeMemory();
      const stored = put(memoryPayload(storedNotice()));
      const other = put(memoryPayload(storedNotice({ external_id: uuid(7) })));
      const result = await processRetryQueue();
      expect(requests.map((r) => r.body.memories[0].external_id)).toEqual([uuid(7)]);
      expect(exists(stored)).toBe(false);
      expect(get(other).status).toBe('synced');
      expect(result).toEqual({ processed: 2, succeeded: 1, failed: 0, permanentlyFailed: 0 });
    });

    describe('is not made for a row that SQLite finds but that is no usable notice when parsed', () => {
      // SQLite reads the first of two equal keys, JSON.parse the last one.
      const twice = (last: unknown) =>
        memoryPayload(0).replace('"record":0', `"record":${JSON.stringify(storedNotice()).slice(0, -1)},${JSON.stringify(last).slice(1)}`);
      it.each([
        ['an ordinary memory', twice(ordinaryMemory())],
        ['a notice with a title', twice(storedNotice({ title: 'Harbour' }))],
        ['a number as id', twice(storedNotice({ external_id: 7 }))],
        ['an empty id', twice(storedNotice({ external_id: '' }))],
        ['a no-break space as id', memoryPayload(storedNotice({ external_id: '\u00a0' }))],
        ['another kind', memoryPayload(storedNotice()).replace('"kind":"memory"', '"kind":"memory","kind":"graph"')],
        // SQLite stops at the NUL, JSON.parse throws.
        ['text after a NUL', `${memoryPayload(storedNotice())}\u0000tail`],
      ])('%s', async (_what, payload) => {
        const id = put(payload, daysAgo(8));
        const before = get(id);
        const next = put(memoryPayload(storedNotice({ external_id: uuid(7) })));

        const result = await processRetryQueue();
        expect(requests.map((r) => r.body.memories?.[0].external_id)).toEqual([uuid(7)]);
        expect(get(next).status).toBe('synced');
        expect(result).toEqual({ processed: 2, succeeded: 1, failed: 0, permanentlyFailed: 0 });
        // Only the error text changes. The row is not picked again and has its normal age limit.
        expect(get(id)).toEqual({ ...before, last_error: 'HTTP 400 (not a delete notice)' });
        expect((await processRetryQueue()).processed).toBe(0);
        expect(purgeOldEntries()).toBe(1);
        expect(exists(id)).toBe(false);
      });

      it('and the row stays failed when its new error cannot be stored', async () => {
        const id = put(twice(ordinaryMemory()));
        const before = get(id);
        getDatabase().exec(`CREATE TRIGGER no_error_text BEFORE UPDATE OF last_error ON sync_queue
          BEGIN SELECT RAISE(ABORT, 'not stored'); END`);
        await expect(processRetryQueue()).rejects.toThrow('not stored');
        expect(requests).toEqual([]);
        expect(get(id)).toMatchObject({ status: 'failed', last_error: 'HTTP 400', payload: before.payload });
      });
    });
  });

  describe('while the request is on its way', () => {
    it('the row is not sent by a second pass', async () => {
      const id = put(memoryPayload(storedNotice()));
      let second: Promise<unknown> | undefined;
      onRequest = () => { second ??= processRetryQueue(); };
      await processRetryQueue();
      expect(await second).toEqual({ processed: 0, succeeded: 0, failed: 0, permanentlyFailed: 0 });
      expect(requests).toHaveLength(1);
      expect(get(id).status).toBe('synced');
    });

    it('the size cap drops the row before an older waiting row', async () => {
      const waiting = put(auditPayload(), { status: 'pending', last_error: null, ...later(), ...daysAgo(5) });
      const notice = put(memoryPayload(storedNotice()), daysAgo(2));
      let dropped = 0;
      onRequest = () => { dropped = enforceQueueCap(1); };
      const result = await processRetryQueue();
      expect(dropped).toBe(1);
      expect([waiting, notice].map(exists)).toEqual([true, false]);
      expect(result).toEqual({ processed: 1, succeeded: 0, failed: 0, permanentlyFailed: 0 });
    });

    it('the purge leaves the row although it is 8 days old', async () => {
      const id = put(memoryPayload(storedNotice()), daysAgo(8));
      let purged: number | undefined;
      onRequest = () => { purged = purgeOldEntries(); };
      await processRetryQueue();
      expect(purged).toBe(0);
      expect(get(id)).toMatchObject({ status: 'synced', attempts: 2 });
    });

    it.each([
      ['200', 'the lease went to another worker', `lease_token = 'other'`],
      ['400', 'the lease went to another worker', `lease_token = 'other'`],
      ['503', 'the lease went to another worker', `lease_token = 'other'`],
      ['200', 'the status changed', `status = 'synced'`],
      ['400', 'the status changed', `status = 'synced'`],
      ['503', 'the status changed', `status = 'synced'`],
    ])('a %s changes nothing when %s', async (answer, _what, change) => {
      const notice = put(memoryPayload(storedNotice()));
      const waiting = put(memoryPayload(storedNotice({ external_id: uuid(7) })), { status: 'pending', last_error: null });
      answers[MEMORIES] = Number(answer);
      const during: Row[] = [];
      onRequest = () => {
        // The waiting row is sent first, then the failed notice.
        const id = requests.length === 1 ? waiting : notice;
        getDatabase().prepare(`UPDATE sync_queue SET ${change} WHERE id = ?`).run(id);
        during.push(get(id));
      };
      const result = await processRetryQueue();
      expect(requests).toHaveLength(2);
      expect([waiting, notice].map(get)).toEqual(during);
      expect(result).toEqual({ processed: 2, succeeded: 0, failed: 0, permanentlyFailed: 0 });
    });
  });

  describe('rows that do not get it', () => {
    it('keep every column, and the notice next to them is still sent', async () => {
      const ids = [
        put(memoryPayload(ordinaryMemory())),
        put(memoryPayload(storedNotice()), { last_error: 'HTTP 402' }),
        put(memoryPayload(storedNotice()), { last_error: 'HTTP 401' }),
        put(memoryPayload(storedNotice()), { last_error: 'HTTP 403' }),
        put(memoryPayload(storedNotice()), { last_error: 'HTTP 4000' }),
        put(memoryPayload(storedNotice()), { status: 'synced', last_error: null }),
        put(memoryPayload(storedNotice()), { status: 'pending', last_error: null, ...later() }),
        put(memoryPayload(storedNotice()), {
          lease_owner: 'other',
          lease_token: 'token',
          lease_expires_at: new Date(Date.now() + 60_000).toISOString(),
        }),
        put(memoryPayload(storedNotice({ deleted_at: null }))),
        put(memoryPayload(storedNotice({ deleted_at: '' }))),
        put(memoryPayload(storedNotice({ deleted_at: 7 }))),
        put(memoryPayload(storedNotice({ title: 'Harbour' }))),
        put(memoryPayload(storedNotice({ title: null }))),
        put(memoryPayload(storedNotice({ title: '\u0000' }))),
        ...['', '   ', '\t\n', null, undefined, 7].map((external_id) => put(memoryPayload(storedNotice({ external_id })))),
        put(JSON.stringify({ kind: 'graph', entry: { record: storedNotice() } })),
        put(auditPayload()),
        put(JSON.stringify({ kind: 'quarantine', check: 'stored-values', entry: { original_content: 'text' } })),
        put(memoryPayload(null)),
        put(JSON.stringify(storedNotice())),
        put(memoryPayload(storedNotice()).replace('"kind"', 'kind')),
        put('{"kind":"memory","entry":{"record":{"title":""'),
        put(`${'['.repeat(5000)}${']'.repeat(5000)}`),
        ...['not json', '[1,2]', '7', 'null', ''].map((payload) => put(payload)),
      ];
      const before = ids.map(get);
      const good = put(memoryPayload(storedNotice()));

      await processRetryQueue({ maxRows: 100 });
      expect(ids.map(get)).toEqual(before);
      expect(statuses()).toEqual([200]);
      expect(get(good).status).toBe('synced');
    });

    it('include every row when Cloud is not configured', async () => {
      const ids = [
        put(memoryPayload(storedNotice())),
        put(memoryPayload(storedNotice()), { status: 'pending', last_error: null }),
      ];
      const before = ids.map(get);
      setCloudConfig({ cloudEnabled: false });
      await processRetryQueue();
      expect(requests).toEqual([]);
      expect(ids.map(get)).toEqual(before);
    });
  });

  describe('the claim', () => {
    /** Run `body`; `hook` is called once, when a statement that matches is prepared. */
    async function atStatement(pattern: RegExp, hook: () => void, body: () => Promise<unknown>): Promise<void> {
      const db = getDatabase();
      const prepare = db.prepare;
      let called = false;
      db.prepare = ((sql: string) => {
        if (!called && pattern.test(sql)) {
          called = true;
          hook();
        }
        return prepare.call(db, sql);
      }) as unknown as typeof db.prepare;
      try {
        await body();
      } finally {
        db.prepare = prepare;
      }
      expect(called).toBe(true);
    }
    const FIRST_LOOK = /^\s*SELECT id, payload, attempts\s+FROM sync_queue\s+WHERE status = 'failed'/;
    const NOTICE_LEASE = /^\s*UPDATE sync_queue SET lease_owner = \?, lease_token = \?, lease_expires_at = \? WHERE id = \?\s*$/;
    const NOTICE_REMOVAL = /^\s*DELETE FROM sync_queue\s+WHERE id = \?/;

    /** A second connection that does not wait for a lock. */
    function secondConnection(): ReturnType<typeof getDatabase> {
      const db = getDatabase();
      const other = new (db.constructor as new (path: string) => typeof db)(join(dir, 'memories.db'));
      other.pragma('busy_timeout = 0');
      return other;
    }

    it.each([1, 2])('gives way to a row that became due since the first question, with maxRows %i', async (maxRows) => {
      const id = put(memoryPayload(storedNotice()));
      const before = get(id);
      let due = 0;
      await atStatement(
        FIRST_LOOK,
        () => { due = put(auditPayload(), { status: 'pending', last_error: null }); },
        () => processRetryQueue({ maxRows }),
      );
      expect(requests.map((r) => r.path)).toEqual([AUDIT, MEMORIES].slice(0, maxRows));
      expect(get(due).status).toBe('synced');
      if (maxRows === 1) expect(get(id)).toEqual(before);
      else expect(get(id).status).toBe('synced');
    });

    it('is not held up by a due row that another worker has', async () => {
      const id = put(memoryPayload(storedNotice()));
      const held = put(auditPayload(), {
        status: 'pending',
        last_error: null,
        lease_token: 'other',
        lease_expires_at: new Date(Date.now() + 60_000).toISOString(),
      });
      const before = get(held);
      await processRetryQueue();
      expect(requests.map((r) => r.path)).toEqual([MEMORIES]);
      expect(get(id).status).toBe('synced');
      expect(get(held)).toEqual(before);
    });

    it('holds the write lock until the lease is committed', async () => {
      const id = put(memoryPayload(storedNotice()));
      const other = secondConnection();
      try {
        await atStatement(
          NOTICE_LEASE,
          () => expect(() => other.prepare('UPDATE sync_queue SET attempts = 9').run()).toThrow(/locked/),
          () => processRetryQueue(),
        );
      } finally {
        other.close();
      }
      expect(statuses()).toEqual([200]);
      expect(get(id)).toMatchObject({ status: 'synced', attempts: 2 });
    });

    it('completes with a competing writer when there is no notice to claim', async () => {
      put(memoryPayload(storedNotice()), { last_error: 'HTTP 402' });
      getDatabase().pragma('busy_timeout = 0');
      const other = secondConnection();
      try {
        other.prepare('BEGIN IMMEDIATE').run();
        expect(await processRetryQueue()).toEqual({ processed: 0, succeeded: 0, failed: 0, permanentlyFailed: 0 });
      } finally {
        other.close();
      }
    });

    it('takes a notice again when the worker that had it stopped before sending', async () => {
      const id = put(memoryPayload(storedNotice()), {
        lease_owner: 'other',
        lease_token: 'token',
        lease_expires_at: new Date(Date.now() - 1).toISOString(),
      });
      await processRetryQueue();
      expect(statuses()).toEqual([200]);
      expect(get(id)).toMatchObject({ status: 'synced', attempts: 2, lease_token: null });
    });

    it.each([
      ['the lease went to another worker', `lease_token = 'other'`],
      ['the status changed', `status = 'synced'`],
    ])('that is lost keeps the row and sends nothing while the memory is stored: %s', async (_what, change) => {
      const id = put(memoryPayload(storedNotice()));
      storeMemory();
      let changed: Row | undefined;
      await atStatement(
        NOTICE_REMOVAL,
        () => {
          getDatabase().prepare(`UPDATE sync_queue SET ${change} WHERE id = ?`).run(id);
          changed = get(id);
        },
        () => processRetryQueue(),
      );
      expect(requests).toEqual([]);
      expect(get(id)).toEqual(changed);
    });

    it('takes a notice whose text is not valid UTF-8 like any other', async () => {
      const id = put(memoryPayload(storedNotice()));
      const bytes = Buffer.from(memoryPayload(storedNotice({ project: '~' })), 'utf8');
      bytes[bytes.indexOf('~')] = 0xff;
      getDatabase().prepare('UPDATE sync_queue SET payload = CAST(? AS TEXT) WHERE id = ?').run(bytes, id);
      await processRetryQueue();
      expect(statuses()).toEqual([200]);
      expect(get(id).status).toBe('synced');
    });

    it.each([
      ['a waiting row', { status: 'pending', last_error: null }],
      ['a failed notice', {}],
    ])('of %s sends nothing when its commit fails', async (_name, over) => {
      const id = put(memoryPayload(storedNotice()), over);
      const before = get(id);
      // A deferred foreign key that a trigger breaks: the UPDATE succeeds, its commit does not.
      for (const sql of [
        'CREATE TABLE parent (id INTEGER PRIMARY KEY)',
        'CREATE TABLE child (p INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)',
        `CREATE TRIGGER no_commit AFTER UPDATE OF lease_token ON sync_queue
         BEGIN INSERT INTO child VALUES (99); END`,
      ]) getDatabase().prepare(sql).run();

      if (before.status === 'pending') expect(() => claimRetryBatch(1)).toThrow(/FOREIGN KEY/);
      await expect(processRetryQueue()).rejects.toThrow(/FOREIGN KEY/);
      expect(requests).toEqual([]);
      expect(get(id)).toEqual(before);
    });
  });

  describe('purge', () => {
    it('keeps an old notice whose attempt is still to come, and the next pass sends it', async () => {
      const notice = put(memoryPayload(storedNotice()), daysAgo(8));
      const before = get(notice);
      const others = [
        put(memoryPayload(ordinaryMemory()), daysAgo(8)),
        put(memoryPayload(storedNotice()), { ...daysAgo(8), last_error: 'HTTP 402' }),
        put(memoryPayload(storedNotice()), { ...daysAgo(8), status: 'pending', last_error: null }),
        put(memoryPayload(storedNotice()), { ...daysAgo(8), status: 'synced', last_error: null }),
      ];
      expect(purgeOldEntries()).toBe(4);
      expect(others.map(exists)).toEqual([false, false, false, false]);
      expect(get(notice)).toEqual(before);

      await processRetryQueue();
      expect(statuses()).toEqual([200]);
      expect(get(notice).status).toBe('synced');
    });

    it('deletes old rows without an error, without these fields or without valid JSON', () => {
      const ids = [
        put(memoryPayload(storedNotice()), { ...daysAgo(8), last_error: null }),
        put(auditPayload(), { ...daysAgo(8), last_error: null }),
        ...[auditPayload(), memoryPayload({}), memoryPayload(null), '{}', '{"kind":"memory"}', 'null', '7', 'not json', '']
          .map((payload) => put(payload, daysAgo(8))),
        ...['', '\t', null, undefined].map((external_id) => put(memoryPayload(storedNotice({ external_id })), daysAgo(8))),
      ];
      expect(purgeOldEntries()).toBe(ids.length);
      expect(ids.some(exists)).toBe(false);
    });

    it('deletes an old notice that failed in the fixed form', async () => {
      const id = put(memoryPayload(storedNotice()), daysAgo(8));
      answers[MEMORIES] = 400;
      await processRetryQueue();
      expect(get(id).status).toBe('failed');
      expect(purgeOldEntries()).toBe(1);
      expect(exists(id)).toBe(false);
    });

    it.each([
      ['Cloud is off', { cloudEnabled: false }],
      ['there is no key', { cloudApiKey: '' }],
    ])('deletes by age alone when %s', (_name, config) => {
      setCloudConfig(config);
      const id = put(memoryPayload(storedNotice()), daysAgo(8));
      const recent = put(memoryPayload(storedNotice()));
      const before = get(recent);
      expect(purgeOldEntries()).toBe(1);
      expect(exists(id)).toBe(false);
      expect(get(recent)).toEqual(before);
    });
  });

  describe('the size cap', () => {
    it.each([
      ['before a pass', async () => {}],
      ['after a purge', async () => { purgeOldEntries(); }],
      ['after a pass in which the notices fail again', async () => {
        answers = { [MEMORIES]: 400, [AUDIT]: 503 };
        await processRetryQueue();
        expect(statuses()).toEqual([503, 400, 400, 400]);
      }],
    ])('drops the oldest failed notice first: %s', async (_name, prepare) => {
      const waiting = put(auditPayload(), { status: 'pending', last_error: null, ...later(), ...daysAgo(5) });
      const notices = [1, 2, 3].map((i) =>
        put(memoryPayload(storedNotice({ external_id: uuid(i) })), daysAgo(5 - i)));
      const recoverable = put(auditPayload(), { last_error: 'HTTP 503', ...daysAgo(1) });
      await prepare();

      expect(enforceQueueCap(4)).toBe(1);
      expect([waiting, ...notices, recoverable].map(exists)).toEqual([true, false, true, true, true]);
    });

    it('ranks a notice that waits after a temporary error like any waiting row', async () => {
      const waiting = put(auditPayload(), { status: 'pending', last_error: null, ...later(), ...daysAgo(5) });
      const notice = put(memoryPayload(storedNotice()), daysAgo(2));
      answers[MEMORIES] = 503;
      await processRetryQueue();
      expect(get(notice).status).toBe('pending');
      expect(enforceQueueCap(1)).toBe(1);
      expect([waiting, notice].map(exists)).toEqual([false, true]);
    });
  });
});
