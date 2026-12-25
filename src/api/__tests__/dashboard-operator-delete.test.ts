/**
 * The dashboard delete acts as the operator, and the answer matches what
 * happened to the row: 200 when it is gone, 403 with the reason when the delete
 * was refused, 404 when there is no such memory.
 *
 * Fake-Express, temporary database, isolated HOME, no network: fetch is replaced
 * and the cloud dispatch is stubbed at its module boundary. The deny path mocks
 * checkAccess so that a refusal can be forced on the operator's own delete.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import Database from 'better-sqlite3';

// The first case also loads and compiles the modules, which is slow on a cold cache.
jest.setTimeout(30_000);

type Handler = (req: any, res: any, next: (err?: unknown) => void) => unknown;

function createFakeApp() {
  const routes = {
    get: new Map<string, Handler[]>(),
    post: new Map<string, Handler[]>(),
    patch: new Map<string, Handler[]>(),
    delete: new Map<string, Handler[]>(),
  };
  return {
    app: {
      get(route: string, ...handlers: Handler[]) { routes.get.set(route, handlers); },
      post(route: string, ...handlers: Handler[]) { routes.post.set(route, handlers); },
      patch(route: string, ...handlers: Handler[]) { routes.patch.set(route, handlers); },
      delete(route: string, ...handlers: Handler[]) { routes.delete.set(route, handlers); },
    },
    routes,
  };
}

async function invokeHandlers(handlers: Handler[], req: Record<string, unknown> = {}) {
  const res: {
    statusCode: number;
    body: unknown;
    status: (code: number) => typeof res;
    json: (payload: unknown) => typeof res;
  } = {
    statusCode: 200,
    body: undefined,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(payload: unknown) {
      this.body = payload;
      return this;
    },
  };

  for (const handler of handlers) {
    let nextCalled = false;
    await handler(
      { params: {}, query: {}, body: {}, get: () => undefined, ...req },
      res,
      (err?: unknown) => {
        if (err) throw err;
        nextCalled = true;
      },
    );
    if (res.body !== undefined) break;
    if (handler.length >= 3 && !nextCalled) break;
  }
  return res;
}

const passGuard = () => (_req: unknown, _res: unknown, next: (err?: unknown) => void) => next();

const FORCED_DENIAL = 'forced denial (test)';

interface SetupOptions {
  denyDeletes?: boolean;
  /** Cloud sync licensed and configured, both dispatches recorded, not sent. */
  cloud?: boolean;
  /** Use the shipped Iron Dome guard instead of a pass-through. */
  realGuard?: boolean;
}

async function setup(opts: SetupOptions = {}) {
  if (opts.denyDeletes) {
    jest.unstable_mockModule('../../defence/trust/access-control.js', () => ({
      checkAccess: (_m: unknown, _s: unknown, op: string) => (
        op === 'read' || op === 'write'
          ? { canRead: true, canWrite: true, canDelete: false, writeRequiresQuarantine: false, reason: 'test allow' }
          : { canRead: false, canWrite: false, canDelete: false, writeRequiresQuarantine: false, reason: FORCED_DENIAL }
      ),
    }));
  }
  let cloudSyncOn = false; // turned on once the memory is seeded
  if (opts.cloud) {
    const gate = await import('../../license/gate.js');
    const { isFeatureEnabled } = gate;
    jest.unstable_mockModule('../../license/gate.js', () => ({
      ...gate,
      isFeatureEnabled: (feature: Parameters<typeof isFeatureEnabled>[0]) => (
        (feature === 'cloud_sync' && cloudSyncOn) || isFeatureEnabled(feature)
      ),
    }));
    jest.resetModules();
  }
  const initModule = await import('../../database/init.js');
  initModule.closeDatabase();
  // A file, so that a second connection can tell what has been committed.
  const dbPath = join(process.env.HOME!, 'memories.db');
  initModule.initDatabase(dbPath);
  const storeModule = await import('../../memory/store.js');
  const routeModule = await import('../routes/memories.js');
  const { app, routes } = createFakeApp();
  routeModule.registerMemoryRoutes(app as never, {
    requireNotLocked: passGuard(),
    requireIronDomeAction: opts.realGuard
      ? (await import('../iron-dome-route-guard.js')).createIronDomeRouteGuard
      : () => passGuard(),
  });
  const db = initModule.getDatabase();
  // A row owned by some other writer — the dashboard operator owns nothing.
  const memory = storeModule.addMemory(
    { title: 'operator target', content: 'a perfectly ordinary memory', project: 'patrol' },
    undefined,
    { type: 'cli', identifier: 'mcp' },
  );
  const memoryRow = () => db.prepare('SELECT id FROM memories WHERE id = ?').get(memory.id);
  const quarantineCount = () => (db.prepare(
    'SELECT COUNT(*) AS n FROM quarantine WHERE original_title = ?',
  ).get('operator target') as { n: number }).n;

  const { processExtractionResult } = await import('../../graph/resolve.js');
  processExtractionResult({
    entities: [
      { name: 'operator-target-service', type: 'tool' },
      { name: 'operator-target-queue', type: 'tool' },
    ],
    triples: [{ subject: 'operator-target-service', predicate: 'uses', object: 'operator-target-queue', confidence: 0.9 }],
  }, memory.id);

  // Every publication, in order, with whether another connection can still read
  // the memory at that moment: false means the delete has been committed.
  const published: Array<{ step: string; stillReadable: boolean }> = [];
  const record = (step: string) => {
    const other = new Database(dbPath, { readonly: true });
    try {
      const row = other.prepare('SELECT id FROM memories WHERE id = ?').get(memory.id);
      published.push({ step, stillReadable: row !== undefined });
    } finally {
      other.close();
    }
  };
  const { memoryEvents } = await import('../events.js');
  memoryEvents.onMemoryEvent((event) => record(event.type));

  if (opts.cloud) {
    // The store loads its outbox modules with require, hence doMock.
    const memorySync = await import('../../cloud/memory-sync.js');
    const graphSync = await import('../../cloud/graph-sync.js');
    jest.doMock('../../cloud/memory-sync.js', () => ({
      ...memorySync,
      dispatchMemoryOutboxBestEffort: () => record('dispatch memory'),
    }));
    jest.doMock('../../cloud/graph-sync.js', () => ({
      ...graphSync,
      dispatchGraphOutboxBestEffort: () => record('dispatch graph'),
    }));
    const { setCloudConfig } = await import('../../cloud/config.js');
    setCloudConfig({ cloudEnabled: true, cloudApiKey: 'sc_test_key_not_real', cloudBaseUrl: 'https://example.invalid' });
    cloudSyncOn = true;
  }

  /** Everything a delete touches, for whole-state comparison. */
  const stored = () => Object.fromEntries(
    ['memories', 'memory_entities', 'triples', 'entities', 'quarantine', 'sync_queue', 'events', 'defence_audit', 'ledger_meta', 'ledger_marker']
      .map((table) => [table, db.prepare(`SELECT * FROM ${table} ORDER BY rowid`).all()]),
  );
  const count = (table: string) => (db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n;
  /** From here on the memory's delete runs, but the COMMIT that holds it fails. */
  const makeCommitFail = () => {
    db.exec('CREATE TABLE commit_blocker (memory_id INTEGER REFERENCES memories(id) DEFERRABLE INITIALLY DEFERRED)');
    db.prepare('INSERT INTO commit_blocker VALUES (?)').run(memory.id);
  };
  return {
    routes, db, dbPath, memory, memoryRow, quarantineCount, published, stored, count, makeCommitFail,
    deleteMemory: storeModule.deleteMemory, memoryEvents,
  };
}

/** Fail `lost` audit writes, then return what the note tests need. */
async function loseAuditRows(lost: number) {
  const ledger = await import('../../defence/ledger/index.js');
  const { logAudit } = await import('../../defence/audit/logger.js');
  const append = () => logAudit({
    memory_id: null, project: null, timestamp: new Date().toISOString(),
    source_type: 'cli', source_identifier: 'note-test', trust_score: 0.9, sensitivity_level: 'INTERNAL',
    firewall_result: 'ALLOW', operation: 'write', anomaly_score: 0, threat_indicators: '[]', blocked_patterns: '[]',
    reason: 'note test', fragmentation_score: null, pipeline_duration_ms: null,
  });
  const logged = jest.spyOn(console, 'error').mockImplementation(() => {});
  ledger.__setLedgerFaultForTests(() => { throw new Error('audit write failed (test)'); });
  for (let i = 0; i < lost; i++) append();
  ledger.__setLedgerFaultForTests(null);
  logged.mockRestore();
  return {
    append,
    verify: ledger.verifyLedger,
    /** events_lost of every lost-coverage marker. */
    lostCoverage: (db: Database.Database): number[] => (
      db.prepare("SELECT payload FROM ledger_marker WHERE kind = 'lost-coverage' ORDER BY seq").all() as { payload: string }[]
    ).map((row) => (JSON.parse(row.payload) as { events_lost: number }).events_lost),
  };
}

describe('dashboard operator delete', () => {
  const ENV = ['HOME', 'SHIELDCORTEX_CONFIG_DIR', 'SHIELDCORTEX_HOST_ID', 'SHIELDCORTEX_AGENT_ID'];
  const savedEnv = new Map(ENV.map((name) => [name, process.env[name]]));
  const originalFetch = globalThis.fetch;
  const fetchSpy = jest.fn<typeof fetch>(async () => { throw new Error('no network in tests'); });
  let isolatedHome: string;

  beforeEach(() => {
    jest.resetModules();
    isolatedHome = mkdtempSync(join(tmpdir(), 'sc-opdel-'));
    process.env.HOME = isolatedHome;
    process.env.SHIELDCORTEX_CONFIG_DIR = join(isolatedHome, 'cfg');
    process.env.SHIELDCORTEX_HOST_ID = 'default-host';
    process.env.SHIELDCORTEX_AGENT_ID = 'default-agent';
    fetchSpy.mockClear();
    globalThis.fetch = fetchSpy;
  });

  afterEach(async () => {
    const initModule = await import('../../database/init.js');
    initModule.closeDatabase();
    // resetModules does not drop a registered mock — unregister them so that
    // nothing leaks into the next test.
    jest.unstable_unmockModule('../../defence/trust/access-control.js');
    jest.unstable_unmockModule('../../license/gate.js');
    jest.dontMock('../../cloud/memory-sync.js');
    jest.dontMock('../../cloud/graph-sync.js');
    jest.restoreAllMocks();
    globalThis.fetch = originalFetch;
    jest.resetModules();
    for (const [name, value] of savedEnv) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    rmSync(isolatedHome, { recursive: true, force: true });
  });

  describe('DELETE /api/memories/:id', () => {
    it('deletes an existing memory owned by another writer: 200 and gone', async () => {
      const { routes, memory, memoryRow } = await setup();
      const res = await invokeHandlers(routes.delete.get('/api/memories/:id')!, {
        params: { id: String(memory.id) },
      });
      expect(res.statusCode).toBe(200);
      expect(res.body).toEqual({ success: true });
      expect(memoryRow()).toBeUndefined();
    });

    it('a missing id is 404', async () => {
      const { routes } = await setup();
      const res = await invokeHandlers(routes.delete.get('/api/memories/:id')!, {
        params: { id: '999999' },
      });
      expect(res.statusCode).toBe(404);
      expect(res.body).toEqual({ error: 'Memory not found' });
    });

    it('a denied delete is 403 with the reason', async () => {
      const { routes, memory, memoryRow } = await setup({ denyDeletes: true });
      const res = await invokeHandlers(routes.delete.get('/api/memories/:id')!, {
        params: { id: String(memory.id) },
      });
      expect(res.statusCode).toBe(403);
      expect(res.body).toEqual({ error: 'Delete denied', reason: FORCED_DENIAL });
      expect(memoryRow()).toBeDefined();
    });

    it('records the delete on the ledger as the dashboard operator', async () => {
      const { routes, db, memory } = await setup();
      await invokeHandlers(routes.delete.get('/api/memories/:id')!, {
        params: { id: String(memory.id) },
      });
      const rows = db.prepare(
        `SELECT source_type, source_identifier FROM defence_audit
         WHERE firewall_result = 'ALLOW' AND operation = 'delete' AND blocked_patterns = ?`,
      ).all(JSON.stringify([memory.id]));
      expect(rows).toEqual([{ source_type: 'user', source_identifier: `dashboard:delete:${memory.id}` }]);
    });

    it('publishes once, after the commit: memory dispatch, graph dispatch, event', async () => {
      const { routes, memory, published, count } = await setup({ cloud: true });
      const res = await invokeHandlers(routes.delete.get('/api/memories/:id')!, {
        params: { id: String(memory.id) },
      });
      expect(res.statusCode).toBe(200);
      expect(published).toEqual([
        { step: 'dispatch memory', stillReadable: false },
        { step: 'dispatch graph', stillReadable: false },
        { step: 'memory_deleted', stillReadable: false },
      ]);
      expect(count('sync_queue')).toBe(2);
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it('no other write fits between the read and the delete', async () => {
      const { routes, db, dbPath, memory, memoryRow } = await setup();
      const other = new Database(dbPath, { timeout: 0 });
      let writeResult = 'not attempted';
      // The access check of the delete prepares this statement after the route
      // has read the memory and before the row is deleted.
      const prepare = db.prepare.bind(db);
      db.prepare = ((sql: string) => {
        if (writeResult === 'not attempted' && sql.startsWith('SELECT id, source, sensitivity_level FROM memories')) {
          try {
            other.prepare('UPDATE memories SET content = ? WHERE id = ?').run('edited meanwhile', memory.id);
            writeResult = 'written';
          } catch (error) {
            writeResult = (error as { code: string }).code;
          }
        }
        return prepare(sql);
      }) as typeof db.prepare;
      try {
        const res = await invokeHandlers(routes.delete.get('/api/memories/:id')!, {
          params: { id: String(memory.id) },
        });
        expect(writeResult).toBe('SQLITE_BUSY');
        expect(res.statusCode).toBe(200);
      } finally {
        db.prepare = prepare as typeof db.prepare;
        other.close();
      }
      expect(memoryRow()).toBeUndefined();
    });
  });

  it('the quarantine route keeps a pending copy and records its own delete source', async () => {
    const { routes, db, memory } = await setup();
    const lastAudit = (db.prepare('SELECT MAX(id) AS id FROM defence_audit').get() as { id: number }).id;
    const res = await invokeHandlers(routes.post.get('/api/memories/:id/quarantine')!, {
      params: { id: String(memory.id) },
      body: { reason: 'manual test' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual({ success: true, quarantined: memory.id });
    expect(db.prepare(
      `SELECT original_title, original_content, source_type, source_identifier, reason, project, status, firewall_result
       FROM quarantine`,
    ).all()).toEqual([{
      original_title: 'operator target',
      original_content: 'a perfectly ordinary memory',
      source_type: 'dashboard',
      source_identifier: 'brain-control',
      reason: 'manual test',
      project: 'patrol',
      status: 'pending',
      firewall_result: 'QUARANTINE',
    }]);
    expect(db.prepare('SELECT source_type, source_identifier FROM defence_audit WHERE id > ?').all(lastAudit)).toEqual([
      { source_type: 'api', source_identifier: `dashboard:quarantine-delete:${memory.id}` },
    ]);
  });

  describe('the delete route', () => {
    const route = '/api/memories/:id';

    it('a failed commit is 500, publishes nothing and leaves everything stored as it was', async () => {
      const { routes, memory, memoryRow, quarantineCount, published, stored, count, makeCommitFail } = await setup({ cloud: true });
      makeCommitFail();
      const before = stored();
      expect(count('memory_entities')).toBeGreaterThanOrEqual(2);
      expect(count('triples')).toBeGreaterThanOrEqual(1);

      const res = await invokeHandlers(routes.delete.get(route)!, { params: { id: String(memory.id) } });

      expect(res.statusCode).toBe(500);
      expect(res.body).toEqual({ error: 'FOREIGN KEY constraint failed' });
      expect(published).toEqual([]);
      expect(fetchSpy).not.toHaveBeenCalled();
      expect(memoryRow()).toBeDefined();
      expect(quarantineCount()).toBe(0);
      expect(count('sync_queue')).toBe(0);
      // Graph links, entity counts, events and the audit ledger included.
      expect(stored()).toEqual(before);
    });

    it.each([
      ['the graph cleanup', 'BEFORE DELETE ON memory_entities'],
      ['the audit append', "BEFORE INSERT ON defence_audit WHEN NEW.operation = 'delete'"],
    ])('is 500 and changes nothing when SQLite ends the transaction during %s', async (_name, trigger) => {
      const { routes, db, memory, memoryRow, quarantineCount, published, stored, count } = await setup({ cloud: true });
      jest.spyOn(console, 'error').mockImplementation(() => {});
      db.exec(`CREATE TRIGGER end_transaction ${trigger} BEGIN SELECT RAISE(ROLLBACK, 'transaction ended (test)'); END`);
      const before = stored();
      expect(count('memory_entities')).toBeGreaterThanOrEqual(2);

      const res = await invokeHandlers(routes.delete.get(route)!, { params: { id: String(memory.id) } });

      expect(res.statusCode).toBe(500);
      expect(res.body).toEqual({ error: expect.stringContaining('SQLite ended the transaction') });
      expect(memoryRow()).toBeDefined();
      expect(quarantineCount()).toBe(0);
      expect(published).toEqual([]);
      expect(fetchSpy).not.toHaveBeenCalled();
      expect(stored()).toEqual(before);
      expect(db.inTransaction).toBe(false);
    });

    it('a refusal stores exactly one BLOCK row and nothing else', async () => {
      const { routes, db, memory, published, stored } = await setup({ denyDeletes: true });
      const { defence_audit: auditBefore, ledger_meta: _meta, ...before } = stored();
      const res = await invokeHandlers(routes.delete.get(route)!, { params: { id: String(memory.id) } });
      expect(res.statusCode).toBe(403);
      const { defence_audit: auditAfter, ledger_meta: _metaAfter, ...after } = stored();
      expect(after).toEqual(before);
      expect(auditAfter.slice(0, auditBefore.length)).toEqual(auditBefore);
      expect(auditAfter.slice(auditBefore.length)).toEqual([
        expect.objectContaining({ memory_id: memory.id, firewall_result: 'BLOCK', operation: 'delete', reason: `Access denied: ${FORCED_DENIAL}` }),
      ]);
      expect(published).toEqual([]);
      expect(db.inTransaction).toBe(false);
    });

    it.each([
      '1abc', '1.7', '1e3', '1 ', '1/x', '0', '-1', '01', '+1', '', '9007199254740992',
    ])('is 404 for the id token %j, without a read or a change', async (token) => {
      const { routes, db, memory, published, stored } = await setup();
      expect(memory.id).toBe(1);
      const before = stored();
      const prepare = jest.spyOn(db, 'prepare');
      const res = await invokeHandlers(routes.delete.get(route)!, { params: { id: token } });
      const statements = prepare.mock.calls.length;
      prepare.mockRestore();
      expect(res.statusCode).toBe(404);
      expect(res.body).toEqual({ error: 'Memory not found' });
      expect(stored()).toEqual(before);
      expect(published).toEqual([]);
      expect(statements).toBe(0);
    });

    it('a pending audit note outlives a failed commit and is then written once', async () => {
      const { routes, db, memory, makeCommitFail } = await setup();
      const ledger = await loseAuditRows(2);
      makeCommitFail();
      const request = () => invokeHandlers(routes.delete.get(route)!, { params: { id: String(memory.id) } });

      expect((await request()).statusCode).toBe(500);
      expect(ledger.lostCoverage(db)).toEqual([]);

      ledger.append();
      expect(ledger.lostCoverage(db)).toEqual([2]);
      ledger.append();
      expect(ledger.lostCoverage(db)).toEqual([2]);
      expect(ledger.verify(db).status).toBe('consistent');
    });

    it('a pending audit note is written once the delete has committed', async () => {
      const { routes, db, memory } = await setup();
      const ledger = await loseAuditRows(3);
      const res = await invokeHandlers(routes.delete.get(route)!, { params: { id: String(memory.id) } });
      expect(res.statusCode).toBe(200);
      expect(ledger.lostCoverage(db)).toEqual([3]);
      ledger.append();
      expect(ledger.lostCoverage(db)).toEqual([3]);
      expect(ledger.verify(db).status).toBe('consistent');
    });

    it('changes nothing when the Iron Dome guard refuses the action', async () => {
      const { routes, memory, memoryRow, quarantineCount, published } = await setup({ realGuard: true });
      const { activateIronDome, deactivateIronDome } = await import('../../defence/iron-dome/index.js');
      const request = () => invokeHandlers(routes.delete.get(route)!, {
        method: 'DELETE',
        path: route,
        params: { id: String(memory.id) },
      });

      activateIronDome('school');
      const row = memoryRow();
      const refused = await request();
      expect(refused.statusCode).toBe(409);
      expect(refused.body).toMatchObject({ code: 'IRON_DOME_CONFIRMATION_REQUIRED' });
      expect(row).toBeDefined();
      expect(memoryRow()).toEqual(row);
      expect(quarantineCount()).toBe(0);
      expect(published).toEqual([]);

      // Control: the same request goes through once the guard is off.
      deactivateIronDome();
      expect((await request()).statusCode).toBe(200);
      expect(memoryRow()).toBeUndefined();
    });

    it('still answers 200 when publishing the committed delete fails', async () => {
      const { routes, memory, memoryRow, memoryEvents, count } = await setup();
      const logged = jest.spyOn(console, 'error').mockImplementation(() => {});
      memoryEvents.onMemoryEvent(() => { throw new Error('listener failed (test)'); });
      const eventsBefore = count('events');
      const res = await invokeHandlers(routes.delete.get(route)!, { params: { id: String(memory.id) } });
      expect(res.statusCode).toBe(200);
      expect(memoryRow()).toBeUndefined();
      expect(count('events')).toBe(eventsBefore + 1);
      expect(logged).toHaveBeenCalledWith(
        '[shieldcortex] Publishing a committed delete failed:',
        expect.objectContaining({ message: 'listener failed (test)' }),
      );
    });
  });

  describe('deleteMemory', () => {
    it('refuses operator-delete without a source and keeps the row', async () => {
      const { db, deleteMemory, memory, memoryRow, published } = await setup();
      const denials: string[] = [];
      // @ts-expect-error operator-delete requires a source at compile time too
      const deleted = deleteMemory(memory.id, undefined, {
        mode: 'operator-delete',
        onDenied: (reason: string) => { denials.push(reason); },
      });
      expect(deleted).toBe(false);
      expect(denials).toEqual([expect.stringContaining('only the dashboard operator')]);
      expect(memoryRow()).toBeDefined();
      expect(published).toEqual([]);
      expect(db.prepare(
        "SELECT source_type, source_identifier, operation FROM defence_audit WHERE memory_id = ? AND firewall_result = 'BLOCK'",
      ).all(memory.id)).toEqual([{ source_type: 'web', source_identifier: 'unattributed', operation: 'delete' }]);
    });

    it.each([
      ['a source that may not delete', { type: 'agent', identifier: 'some-agent' } as const],
      ['the operator', { type: 'user', identifier: 'dashboard:delete:999999' } as const],
    ])('operator-delete of an unknown id is false and changes nothing (%s)', async (_name, source) => {
      const { deleteMemory, published, stored } = await setup();
      const before = stored();
      const denials: string[] = [];
      expect(deleteMemory(999999, source, {
        mode: 'operator-delete',
        onDenied: (reason) => { denials.push(reason); },
      })).toBe(false);
      expect(denials).toEqual([]);
      expect(stored()).toEqual(before);
      expect(published).toEqual([]);
    });

    it('operator-delete decides on its first read: a row that appears later stays', async () => {
      const { db, deleteMemory, memory } = await setup();
      const newId = memory.id + 1000;
      const prepare = db.prepare.bind(db);
      let firstRead = true;
      db.prepare = ((sql: string) => {
        const statement = prepare(sql);
        if (!firstRead || !sql.startsWith('SELECT id, source, sensitivity_level FROM memories')) return statement;
        firstRead = false;
        return {
          get: (id: number) => {
            const row = statement.get(id);
            prepare("INSERT INTO memories (id, uuid, type, title, content) VALUES (?, 'late-row', 'short_term', 'late', 'late row')").run(newId);
            return row;
          },
        };
      }) as typeof db.prepare;
      try {
        expect(deleteMemory(newId, { type: 'agent', identifier: 'some-agent' }, { mode: 'operator-delete' })).toBe(false);
      } finally {
        db.prepare = prepare as typeof db.prepare;
      }
      expect(firstRead).toBe(false);
      expect(db.prepare('SELECT title FROM memories WHERE id = ?').get(newId)).toEqual({ title: 'late' });
    });

    it.each([
      ['without a source', undefined],
      ['as the owner', { type: 'cli', identifier: 'mcp' } as const],
    ])('without deferPublish publishes before it returns (%s)', async (_name, source) => {
      const { deleteMemory, memory, memoryRow, published, count } = await setup({ cloud: true });
      expect(deleteMemory(memory.id, source)).toBe(true);
      expect(memoryRow()).toBeUndefined();
      expect(published).toEqual([
        { step: 'dispatch memory', stillReadable: false },
        { step: 'dispatch graph', stillReadable: false },
        { step: 'memory_deleted', stillReadable: false },
      ]);
      expect(count('sync_queue')).toBe(2);
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it('without deferPublish lets a listener error reach the caller', async () => {
      const { deleteMemory, memory, memoryRow, memoryEvents } = await setup();
      memoryEvents.onMemoryEvent(() => { throw new Error('listener failed (test)'); });
      expect(() => deleteMemory(memory.id)).toThrow('listener failed (test)');
      expect(memoryRow()).toBeUndefined();
    });
  });
});
