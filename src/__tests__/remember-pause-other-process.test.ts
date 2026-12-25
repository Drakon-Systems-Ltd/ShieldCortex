/**
 * `remember` follows a Pause that another process sets, for example the
 * dashboard. The other process is a second connection to the same database file
 * that writes the control row. The clock stands still unless a test moves it, so
 * the control state read last stays in the cache for as long as a test wants.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import Database from 'better-sqlite3';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.SHIELDCORTEX_SKIP_EMBEDDINGS = '1';

let searches = 0;
/** What the other process does while the search runs. */
let duringSearch: (() => void) | undefined;
/** Real scores stay below the 0.9 from which a similar memory is updated. */
let bestScore: number | undefined;
/** What the other process does after the last question of `remember`, before `addMemory`. */
let duringFilter: (() => void) | undefined;
let cloudOn = false;
const gate = await import('../license/gate.js');
jest.unstable_mockModule('../license/gate.js', () => ({
  ...gate,
  isFeatureEnabled: (feature: Parameters<typeof gate.isFeatureEnabled>[0]) =>
    (cloudOn && feature === 'cloud_sync') || gate.isFeatureEnabled(feature),
}));
const filter = await import('../memory/save-filter.js');
jest.unstable_mockModule('../memory/save-filter.js', () => ({
  ...filter,
  shouldFilterMemory: (...args: Parameters<typeof filter.shouldFilterMemory>) => {
    duringFilter?.();
    return filter.shouldFilterMemory(...args);
  },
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
const store = await import('../memory/store.js');
jest.unstable_mockModule('../memory/store.js', () => ({
  ...store,
  searchMemoriesReadOnly: async (...args: Parameters<typeof store.searchMemoriesReadOnly>) => {
    searches++;
    const [first, ...rest] = await store.searchMemoriesReadOnly(...args);
    duringSearch?.();
    if (!first || bestScore === undefined) return first ? [first, ...rest] : [];
    return [{ ...first, relevanceScore: bestScore }, ...rest];
  },
}));

const { closeDatabase, getDatabase, initDatabase } = await import('../database/init.js');
const { executeRemember, rememberSchema } = await import('../tools/remember.js');
const { isPaused, resume } = await import('../api/control.js');
const { setCloudConfig } = await import('../cloud/config.js');

const PAUSED = { success: false, error: expect.stringContaining('Memory creation is currently paused.') };
const FIRST = { title: 'Kettle shelf', content: 'The kettle stands on the shelf beside the marbles in the kitchen.', project: 'openclaw' };
const NEXT = { title: 'Garden bench', content: 'The garden bench is under the old tree because it is cool there in summer.', project: 'openclaw' };

const rows = (): unknown[] => getDatabase().prepare('SELECT * FROM memories ORDER BY id').all();

/** Everything a stored memory leaves behind, in all tables that hold a part of it. */
const stored = (): Record<string, unknown[]> => ({
  memories: rows(),
  ...Object.fromEntries([
    ['links', 'SELECT * FROM memory_links'],
    ['entities', 'SELECT * FROM memory_entities'],
    ['fragments', 'SELECT * FROM fragmentation_entities'],
    ['events', "SELECT * FROM events WHERE type = 'memory_created'"],
    ['outbox', "SELECT * FROM sync_queue WHERE delivery_key LIKE 'memory:%' OR delivery_key LIKE 'graph:%'"],
  ].map(([name, sql]) => [name, getDatabase().prepare(sql).all()])),
});

/**
 * Follow the statements of this process. `beforeTransaction` runs when the
 * INSERT is prepared, which is the last step before its transaction starts, and
 * `beforeInsert` directly before the INSERT itself, inside the transaction.
 */
const watch = (at: { beforeTransaction?: () => void; beforeInsert?: () => void } = {}): string[] => {
  const seen: string[] = [];
  const db = getDatabase();
  const prepare = db.prepare.bind(db);
  jest.spyOn(db, 'prepare').mockImplementation(((sql: string) => {
    const statement = prepare(sql);
    if (/^\s*SELECT\b[^;]*\bFROM control_state\b/.test(sql)) seen.push('control read');
    if (/^\s*INSERT INTO memories \(/.test(sql)) {
      seen.push('transaction next');
      at.beforeTransaction?.();
      const run = statement.run.bind(statement);
      statement.run = ((...values: unknown[]) => {
        seen.push('insert');
        at.beforeInsert?.();
        return run(...values);
      }) as typeof statement.run;
    }
    return statement;
  }) as typeof db.prepare);
  return seen;
};

let dir: string;
let other: Database.Database;
let now = Date.now();
const configDirBefore = process.env.SHIELDCORTEX_CONFIG_DIR;

const otherSets = (mode: 'active' | 'paused' | 'kill_switch'): void => {
  other.prepare(`INSERT INTO control_state (id, mode, meta_json, updated_at) VALUES (1, ?, NULL, CURRENT_TIMESTAMP)
    ON CONFLICT(id) DO UPDATE SET mode = excluded.mode, meta_json = NULL`).run(mode);
};
/** From here on the state in the cache is too old to be used, as in a process that has not read it yet. */
const cacheIsOld = (): void => { now += 5_000; };

describe('a Pause set by another process', () => {
  beforeEach(async () => {
    now += 60_000;
    jest.spyOn(Date, 'now').mockImplementation(() => now);
    jest.spyOn(console, 'log').mockImplementation(() => {});
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-pause-other-'));
    const file = path.join(dir, 'memories.db');
    initDatabase(file);
    other = new Database(file, { timeout: 5000 });
    duringSearch = undefined;
    bestScore = undefined;
    duringFilter = undefined;
    cloudOn = false;
    process.env.SHIELDCORTEX_CONFIG_DIR = dir;
    resume();
    expect(await executeRemember(FIRST)).toMatchObject({ success: true });
    expect(rows()).toHaveLength(1);
    searches = 0;
    cacheIsOld();
  });
  afterEach(() => {
    otherSets('active');
    cacheIsOld();
    isPaused();
    other.close();
    closeDatabase();
    jest.restoreAllMocks();
    if (configDirBefore === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
    else process.env.SHIELDCORTEX_CONFIG_DIR = configDirBefore;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('during the search, with a state that was not read before: nothing is stored', async () => {
    const before = rows();
    duringSearch = () => otherSets('paused');
    expect(await executeRemember(NEXT)).toMatchObject(PAUSED);
    expect(searches).toBe(1);
    expect(rows()).toEqual(before);
  });

  it('during the search, with the state read just before the call: nothing is stored', async () => {
    const before = rows();
    expect(isPaused()).toBe(false);
    duringSearch = () => otherSets('paused');
    expect(await executeRemember(NEXT)).toMatchObject(PAUSED);
    expect(searches).toBe(1);
    expect(rows()).toEqual(before);
  });

  it('before the call, with the active state still in the cache: nothing is searched or stored', async () => {
    const before = rows();
    expect(isPaused()).toBe(false);
    otherSets('paused');
    now += 900;
    expect(await executeRemember(NEXT)).toMatchObject(PAUSED);
    expect(searches).toBe(0);
    expect(rows()).toEqual(before);
  });

  it('during the search that finds a very similar memory: that memory stays as it is, in all columns', async () => {
    const before = rows();
    bestScore = 0.95;
    duringSearch = () => otherSets('paused');
    const changed = { ...FIRST, content: 'The kettle now stands on the window sill beside the porch door.' };
    expect(await executeRemember(changed)).toMatchObject(PAUSED);
    expect(searches).toBe(1);
    expect(rows()).toEqual(before);

    // The same call does update it once saving is active again.
    duringSearch = undefined;
    otherSets('active');
    expect(await executeRemember(changed)).toMatchObject({
      success: true, memory: { reason: 'Updated existing similar memory with new content' },
    });
  });

  it('an emergency stop during the search: nothing is stored', async () => {
    const before = rows();
    duringSearch = () => otherSets('kill_switch');
    expect(await executeRemember(NEXT)).toMatchObject(PAUSED);
    expect(searches).toBe(1);
    expect(rows()).toEqual(before);
  });

  it('after the last question, before the memory is added: nothing is stored', async () => {
    const before = stored();
    duringFilter = () => otherSets('paused');
    const seen = watch();
    expect(await executeRemember(NEXT)).toMatchObject(PAUSED);
    expect(seen).not.toContain('insert');
    expect(stored()).toEqual(before);
  });

  it('the same with Cloud switched on: nothing is stored and nothing waits to be sent', async () => {
    cloudOn = true;
    setCloudConfig({ cloudEnabled: true, cloudApiKey: 'sc_test_key_not_real', cloudBaseUrl: 'http://127.0.0.1:9' });
    jest.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('offline'));
    const before = stored();
    duringFilter = () => otherSets('paused');
    expect(await executeRemember(NEXT)).toMatchObject(PAUSED);
    expect(stored()).toEqual(before);

    // The same call does leave a row to send once saving is active again.
    duringFilter = undefined;
    otherSets('active');
    expect(await executeRemember(NEXT)).toMatchObject({ success: true });
    expect(stored().outbox.length).toBeGreaterThan(before.outbox.length);
  });

  it.each(['paused', 'kill_switch'] as const)('%s directly before the save starts: nothing is stored', async (mode) => {
    const before = stored();
    const seen = watch({ beforeTransaction: () => otherSets(mode) });
    expect(await executeRemember(NEXT)).toMatchObject(PAUSED);
    expect(seen).toContain('transaction next');
    expect(seen).not.toContain('insert');
    expect(stored()).toEqual(before);
  });

  it('while the save runs: the Pause has to wait for it, and stops the next one', async () => {
    const impatient = new Database(path.join(dir, 'memories.db'), { timeout: 0 });
    try {
      const pause = (): unknown => {
        try {
          return impatient.prepare("UPDATE control_state SET mode = 'paused' WHERE id = 1").run().changes;
        } catch (error) {
          return (error as { code?: string }).code;
        }
      };
      let answer: unknown;
      const seen = watch({ beforeInsert: () => { answer = pause(); } });
      const result = await executeRemember(NEXT);
      expect(answer).toBe('SQLITE_BUSY');
      expect(result).toMatchObject({ success: true });
      expect(seen.slice(-3)).toEqual(['transaction next', 'control read', 'insert']);
      expect(rows()).toHaveLength(2);

      expect(pause()).toBe(1);
      const before = stored();
      expect(await executeRemember({ ...NEXT, title: 'Rain barrel' })).toMatchObject(PAUSED);
      expect(stored()).toEqual(before);
    } finally {
      impatient.close();
    }
  });

  it('a control state that cannot be read when the save starts: nothing is stored', async () => {
    const before = stored();
    duringFilter = () => { other.exec('ALTER TABLE control_state RENAME TO control_state_away'); };
    try {
      expect(await executeRemember(NEXT)).toMatchObject({ success: false });
    } finally {
      other.exec('ALTER TABLE control_state_away RENAME TO control_state');
    }
    expect(stored()).toEqual(before);
  });

  it('a mode this version does not know, when the save starts: counts as paused', async () => {
    const before = stored();
    // The table refuses such a value, so only this connection leaves its check out.
    other.pragma('ignore_check_constraints = ON');
    duringFilter = () => { other.prepare("UPDATE control_state SET mode = 'locked' WHERE id = 1").run(); };
    expect(await executeRemember(NEXT)).toMatchObject(PAUSED);
    expect(stored()).toEqual(before);
  });

  it('no stored control state when the save starts: saving is active, as before', async () => {
    duringFilter = () => { other.prepare('DELETE FROM control_state').run(); };
    expect(await executeRemember(NEXT)).toMatchObject({ success: true });
    expect(rows()).toHaveLength(2);
  });

  it('other callers of addMemory ask as before, and their save does not start with a lock', () => {
    const seen = watch({ beforeInsert: () => otherSets('active') });
    store.addMemory(NEXT);
    expect(seen).toEqual(['control read', 'transaction next', 'insert']);
    expect(rows()).toHaveLength(2);
  });

  it('a caller of the tool cannot set the check', async () => {
    expect(rememberSchema.safeParse({ ...NEXT, checkPauseAtWrite: false }).success).toBe(false);
    expect(await executeRemember({ ...NEXT, checkPauseAtWrite: false } as typeof NEXT)).toMatchObject({ success: false });
    expect(rows()).toHaveLength(1);
  });

  it('a Resume by the other process is followed at once', async () => {
    otherSets('paused');
    expect(isPaused()).toBe(true);
    otherSets('active');
    expect(await executeRemember(NEXT)).toMatchObject({ success: true });
    expect(rows()).toHaveLength(2);
  });

  it('isPaused itself still answers from its cache for one second', () => {
    expect(isPaused()).toBe(false);
    otherSets('paused');
    now += 1_000;
    expect(isPaused()).toBe(false);
    now += 1;
    expect(isPaused()).toBe(true);
  });
});
