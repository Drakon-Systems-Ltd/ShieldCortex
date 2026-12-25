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
const { executeRemember } = await import('../tools/remember.js');
const { isPaused, resume } = await import('../api/control.js');

const PAUSED = { success: false, error: expect.stringContaining('Memory creation is currently paused.') };
const FIRST = { title: 'Kettle shelf', content: 'The kettle stands on the shelf beside the marbles in the kitchen.', project: 'openclaw' };
const NEXT = { title: 'Garden bench', content: 'The garden bench is under the old tree because it is cool there in summer.', project: 'openclaw' };

const rows = (): unknown[] => getDatabase().prepare('SELECT * FROM memories ORDER BY id').all();

let dir: string;
let other: Database.Database;
let now = Date.now();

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
