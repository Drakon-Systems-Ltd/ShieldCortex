/**
 * `forget` lists and counts only the memories the call can delete. Every
 * "unchanged" compares all columns.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import Database from 'better-sqlite3';
import type { DefenceSource } from '../defence/types.js';

const s = await import('./search-reads-harness.js');
const { formatForgetResult } = await import('../tools/forget.js');
const { setRevokeBySourceEnabled } = await import('../cloud/config.js');
const { queryAuditLogs } = await import('../defence/audit/queries.js');
type Row = Record<string, unknown>;
type Result = Awaited<ReturnType<typeof s.forget>>;

const PEER: DefenceSource = { type: 'cli', identifier: 'peer' };
const AGENT: DefenceSource = { type: 'agent', identifier: 'agent-spawned' };
const FILE: DefenceSource = { type: 'file', identifier: 'notes' };

const ownedBy = (source: DefenceSource): Row => ({ source: `${source.type}:${source.identifier}` });
const RESTRICTED = { sensitivity_level: 'RESTRICTED' };
const QUARANTINED = { trust_score: 0 };
const NOT_SHOWN = '(title not shown)';
const NOTHING_MATCHED = { success: true, deleted: 0, memories: [] };
const NOTHING_MATCHED_TEXT = 'No memories matched the deletion criteria.';

const db = () => s.getDatabase();
let added = 0;
/** A memory with a title of its own; `columns` replace the defaults. */
const add = (columns: Row = {}): number =>
  s.add({ title: `Kettle ${++added} on the stove`, content: 'A kettle stands on the stove' }, columns);
const addMany = (times: number, columns: Row = {}): number[] => Array.from({ length: times }, () => add(columns));
const titleOf = (id: number): string => String(s.rowOf(id).title);
const shown = (ids: number[]): Array<{ id: number; title: string }> => ids.map((id) => ({ id, title: titleOf(id) }));
const refusals = (id: number): number => queryAuditLogs({ memoryId: id, firewallResult: 'BLOCK' }).length;

/** Copies of a memory, all columns, with their own ids. */
function copies(id: number, times: number): void {
  const columns = (db().prepare('PRAGMA table_info(memories)').all() as Array<{ name: string }>)
    .map(({ name }) => name).filter((name) => name !== 'id' && name !== 'uuid').join(', ');
  const copy = db().prepare(
    `INSERT INTO memories (uuid, ${columns}) SELECT lower(hex(randomblob(16))), ${columns} FROM memories WHERE id = ?`,
  );
  db().transaction(() => {
    for (let i = 0; i < times; i++) copy.run(id);
  })();
}

/** Every row of every table. */
function everything(): Record<string, unknown[]> {
  const tables = db().prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>;
  expect(tables.map(({ name }) => name)).toEqual(expect.arrayContaining(['memories', 'defence_audit', 'events']));
  return Object.fromEntries(tables.map(({ name }) => [name, db().prepare(`SELECT * FROM "${name}"`).all()]));
}

beforeEach(() => {
  added = 0;
  s.open();
  setRevokeBySourceEnabled(true);
});
afterEach(() => {
  setRevokeBySourceEnabled(false);
  s.close();
});

describe('no match that the call can delete', () => {
  const LIMITS: Array<[string, Partial<Parameters<typeof s.forget>[0]>]> = [
    ['belowSalience 0.5', { belowSalience: 0.5 }],
    ['belowSalience 0.6', { belowSalience: 0.6 }],
    ['no belowSalience', { category: 'note' }],
  ];
  it.each(LIMITS)('%s: the answer is that of a call without a match', async (_label, criteria) => {
    addMany(7, { ...RESTRICTED, salience: 0.49 });
    for (const call of [{ dryRun: true }, {}]) {
      const result = await s.forget({ ...criteria, ...call, source: PEER });
      expect(result).toEqual(NOTHING_MATCHED);
      expect(formatForgetResult(result)).toBe(NOTHING_MATCHED_TEXT);
    }
    expect(s.rowsOf('memories')).toHaveLength(7);
  });

  it('a dry run with a query says the same', async () => {
    addMany(7);
    const result = await s.forget({ query: 'kettle', dryRun: true, source: PEER });
    expect(result).toEqual(NOTHING_MATCHED);
    expect(formatForgetResult(result)).toBe(NOTHING_MATCHED_TEXT);
  });
});

describe('matches that the call can delete beside others', () => {
  it('the preview lists and counts what a confirmed run deletes', async () => {
    const own = [add(ownedBy(PEER)), add(ownedBy(PEER)), add(ownedBy(PEER))];
    add();
    addMany(2, RESTRICTED);
    own.push(add(ownedBy(PEER)));
    const listed = shown(own);

    const preview = await s.forget({ category: 'note', dryRun: true, source: PEER });
    expect(preview).toEqual({ success: true, wouldDelete: 4, memories: listed });
    expect(formatForgetResult(preview)).toContain('Would delete 4 memories');
    expect(await s.forget({ category: 'note', confirm: true, source: PEER }))
      .toEqual({ success: true, deleted: 4, denied: 1, memories: listed });
    expect(s.rowsOf('memories')).toHaveLength(3);
  });

  it('one goes without confirm, and the others stay as they are', async () => {
    const others = [add(), ...addMany(3, RESTRICTED)];
    const own = add(ownedBy(PEER));
    const before = others.map(s.rowOf);
    const listed = shown([own]);
    expect(await s.forget({ category: 'note', source: PEER }))
      .toEqual({ success: true, deleted: 1, denied: 1, memories: listed });
    expect(s.rowsOf('memories')).toEqual(before);
  });

  it('two ask for confirm, which names 2', async () => {
    addMany(5, RESTRICTED);
    const own = addMany(2, ownedBy(PEER));
    const result = await s.forget({ category: 'note', source: PEER });
    expect(result).toEqual({
      success: false, wouldDelete: 2, memories: shown(own), error: expect.stringMatching(/\b2 memories\b/),
    });
    expect(formatForgetResult(result)).not.toMatch(/7 memories|and [0-9]+ more/);
    expect(s.rowsOf('memories')).toHaveLength(7);
  });
});

describe('a single id', () => {
  const both = async (id: number, source?: DefenceSource): Promise<Result[]> =>
    [await s.forget({ id, dryRun: true, source }), await s.forget({ id, source })];

  it.each<[string, DefenceSource, Row]>([
    ['case 1', PEER, RESTRICTED],
    ['case 2', AGENT, {}],
    ['case 3', PEER, QUARANTINED],
  ])('not deleted, %s: the dry run and the real run answer "not found"', async (_label, source, columns) => {
    const id = add(columns);
    const absent = id + 1000;
    const before = s.rowOf(id);
    const answers = (results: Result[], of: number): string[] =>
      results.flatMap((result) => [JSON.stringify(result), formatForgetResult(result)])
        .map((text) => text.replace(new RegExp(`\\b${of}\\b`, 'g'), 'N'));

    const answered = answers(await both(id, source), id);
    expect(answered).toEqual(answers(await both(absent, source), absent));
    expect(answered.every((text) => text.includes('Memory with ID N not found'))).toBe(true);
    expect(s.rowOf(id)).toEqual(before);
    // Only the real run asks deleteMemory, which records its refusal.
    expect(refusals(id)).toBe(1);
  });

  it('not deleted, case 4: the dry run is refused like the real run', async () => {
    const id = add();
    const denied = { success: false, error: `Access denied: insufficient permissions to delete memory ${id}` };
    expect(await both(id, PEER)).toEqual([denied, denied]);
    expect(refusals(id)).toBe(1);
  });

  it('one that the call can delete: previewed, then deleted', async () => {
    const id = add(ownedBy(PEER));
    const memories = shown([id]);
    expect(await both(id, PEER)).toEqual([{ success: true, wouldDelete: 1, memories }, { success: true, deleted: 1, memories }]);
    expect(s.rowOf(id)).toBeUndefined();
  });
});

describe('the denied count', () => {
  it('it can be lower than the number of refusals', async () => {
    addMany(2);
    addMany(3, RESTRICTED);
    add(QUARANTINED);
    expect(await s.forget({ category: 'note', confirm: true, source: PEER })).toEqual({ ...NOTHING_MATCHED, denied: 2 });
  });

  it('it is absent when it is zero', async () => {
    addMany(3, RESTRICTED);
    expect(await s.forget({ category: 'note', confirm: true, source: PEER })).not.toHaveProperty('denied');
  });
});

describe('what a call changes', () => {
  it('a dry run and a call that stops for confirm change no table', async () => {
    const own = addMany(2, ownedBy(PEER));
    const others = [add(), add(RESTRICTED), add(QUARANTINED)];
    const before = everything();
    await s.forget({ category: 'note', dryRun: true, source: PEER });
    await s.forget({ query: 'kettle', dryRun: true, source: PEER });
    await s.forget({ fromSource: 'cli:*', dryRun: true, source: PEER });
    for (const id of [...own, ...others]) await s.forget({ id, dryRun: true, source: PEER });
    expect(await s.forget({ category: 'note', source: PEER })).toMatchObject({ success: false, wouldDelete: 2 });
    expect(everything()).toEqual(before);
  });

  it('a real run writes a refusal for each match it does not delete', async () => {
    const others = [add(), add(RESTRICTED), add(QUARANTINED)];
    await s.forget({ category: 'note', source: PEER });
    expect(others.map(refusals)).toEqual([1, 1, 1]);
  });
});

describe('fromSource', () => {
  const OTHER = { source: 'cli:other' };

  it('preview and count follow the revoke check', async () => {
    const outranked = addMany(2, { source: 'agent:helper' });
    const own = add(ownedBy(PEER));
    addMany(3, { ...OTHER, ...RESTRICTED });
    const agents = await s.forget({ fromSource: 'agent:helper', dryRun: true, source: PEER });
    expect(agents).toEqual({ success: true, wouldDelete: 2, memories: shown(outranked) });
    const clis = await s.forget({ fromSource: 'cli:*', dryRun: true, source: PEER });
    expect(clis).toEqual({ success: true, wouldDelete: 1, memories: shown([own]) });
    expect(await s.forget({ fromSource: 'cli:other', source: PEER })).toEqual(NOTHING_MATCHED);
  });

  it('the cap counts only the memories the call can delete', async () => {
    copies(add(OTHER), 500);
    const own = add(ownedBy(PEER));
    expect(await s.forget({ fromSource: 'cli:*', dryRun: true, source: PEER }))
      .toEqual({ success: true, wouldDelete: 1, memories: shown([own]) });
  });

  it('the cap names the number the call can delete', async () => {
    addMany(3, OTHER);
    copies(add(ownedBy(PEER)), 500);
    const result = await s.forget({ fromSource: 'cli:*', confirm: true, source: PEER });
    expect(result).toEqual({
      success: false, wouldDelete: 501, error: expect.stringContaining('matched 501 memories (cap 500)'),
    });
    expect(s.rowsOf('memories')).toHaveLength(504);
  });
});

describe('an entry with "(title not shown)"', () => {
  it.each<[string, DefenceSource, Row, Partial<Parameters<typeof s.forget>[0]>]>([
    ['case 1', PEER, { ...ownedBy(PEER), ...QUARANTINED }, { category: 'note' }],
    ['case 2', FILE, { ...ownedBy(FILE), ...RESTRICTED }, { category: 'note' }],
    ['case 3', PEER, { source: 'agent:helper', ...RESTRICTED }, { fromSource: 'agent:*' }],
  ])('%s: the same entry in the preview, the request for confirm and the result', async (_label, source, columns, criteria) => {
    const ids = addMany(2, columns);
    const memories = ids.map((id) => ({ id, title: NOT_SHOWN }));
    const results = [
      await s.forget({ ...criteria, dryRun: true, source }),
      await s.forget({ ...criteria, source }),
      await s.forget({ ...criteria, confirm: true, source }),
    ];
    expect(results).toEqual([
      { success: true, wouldDelete: 2, memories },
      { success: false, wouldDelete: 2, memories, error: expect.stringMatching(/\b2 memories\b/) },
      { success: true, deleted: 2, memories },
    ]);
    for (const text of results.map(formatForgetResult)) {
      expect(text).toContain(`  - [${ids[0]}] ${NOT_SHOWN}\n`);
      expect(text).not.toMatch(/Kettle|restricted|quarantine/i);
    }
    expect(s.rowsOf('memories')).toEqual([]);
  });

  it('as a single id', async () => {
    const id = add({ ...ownedBy(PEER), ...QUARANTINED });
    const memories = [{ id, title: NOT_SHOWN }];
    expect(await s.forget({ id, dryRun: true, source: PEER })).toEqual({ success: true, wouldDelete: 1, memories });
    expect(await s.forget({ id, source: PEER })).toEqual({ success: true, deleted: 1, memories });
  });

  it('another entry beside it shows its title', async () => {
    const [hidden, readable] = [add({ ...ownedBy(PEER), ...QUARANTINED }), add(ownedBy(PEER))];
    const { memories } = await s.forget({ category: 'note', dryRun: true, source: PEER });
    expect(memories).toEqual([{ id: hidden, title: NOT_SHOWN }, ...shown([readable])]);
  });
});

describe('without a source the results are the same as before', () => {
  it('in bulk', async () => {
    const memories = shown([add(), add(RESTRICTED), add(QUARANTINED)]);
    expect(await s.forget({ category: 'note', dryRun: true })).toEqual({ success: true, wouldDelete: 3, memories });
    expect(await s.forget({ category: 'note' }))
      .toEqual({ success: false, wouldDelete: 3, memories, error: expect.stringMatching(/\b3 memories\b/) });
    expect(await s.forget({ category: 'note', confirm: true })).toEqual({ success: true, deleted: 3, memories });
    expect(await s.forget({ category: 'note' })).toEqual(NOTHING_MATCHED);
  });

  it('as a single id', async () => {
    for (const id of [add(), add(RESTRICTED), add(QUARANTINED)]) {
      const memories = shown([id]);
      expect(await s.forget({ id, dryRun: true })).toEqual({ success: true, wouldDelete: 1, memories });
      expect(await s.forget({ id })).toEqual({ success: true, deleted: 1, memories });
      expect(await s.forget({ id })).toEqual({ success: false, error: expect.stringContaining(`ID ${id} not found`) });
    }
  });

  it('at the cap of fromSource', async () => {
    copies(add({ source: 'cli:other', ...RESTRICTED }), 500);
    expect(await s.forget({ fromSource: 'cli:*', confirm: true })).toMatchObject({ success: false, wouldDelete: 501 });
  });
});

describe('another connection that writes during a call', () => {
  /**
   * Run `write` on a second connection right after the call has read its matches: under
   * the write lock, or the first time. Gives what came of it.
   */
  function duringTheCall(write: (other: Database.Database) => void, reading: 'under the lock' | 'first' = 'under the lock'): () => string {
    const connection = db();
    const prepare = connection.prepare.bind(connection);
    let outcome = 'not reached';
    jest.spyOn(connection, 'prepare').mockImplementation(((sql: string) => {
      const statement = prepare(sql);
      if (outcome !== 'not reached' || connection.inTransaction !== (reading === 'under the lock') || !/^SELECT id, title, .* FROM memories WHERE (?!id = \?)/.test(sql)) return statement;
      const all = statement.all.bind(statement);
      return Object.assign(statement, {
        all: (...params: unknown[]) => {
          const rows = all(...params);
          const other = new Database(connection.name, { timeout: 0 });
          try {
            write(other);
            outcome = 'written';
          } catch (error) {
            outcome = String((error as { code?: string }).code);
          } finally {
            other.close();
          }
          return rows;
        },
      });
    }) as never);
    return () => outcome;
  }
  const giveTo = (source: DefenceSource, id: number) => (other: Database.Database): void => {
    other.prepare('UPDATE memories SET source = ? WHERE id = ?').run(ownedBy(source).source, id);
  };

  let folder: string;
  beforeEach(() => {
    s.close();
    folder = mkdtempSync(join(tmpdir(), 'forget-'));
    s.open(join(folder, 'memories.db'));
  });
  afterEach(() => {
    s.close();
    rmSync(folder, { recursive: true, force: true });
  });

  it('has to wait: the number that decides about confirm is the number deleted', async () => {
    const [own, other] = [add(ownedBy(PEER)), add({ source: 'cli:other' })];
    const memories = shown([own]);
    const outcome = duringTheCall(giveTo(PEER, other));
    expect(await s.forget({ category: 'note', source: PEER })).toMatchObject({ success: true, deleted: 1, memories });
    expect(outcome()).toBe('SQLITE_BUSY');
    expect(s.rowOf(other)).toMatchObject({ source: 'cli:other' });
  });

  it('has to wait: the number compared with the cap is the number deleted', async () => {
    copies(add(ownedBy(PEER)), 499);
    const other = add({ source: 'cli:other' });
    const outcome = duringTheCall(giveTo(PEER, other));
    expect(await s.forget({ fromSource: 'cli:*', confirm: true, source: PEER })).toMatchObject({ success: true, deleted: 500 });
    expect(outcome()).toBe('SQLITE_BUSY');
    expect(s.rowsOf('memories').map(({ id }) => id)).toEqual([other]);
  });

  it('does not have to wait for a dry run', async () => {
    const [own, other] = [add(ownedBy(PEER)), add({ source: 'cli:other' })];
    const memories = shown([own]);
    const outcome = duringTheCall(giveTo(PEER, other), 'first');
    expect(await s.forget({ category: 'note', dryRun: true, source: PEER })).toEqual({ success: true, wouldDelete: 1, memories });
    expect(outcome()).toBe('written');
  });

  it('counts again under the lock: a match added after the first reading needs confirm', async () => {
    const ids = [add(ownedBy(PEER)), add({ source: 'cli:other' })];
    const memories = shown(ids);
    const outcome = duringTheCall(giveTo(PEER, ids[1]), 'first');
    expect(await s.forget({ category: 'note', source: PEER })).toMatchObject({ success: false, wouldDelete: 2, memories });
    expect(outcome()).toBe('written');
    expect(shown(ids)).toEqual(memories);
  });

  it.each([['with a source', PEER], ['without a source', undefined]])('does not have to wait for a call that deletes nothing, %s', async (_label, source) => {
    copies(add(ownedBy(PEER)), 500);
    const stops = [{ category: 'todo' as const }, { category: 'note' as const }, { category: 'note' as const, dryRun: true }, { fromSource: 'cli:*', confirm: true }];
    const answers = async () => {
      const given: Result[] = [];
      for (const criteria of stops) given.push(await s.forget({ ...criteria, source }));
      return given;
    };
    const before = await answers();
    expect(before).toMatchObject([NOTHING_MATCHED, { success: false, wouldDelete: 501 }, { success: true, wouldDelete: 501 }, { success: false, wouldDelete: 501 }]);
    db().pragma('busy_timeout = 0');
    const other = new Database(db().name, { timeout: 0 });
    try {
      other.exec('BEGIN IMMEDIATE');
      expect(await answers()).toEqual(before);
      other.exec('ROLLBACK');
    } finally {
      other.close();
    }
  });

  it('gives an error and deletes nothing when the other connection keeps the lock', async () => {
    addMany(2);
    const id = add(ownedBy(PEER));
    const before = everything();
    db().pragma('busy_timeout = 0');
    const other = new Database(db().name, { timeout: 0 });
    try {
      other.exec('BEGIN IMMEDIATE');
      expect(await s.forget({ category: 'note', source: PEER })).toEqual({ success: false, error: 'Error: database is locked' });
      expect(everything()).toEqual(before);
      other.exec('ROLLBACK');
      expect(await s.forget({ category: 'note', source: PEER })).toMatchObject({ success: true, deleted: 1, memories: [{ id }] });
    } finally {
      other.close();
    }
  });

  it('gives the usual answer when it can delete nothing and the other connection keeps the lock', async () => {
    const lost = (): number[] => (db().prepare("SELECT payload FROM ledger_marker WHERE kind = 'lost-coverage'").all() as Array<{ payload: string }>)
      .map(({ payload }) => (JSON.parse(payload) as { events_lost: number }).events_lost);
    const own = add({ ...ownedBy(PEER), category: 'todo' });
    const memories = shown([own]);
    addMany(2, RESTRICTED);
    add({ category: 'error' });
    const [none, notes, errors] = (['learning', 'note', 'error'] as const).map((category) => () => s.forget({ category, source: PEER }));
    db().pragma('busy_timeout = 0');
    const other = new Database(db().name, { timeout: 0 });
    try {
      other.exec('BEGIN IMMEDIATE');
      const results = [await none(), await notes()];
      expect(results.map((result) => JSON.stringify(result))).toEqual(Array(2).fill(JSON.stringify(NOTHING_MATCHED)));
      expect(results.map(formatForgetResult)).toEqual(Array(2).fill(NOTHING_MATCHED_TEXT));
      expect(await errors()).toEqual({ ...NOTHING_MATCHED, denied: 1 });
      other.exec('ROLLBACK');
    } finally {
      other.close();
    }
    // A run whose match is gone at the second reading writes nothing.
    const outcome = duringTheCall((connection) => {
      connection.prepare("UPDATE memories SET category = 'pattern' WHERE id = ?").run(own);
    }, 'first');
    expect(await s.forget({ category: 'todo', source: PEER })).toEqual(NOTHING_MATCHED);
    expect(outcome()).toBe('written');
    expect(lost()).toEqual([]);
    // The next run that writes counts the three audit rows that are missing.
    expect(await s.forget({ category: 'pattern', source: PEER })).toEqual({ success: true, deleted: 1, memories });
    expect(lost()).toEqual([3]);
  });

  it.each([
    ['for confirm', 2, { category: 'note' as const }],
    ['at the cap', 501, { fromSource: 'cli:*', confirm: true }],
  ])('can write after a call that stops %s, which has changed nothing', async (_label, times, criteria) => {
    copies(add(ownedBy(PEER)), times - 1);
    const other = add({ source: 'cli:other' });
    const changes = db().prepare('SELECT total_changes() AS rows');
    const before = changes.get();
    expect(await s.forget({ ...criteria, source: PEER })).toMatchObject({ success: false, wouldDelete: times });
    expect(changes.get()).toEqual(before);
    expect(db().inTransaction).toBe(false);
    const connection = new Database(db().name, { timeout: 0 });
    try {
      giveTo(PEER, other)(connection);
    } finally {
      connection.close();
    }
    expect(s.rowOf(other)).toMatchObject(ownedBy(PEER));
  });
});
