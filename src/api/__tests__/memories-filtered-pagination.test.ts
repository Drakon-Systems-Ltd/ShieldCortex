import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import type { Request, Response } from 'express';
import { initDatabase, closeDatabase, getDatabase } from '../../database/init.js';
import { addMemory, getHighPriorityMemories, getRecentMemories } from '../../memory/store.js';
import { registerMemoryRoutes } from '../routes/memories.js';

/**
 * Phase 17 A3 — pagination `total`/`hasMore` must reflect the SAME filter
 * (type/category/search) as the page query.
 *
 * Before the fix, `total` came from getMemoryStats(project).total (the
 * UNFILTERED grand count), so a filtered request reported the whole-DB total
 * and a wrong `hasMore`. This drives the real `/api/memories` handler.
 */

type Handler = (req: Request, res: Response, next: (err?: unknown) => void) => unknown;

function captureRoute() {
  const map = new Map<string, Handler[]>();
  return {
    get(path: string, ...h: Handler[]) {
      map.set(`GET ${path}`, h);
    },
    post(_path: string, ..._h: Handler[]) {
      /* ignored — only GET /api/memories is under test */
    },
    patch(_path: string, ..._h: Handler[]) {
      /* ignored */
    },
    delete(_path: string, ..._h: Handler[]) {
      /* ignored */
    },
    handler(path: string) {
      const h = map.get(`GET ${path}`);
      if (!h) throw new Error(`no handler for ${path}`);
      return h;
    },
  };
}

async function invoke(handlers: Handler[], query: Record<string, string>): Promise<any> {
  let body: unknown;
  const res = {
    status() {
      return this;
    },
    json(payload: unknown) {
      body = payload;
      return this;
    },
  } as unknown as Response;

  const passThroughMiddleware = handlers.slice(0, -1);
  const final = handlers[handlers.length - 1];
  for (const mw of passThroughMiddleware) {
    await mw({ query } as unknown as Request, res, () => undefined);
  }
  await final({ query } as unknown as Request, res, () => undefined);
  return body;
}

let routeStore: ReturnType<typeof captureRoute>;

function registerRoutes(): ReturnType<typeof captureRoute> {
  const routes = captureRoute();
  registerMemoryRoutes(routes as any, {
    requireNotLocked: (_req, _res, next) => next(),
    requireIronDomeAction: () => (_req: Request, _res: Response, next: (err?: unknown) => void) => next(),
  });
  return routes;
}

interface PageQuery {
  sql: string;
  params: unknown[];
  rowCount: number;
}

/**
 * Record every ordered `memories` list statement (recent or important) run
 * through the live handle: its SQL text, the values bound to it, and how many
 * rows SQLite handed back. Wraps db.prepare from the test side only; other
 * statements (COUNT, entity links) pass through untouched.
 */
function recordPageQueries(): { calls: PageQuery[]; restore: () => void } {
  const db = getDatabase() as unknown as {
    prepare: (sql: string) => { all: (...params: unknown[]) => unknown[] };
  };
  const original = db.prepare.bind(db);
  const calls: PageQuery[] = [];
  db.prepare = (sql: string) => {
    const statement = original(sql);
    if (!/^\s*SELECT \* FROM memories\b[\s\S]*\bORDER BY\b/.test(sql)) return statement;
    return {
      all: (...params: unknown[]) => {
        // Recorded before the statement runs, so a statement SQLite rejects
        // still shows which SQL and values were attempted.
        const call: PageQuery = { sql, params, rowCount: -1 };
        calls.push(call);
        const rows = statement.all(...params);
        call.rowCount = rows.length;
        return rows;
      },
    };
  };
  return {
    calls,
    restore: () => {
      db.prepare = original;
    },
  };
}

describe('GET /api/memories filtered pagination totals', () => {
  beforeAll(() => {
    closeDatabase();
    initDatabase(':memory:');

    // Seed: 8 'error', 3 'architecture' — grand total 11.
    // No `source` arg → defence pipeline skipped, clean inserts.
    for (let i = 0; i < 8; i++) {
      addMemory({ title: `err ${i}`, content: `error detail number ${i}`, category: 'error', project: 'p1' });
    }
    for (let i = 0; i < 3; i++) {
      addMemory({ title: `arch ${i}`, content: `architecture detail ${i}`, category: 'architecture', project: 'p1' });
    }

    routeStore = registerRoutes();
  });

  afterAll(() => {
    closeDatabase();
  });

  it('reports the FILTERED total, not the grand total, for a category filter', async () => {
    const handlers = routeStore.handler('/api/memories');
    const body = await invoke(handlers, { project: 'p1', category: 'error', limit: '5', offset: '0' });

    // 8 errors exist; the page returns 5; total must be 8, hasMore true.
    expect(body.memories).toHaveLength(5);
    expect(body.pagination.total).toBe(8);
    expect(body.pagination.hasMore).toBe(true);
  });

  it('recent returns the last matching row past offset 1000', async () => {
    const db = getDatabase();
    const insert = db.prepare(`INSERT INTO memories
      (uuid, type, category, title, content, project, last_accessed)
      VALUES (?, 'long_term', 'error', 'Boundary row', 'Page fixture', 'boundary', ?)`);
    const oldestId = db.transaction(() => {
      let firstId = 0;
      for (let i = 0; i < 1001; i++) {
        const row = insert.run(`boundary-${i}`, new Date(i * 1000).toISOString());
        if (i === 0) firstId = Number(row.lastInsertRowid);
      }
      return firstId;
    })();

    const body = await invoke(routeStore.handler('/api/memories'), {
      mode: 'recent', project: 'boundary', category: 'error', limit: '50', offset: '1000',
    });
    expect(body.memories.map((row: { id: number }) => row.id)).toEqual([oldestId]);
    expect(body.pagination).toEqual({ offset: 1000, limit: 50, total: 1001, hasMore: false });
  });

  describe('recent page past the first is skipped in SQL', () => {
    const PAGE_PROJECT = 'page-fixture';
    const PAGE_SOURCE = { type: 'user', identifier: 'page-fixture' } as const;
    /** Matching ids newest first; every `last_accessed` here is distinct. */
    let expectedOrder: number[];

    beforeAll(() => {
      const db = getDatabase();
      const insert = db.prepare(`INSERT INTO memories
        (uuid, type, category, title, content, project, last_accessed)
        VALUES (?, 'long_term', ?, 'Page row', 'Page fixture', ?, ?)`);
      const ascending: number[] = [];
      db.transaction(() => {
        // 120 matching rows with distinct timestamps, interleaved with rows of
        // another category so the filter has something to exclude mid-order.
        for (let i = 0; i < 120; i++) {
          const row = insert.run(`page-error-${i}`, 'error', PAGE_PROJECT, new Date(i * 2000).toISOString());
          ascending.push(Number(row.lastInsertRowid));
          if (i % 4 === 0) {
            insert.run(`page-arch-${i}`, 'architecture', PAGE_PROJECT, new Date(i * 2000 + 1000).toISOString());
          }
        }
      })();
      expectedOrder = ascending.reverse();
    });

    const page = (offset: string, extra: Record<string, string> = {}) =>
      invoke(routeStore.handler('/api/memories'), {
        mode: 'recent', project: PAGE_PROJECT, category: 'error', limit: '50', offset, ...extra,
      });
    const idsOf = (body: any): number[] => body.memories.map((row: { id: number }) => row.id);

    it('binds the page size and offset, and reads back only the page', async () => {
      const spy = recordPageQueries();
      let body: any;
      try {
        body = await page('50');
      } finally {
        spy.restore();
      }

      expect(spy.calls).toHaveLength(1);
      const [call] = spy.calls;
      expect(call.sql.replace(/\s+/g, ' ')).toBe(
        'SELECT * FROM memories WHERE project = ? AND category = ? ORDER BY last_accessed DESC, +id ASC LIMIT ? OFFSET ?',
      );
      expect(call.params).toEqual([PAGE_PROJECT, 'error', 50, 50]);
      expect(call.rowCount).toBe(50);

      expect(idsOf(body)).toEqual(expectedOrder.slice(50, 100));
      expect(body.pagination).toEqual({ offset: 50, limit: 50, total: 120, hasMore: true });
      // Enrichment still runs on the page rows.
      expect(body.memories.every((row: any) => typeof row.decayedScore === 'number')).toBe(true);
      expect(body.memories.every((row: any) => Array.isArray(row.entity_ids))).toBe(true);
    });

    it('returns the short last page with the filtered total', async () => {
      const spy = recordPageQueries();
      let body: any;
      try {
        body = await page('100');
      } finally {
        spy.restore();
      }

      expect(spy.calls.map((call) => call.params)).toEqual([[PAGE_PROJECT, 'error', 50, 100]]);
      expect(spy.calls[0].rowCount).toBe(20);
      expect(idsOf(body)).toEqual(expectedOrder.slice(100));
      expect(body.pagination).toEqual({ offset: 100, limit: 50, total: 120, hasMore: false });
    });

    it('pages a recent request that arrived as mode=search with no query', async () => {
      const spy = recordPageQueries();
      let body: any;
      try {
        body = await page('50', { mode: 'search' });
      } finally {
        spy.restore();
      }

      expect(spy.calls.map((call) => call.params)).toEqual([[PAGE_PROJECT, 'error', 50, 50]]);
      expect(idsOf(body)).toEqual(expectedOrder.slice(50, 100));
    });

    it('leaves the first page on the LIMIT-only statement', async () => {
      const spy = recordPageQueries();
      let body: any;
      try {
        body = await page('0');
      } finally {
        spy.restore();
      }

      expect(spy.calls).toHaveLength(1);
      expect(spy.calls[0].sql).not.toMatch(/OFFSET/i);
      expect(spy.calls[0].params).toEqual([PAGE_PROJECT, 'error', 51]);
      expect(idsOf(body)).toEqual(expectedOrder.slice(0, 50));
      expect(body.pagination).toEqual({ offset: 0, limit: 50, total: 120, hasMore: true });
    });

    it('keeps the read-then-slice path for a negative offset', async () => {
      const spy = recordPageQueries();
      let body: any;
      try {
        body = await page('-10');
      } finally {
        spy.restore();
      }

      // limit + offset + 1 = 41 rows read, then slice(-10, 40) of those.
      expect(spy.calls).toHaveLength(1);
      expect(spy.calls[0].sql).not.toMatch(/OFFSET/i);
      expect(spy.calls[0].params).toEqual([PAGE_PROJECT, 'error', 41]);
      expect(idsOf(body)).toEqual(expectedOrder.slice(31, 40));
      expect(body.pagination).toEqual({ offset: -10, limit: 50, total: 120, hasMore: true });
    });

    it('keeps the read-then-slice path for a negative page size', async () => {
      const spy = recordPageQueries();
      let body: any;
      try {
        body = await page('10', { limit: '-5' });
      } finally {
        spy.restore();
      }

      // limit + offset + 1 = 6 rows read, then slice(10, 5) of those.
      expect(spy.calls).toHaveLength(1);
      expect(spy.calls[0].sql).not.toMatch(/OFFSET/i);
      expect(spy.calls[0].params).toEqual([PAGE_PROJECT, 'error', 6]);
      expect(idsOf(body)).toEqual([]);
      expect(body.pagination).toEqual({ offset: 10, limit: -5, total: 120, hasMore: true });
    });

    it('keeps the read-then-slice path for an offset too large to be an integer', async () => {
      const spy = recordPageQueries();
      try {
        // parseInt of a 400-digit string is Infinity.
        await page('9'.repeat(400));
      } finally {
        spy.restore();
      }

      // Same statement and the same bound value as before SQL paging existed,
      // so whatever SQLite makes of it is unchanged; only that is asserted.
      expect(spy.calls).toHaveLength(1);
      expect(spy.calls[0].sql).not.toMatch(/OFFSET/i);
      expect(spy.calls[0].params).toEqual([PAGE_PROJECT, 'error', Infinity]);
    });

    it('getRecentMemories still returns n rows when no offset is passed', () => {
      const spy = recordPageQueries();
      let rows: ReturnType<typeof getRecentMemories>;
      try {
        rows = getRecentMemories(7, PAGE_PROJECT);
      } finally {
        spy.restore();
      }

      expect(rows).toHaveLength(7);
      expect(spy.calls[0].sql).not.toMatch(/OFFSET/i);
      expect(spy.calls[0].params).toEqual([PAGE_PROJECT, 7]);
    });

    it('getRecentMemories ignores the offset when a source is given', () => {
      const withOffset = recordPageQueries();
      let paged: ReturnType<typeof getRecentMemories>;
      try {
        paged = getRecentMemories(5, PAGE_PROJECT, PAGE_SOURCE, { category: 'error' }, undefined, 50);
      } finally {
        withOffset.restore();
      }
      const unpaged = getRecentMemories(5, PAGE_PROJECT, PAGE_SOURCE, { category: 'error' });

      expect(withOffset.calls[0].sql).not.toMatch(/OFFSET/i);
      expect(withOffset.calls[0].params).toEqual([PAGE_PROJECT, 'error', 10]);
      expect(paged.map((row) => row.id)).toEqual(unpaged.map((row) => row.id));
      expect(paged.map((row) => row.id)).toEqual(expectedOrder.slice(0, 5));
    });
  });

  it('reports hasMore false on the last filtered page', async () => {
    const handlers = routeStore.handler('/api/memories');
    const body = await invoke(handlers, { project: 'p1', category: 'architecture', limit: '5', offset: '0' });

    expect(body.memories).toHaveLength(3);
    expect(body.pagination.total).toBe(3);
    expect(body.pagination.hasMore).toBe(false);
  });
});

/**
 * Page order when rows share their sort keys, on data nothing is writing to.
 *
 * recent:    stored last_accessed DESC, then id ASC (spelled `+id` when
 *            filtered; see the plan test at the end of this file)
 * important: COALESCE(decayed_score, salience) DESC, last_accessed DESC, then id ASC
 *
 * The fixture is the whole table, so the unfiltered walks are exact too. Rows
 * are inserted out of timestamp order and interleaved with another category,
 * and each walk's first two page edges fall inside a group of equal keys.
 * This says nothing about a table that changes between two requests: there is
 * still no cursor or snapshot, and an offset walk over live data can repeat or
 * miss a row exactly as before.
 */
describe('GET /api/memories page order with equal sort keys', () => {
  /** [key, category, timestamp slot (higher = more recent), decayed_score, salience] */
  const ROWS: ReadonlyArray<readonly [string, 'error' | 'architecture', number, number | null, number]> = [
    ['a', 'error', 5, 0.9, 0.5],
    ['b', 'architecture', 5, null, 0.9],
    ['c', 'error', 3, 0.9, 0.5],
    ['d', 'error', 5, 0.8, 0.5],
    ['e', 'error', 1, null, 0.9],
    ['f', 'architecture', 3, 0.8, 0.5],
    ['g', 'error', 3, 0.9, 0.5],
    ['h', 'error', 4, 0.8, 0.5],
    ['i', 'error', 5, 0.9, 0.5],
    ['j', 'error', 3, 0.8, 0.5],
    // decayed_score wins over salience, so this row is not important.
    ['k', 'architecture', 4, 0.5, 0.95],
    ['l', 'error', 5, 0.8, 0.5],
    ['m', 'error', 3, null, 0.9],
    ['n', 'error', 2, 0.8, 0.5],
    ['o', 'error', 5, 0.8, 0.5],
    ['p', 'error', 3, 0.8, 0.5],
    ['q', 'error', 1, null, 0.4],
    ['r', 'architecture', 1, 0.8, 0.5],
    ['s', 'error', 3, 0.8, 0.5],
  ];

  interface WalkCase {
    name: string;
    query: Record<string, string>;
    limit: number;
    /** Every page of the walk, as fixture keys in the exact order returned. */
    pages: string[];
    orderBy: string;
    /** Sort key of a fixture row in this mode, without the id. */
    sortKey: (key: string) => string;
  }

  const slot = (key: string) => String(ROWS.find((row) => row[0] === key)![2]);
  const scoreAndSlot = (key: string) => {
    const row = ROWS.find((r) => r[0] === key)!;
    return `${row[3] ?? row[4]}@${row[2]}`;
  };
  const RECENT_ORDER = 'ORDER BY last_accessed DESC, id ASC';
  const RECENT_FILTERED_ORDER = 'ORDER BY last_accessed DESC, +id ASC';
  const IMPORTANT_ORDER = 'ORDER BY COALESCE(decayed_score, salience) DESC, last_accessed DESC, id ASC';

  const CASES: WalkCase[] = [
    {
      name: 'recent, unfiltered',
      query: { mode: 'recent' },
      limit: 5,
      pages: ['abdil', 'ohkcf', 'gjmps', 'neqr'],
      orderBy: RECENT_ORDER,
      sortKey: slot,
    },
    {
      name: 'recent, category filter',
      query: { mode: 'recent', category: 'error' },
      limit: 4,
      pages: ['adil', 'ohcg', 'jmps', 'neq'],
      orderBy: RECENT_FILTERED_ORDER,
      sortKey: slot,
    },
    {
      name: 'important, unfiltered',
      query: { mode: 'important' },
      limit: 4,
      pages: ['abic', 'gmed', 'lohf', 'jpsn', 'r'],
      orderBy: IMPORTANT_ORDER,
      sortKey: scoreAndSlot,
    },
    {
      name: 'important, category filter',
      query: { mode: 'important', category: 'error' },
      limit: 4,
      pages: ['aicg', 'medl', 'ohjp', 'sn'],
      orderBy: IMPORTANT_ORDER,
      sortKey: scoreAndSlot,
    },
  ];

  let routes: ReturnType<typeof captureRoute>;
  const keyById = new Map<number, string>();
  const keysOf = (rows: Array<{ id: number }>): string => rows.map((row) => keyById.get(row.id) ?? '?').join('');

  beforeAll(() => {
    closeDatabase();
    initDatabase(':memory:');
    const insert = getDatabase().prepare(`INSERT INTO memories
      (uuid, type, category, title, content, project, decayed_score, salience, last_accessed)
      VALUES (?, 'long_term', ?, 'Tie row', 'Tie fixture', 'ties', ?, ?, ?)`);
    keyById.clear();
    for (const [key, category, timeSlot, decayed, salience] of ROWS) {
      const stamp = new Date(Date.UTC(2030, 0, 1, 0, 0, timeSlot)).toISOString();
      const row = insert.run(`tie-${key}`, category, decayed, salience, stamp);
      keyById.set(Number(row.lastInsertRowid), key);
    }
    routes = registerRoutes();
  });

  afterAll(() => {
    closeDatabase();
  });

  /** Step by `limit` from offset 0 until the route says there is no more. */
  async function walk(testCase: WalkCase): Promise<{ pages: string[]; totals: number[]; calls: PageQuery[] }> {
    const pages: string[] = [];
    const totals: number[] = [];
    const spy = recordPageQueries();
    try {
      for (let offset = 0; pages.length < 10; offset += testCase.limit) {
        const body = await invoke(routes.handler('/api/memories'), {
          ...testCase.query, limit: String(testCase.limit), offset: String(offset),
        });
        pages.push(keysOf(body.memories));
        totals.push(body.pagination.total);
        if (!body.pagination.hasMore) break;
      }
    } finally {
      spy.restore();
    }
    return { pages, totals, calls: spy.calls };
  }

  function expectExactWalk(testCase: WalkCase, result: Awaited<ReturnType<typeof walk>>): void {
    expect(result.pages).toEqual(testCase.pages);
    const walked = result.pages.join('');
    // Every selected row exactly once: nothing repeated, nothing missed.
    expect(new Set(walked).size).toBe(walked.length);
    expect(result.totals).toEqual(testCase.pages.map(() => walked.length));
  }

  it.each(CASES)('the fixture puts both early page edges inside equal keys: $name', (testCase) => {
    expect(testCase.pages.length).toBeGreaterThanOrEqual(3);
    for (const edge of [0, 1]) {
      const lastOfPage = testCase.pages[edge].slice(-1);
      const firstOfNext = testCase.pages[edge + 1][0];
      expect(testCase.sortKey(lastOfPage)).toBe(testCase.sortKey(firstOfNext));
    }
  });

  it.each(CASES)('walks every row once in exact id order: $name', async (testCase) => {
    const result = await walk(testCase);
    expectExactWalk(testCase, result);

    // One list statement per page, each carrying the id tie-break.
    expect(result.calls).toHaveLength(testCase.pages.length);
    for (const call of result.calls) {
      expect(call.sql.replace(/\s+/g, ' ')).toContain(` ${testCase.orderBy} LIMIT ?`);
    }
  });

  it('recent pages past the first still bind LIMIT/OFFSET and read back only the page', async () => {
    const testCase = CASES[1];
    const { calls } = await walk(testCase);

    expect(calls.map((call) => call.params)).toEqual([
      ['error', 5], // offset 0: limit + offset + 1, sliced in the route
      ['error', 4, 4],
      ['error', 4, 8],
      ['error', 4, 12],
    ]);
    expect(calls.map((call) => call.rowCount)).toEqual([5, 4, 4, 3]);
    expect(calls.slice(1).every((call) => / LIMIT \? OFFSET \?$/.test(call.sql))).toBe(true);
  });

  it('source-filtered reads return the same tie order', () => {
    const source = { type: 'user', identifier: 'tie-fixture' } as const;

    expect(keysOf(getRecentMemories(6, undefined, source, { category: 'error' }))).toBe('adiloh');
    expect(keysOf(getHighPriorityMemories(6, undefined, source, { category: 'error' }))).toBe('aicgme');
  });

  /**
   * The order has to come from the statement, not from whichever index SQLite
   * happens to walk. Under the shipped indexes rows with equal keys already
   * come back in id order as a side effect of the scan, so the walks above
   * cannot tell a stated tie-break from an accidental one. Here the test's own
   * in-memory database swaps in indexes that hand equal keys back in
   * descending id order; no shipped schema or index is changed. Runs last:
   * it leaves this describe's database altered until afterAll discards it.
   */
  describe('with indexes that return equal keys in descending id order', () => {
    beforeAll(() => {
      const db = getDatabase();
      for (const statement of [
        'DROP INDEX idx_memories_last_accessed',
        'DROP INDEX idx_memories_category',
        'CREATE INDEX test_last_accessed_id_desc ON memories(last_accessed DESC, id DESC)',
        'CREATE INDEX test_category_id_desc ON memories(category, id DESC)',
        `CREATE INDEX test_score_id_desc
           ON memories(COALESCE(decayed_score, salience) DESC, last_accessed DESC, id DESC)`,
      ]) {
        db.prepare(statement).run();
      }
    });

    it.each(CASES)('still walks every row once in exact id order: $name', async (testCase) => {
      expectExactWalk(testCase, await walk(testCase));
    });
  });
});

/**
 * The id tie-break must not change which index SQLite reads a page through.
 *
 * A bare rowid term in ORDER BY makes SQLite cost every index as a possible
 * source of the order. Once sqlite_stat1 exists (nothing shipped runs
 * ANALYZE, but a user or tool can), that tipped a filter matching most rows
 * from the ordered idx_memories_last_accessed scan to the filter's own index
 * plus a sort of every matching row: tens of milliseconds per page instead of
 * a fraction of one. Each statement the store prepares is compared here with
 * the same statement minus its tie-break, on a 3,000-row table after a manual
 * ANALYZE: same access path, and a full sort only where the untied order
 * already needed one.
 */
describe('id tie-break keeps the index choice of the untied order', () => {
  type Filter = { project?: string; type?: 'long_term' | 'episodic'; category?: 'note' | 'error' };
  const BROAD: Array<[string, Filter]> = [
    ['category matching most rows', { category: 'note' }],
    ['type matching most rows', { type: 'long_term' }],
    ['project matching most rows', { project: 'main' }],
    ['project and category matching most rows', { project: 'main', category: 'note' }],
    ['project and type matching most rows', { project: 'main', type: 'long_term' }],
  ];
  const RARE: Array<[string, Filter]> = [
    ['rare category', { category: 'error' }],
    ['rare type', { type: 'episodic' }],
    ['rare project', { project: 'rare' }],
  ];

  beforeAll(() => {
    closeDatabase();
    initDatabase(':memory:');
    const db = getDatabase();
    const insert = db.prepare(`INSERT INTO memories
      (uuid, type, category, title, content, project, last_accessed)
      VALUES (?, ?, ?, 'Plan row', 'Plan fixture', ?, ?)`);
    db.transaction(() => {
      for (let i = 0; i < 3000; i++) {
        // note 95%, architecture 4%, error 1%; long_term ~88%, episodic 2%;
        // project main 99%, rare 1%; ten rows share each timestamp.
        const category = i % 100 < 95 ? 'note' : i % 100 === 99 ? 'error' : 'architecture';
        const type = i % 50 === 0 ? 'episodic' : i % 10 === 1 ? 'short_term' : 'long_term';
        const project = i % 100 === 7 ? 'rare' : 'main';
        const stamp = new Date(Date.UTC(2030, 0, 1) + Math.floor(i / 10) * 1000).toISOString();
        insert.run(`plan-${i}`, type, category, project, stamp);
      }
    })();
    db.prepare('ANALYZE').run();
  });

  afterAll(() => {
    closeDatabase();
  });

  interface Plan {
    access: string[];
    fullSort: boolean;
    anySort: boolean;
  }

  function planOf(sql: string, params: unknown[]): Plan {
    const details = (getDatabase().prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...params) as Array<{ detail: string }>)
      .map((row) => row.detail);
    return {
      access: details.filter((detail) => !detail.startsWith('USE TEMP B-TREE')),
      fullSort: details.includes('USE TEMP B-TREE FOR ORDER BY'),
      anySort: details.some((detail) => detail.startsWith('USE TEMP B-TREE')),
    };
  }

  /** The one list statement `read` prepares, its plan, and its plan without the tie-break. */
  function plansFor(read: () => unknown): { sql: string; tied: Plan; untied: Plan } {
    const spy = recordPageQueries();
    try {
      read();
    } finally {
      spy.restore();
    }
    expect(spy.calls).toHaveLength(1);
    const { sql, params } = spy.calls[0];
    const untiedSql = sql.replace(/, \+?id ASC LIMIT/, ' LIMIT');
    expect(untiedSql).not.toBe(sql);
    return { sql, tied: planOf(sql, params), untied: planOf(untiedSql, params) };
  }

  const recentPage = (filter: Filter) => () =>
    getRecentMemories(25, filter.project, undefined, { type: filter.type, category: filter.category }, undefined, 100);
  const importantPage = (filter: Filter) => () =>
    getHighPriorityMemories(125, filter.project, undefined, { type: filter.type, category: filter.category });

  it('unfiltered recent pages stay an index walk with no sort', () => {
    const { tied, untied } = plansFor(recentPage({}));
    expect(untied.access.join()).toMatch(/idx_memories_last_accessed/);
    expect(tied.access).toEqual(untied.access);
    expect(tied.anySort).toBe(false);
  });

  it.each(BROAD)('recent, %s: same ordered scan, no full sort', (_name, filter) => {
    const { tied, untied } = plansFor(recentPage(filter));
    // The fixture really is in the case the regression needs.
    expect(untied.access.join()).toMatch(/idx_memories_last_accessed/);
    expect(untied.fullSort).toBe(false);
    expect(tied.access).toEqual(untied.access);
    expect(tied.fullSort).toBe(false);
  });

  it.each(RARE)('recent, %s: still searched through its own index', (_name, filter) => {
    const { tied, untied } = plansFor(recentPage(filter));
    expect(untied.access.join()).not.toMatch(/idx_memories_last_accessed/);
    expect(tied.access).toEqual(untied.access);
    expect(tied.fullSort).toBe(untied.fullSort);
  });

  it.each([['unfiltered', {} as Filter], ...BROAD, ...RARE])('important, %s: same access path', (_name, filter) => {
    const { tied, untied } = plansFor(importantPage(filter));
    expect(tied.access).toEqual(untied.access);
    expect(tied.fullSort).toBe(untied.fullSort);
  });
});
