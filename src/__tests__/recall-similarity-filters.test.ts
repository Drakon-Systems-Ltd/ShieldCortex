/**
 * With a source, the similarity step of `recall` uses the filters of the text
 * search. Most cases use a query without a text match, so every memory is found
 * by its vector. The last group also checks direct calls and calls without a source.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import type { DefenceSource } from '../defence/types.js';

const s = await import('./search-reads-harness.js');
const { recallSchema } = await import('../tools/recall.js');
type Row = Record<string, unknown>;
type Added = { category?: 'note' | 'todo'; project?: string; columns?: Row };

const CALLER: DefenceSource = { type: 'cli', identifier: 'peer' };
const QUERY = 'zanzibar7731';
const OTHER_PROJECT = 'another-project';
const DECAYED = { salience: 0.05, decayed_score: 0.05 };
/** The stored score is still high, the one of today is not. */
const DECAYED_SINCE = { last_accessed: '2020-01-01T00:00:00.000Z' };
const tagged = (tag: string): Row => ({ tags: JSON.stringify([tag]) });

const db = () => s.getDatabase();
const add = ({ category, project, columns }: Added = {}): number =>
  s.add({ title: 'Lantern on the porch', content: 'A lantern stands on the porch', category, project },
    { salience: 0.9, decayed_score: 0.9, ...columns });
/** The vector of a memory that is found, but is less similar than one with the vector of the query. */
const LESS_SIMILAR: Row = {
  embedding: Buffer.from(new Float32Array(384).map((_value, at) => (at < 300 ? 0.05 : 0)).buffer),
};
const recall = async (input: Parameters<typeof s.recall>[0]): Promise<number[]> => {
  const result = await s.recall({ query: QUERY, source: CALLER, ...input });
  expect(result.success).toBe(true);
  return s.ids(result.memories);
};

/** Copies of a memory, all columns, with their own ids. */
function copies(id: number, times: number): void {
  const columns = (db().prepare('PRAGMA table_info(memories)').all() as Array<{ name: string }>)
    .map(({ name }) => name).filter((name) => name !== 'id' && name !== 'uuid').join(', ');
  const copy = db().prepare(
    `INSERT INTO memories (uuid, ${columns}) SELECT lower(hex(randomblob(16))), ${columns} FROM memories WHERE id = ?`,
  );
  for (let i = 0; i < times; i++) copy.run(id);
}

beforeEach(() => { s.open(); });
afterEach(() => { s.close(); });

/** Every filter that `recall` accepts: a call with it, a memory that fits and one that does not. */
const FILTERS: Record<string, { call: Parameters<typeof s.recall>[0]; fits: Added; doesNotFit: Added }> = {
  category: { call: { category: 'todo' }, fits: { category: 'todo' }, doesNotFit: { category: 'note' } },
  type: { call: { type: 'episodic' }, fits: { columns: { type: 'episodic' } }, doesNotFit: { columns: { type: 'long_term' } } },
  project: { call: { project: s.PROJECT }, fits: { project: s.PROJECT }, doesNotFit: { project: OTHER_PROJECT } },
  tags: { call: { tags: ['green', 'red'] }, fits: { columns: tagged('green') }, doesNotFit: { columns: tagged('blue') } },
  includeGlobal: {
    call: { includeGlobal: false }, fits: {}, doesNotFit: { project: OTHER_PROJECT, columns: { scope: 'global' } },
  },
  includeDecayed: { call: { includeDecayed: false }, fits: {}, doesNotFit: { columns: DECAYED } },
};
/** The keys of `recall` that do not filter. */
const NOT_FILTERS = ['query', 'limit', 'mode', 'source'];

describe('a memory that does not fit is not returned, and one that fits is', () => {
  it.each(Object.entries(FILTERS))('%s', async (_name, { call, fits, doesNotFit }) => {
    add(doesNotFit);
    const id = add(fits);
    expect(await recall(call)).toEqual([id]);
  });

  it.each(['archived', 'suppressed'])('%s', async (status) => {
    add({ columns: { status } });
    const id = add();
    expect(await recall({})).toEqual([id]);
  });

  it('every key of recall is tested above or is no filter', () => {
    const unknown = Object.keys(recallSchema.shape).filter((key) => !(key in FILTERS) && !NOT_FILTERS.includes(key));
    if (unknown.length > 0) {
      throw new Error(`New key of recall: ${unknown.join(', ')}. If it filters, put it in the search options that `
        + 'executeRecall builds and in filterConditions (search-recall.ts), and add a case to FILTERS here. '
        + 'If it does not, add it to NOT_FILTERS.');
    }
  });
});

describe('includeDecayed with few places', () => {
  it('false: the current memory gets the place, not a more similar one', async () => {
    add({ columns: DECAYED });
    add({ columns: DECAYED });
    const current = add({ columns: LESS_SIMILAR });
    expect(await recall({ limit: 1 })).toEqual([current]);
  });

  it('true: the decayed ones are returned', async () => {
    const decayed = [add({ columns: DECAYED }), add({ columns: DECAYED })];
    expect((await recall({ limit: 2, includeDecayed: true })).sort((a, b) => a - b)).toEqual(decayed);
    expect(decayed).toContain((await recall({ limit: 1, includeDecayed: true }))[0]);
  });
});

describe('more than 200 memories that do not fit do not take the place of one that fits', () => {
  it.each<[string, Added, Parameters<typeof s.recall>[0]]>([
    ['another category', { category: 'note' }, { category: 'todo' }],
    ['archived', { columns: { status: 'archived' } }, {}],
    ['decayed since their score was stored', { columns: DECAYED_SINCE }, {}],
  ])('%s', async (_label, doesNotFit, call) => {
    copies(add(doesNotFit), 204);
    const id = add({ category: 'todo', columns: { ...LESS_SIMILAR, salience: 0.5, decayed_score: 0.5 } });
    expect(await recall(call)).toEqual([id]);
  });
});

describe('a memory that stops fitting after the candidates were picked is not returned', () => {
  it.each<[string, Row]>([
    ['archived', { status: 'archived' }],
    ['another category', { category: 'todo' }],
    ['another project', { project: OTHER_PROJECT }],
    ['decayed', DECAYED],
  ])('%s', async (_label, change) => {
    // The more similar ones take the places of the text search, so that only the second step finds the others.
    copies(add({ columns: { status: 'archived' } }), 3);
    const changed = add({ columns: LESS_SIMILAR });
    const kept = add({ columns: LESS_SIMILAR });
    let reads = 0;
    s.whenQueryVectorIsRead(() => {
      reads += 1;
      if (reads !== 2) return;
      db().prepare(`UPDATE memories SET ${Object.keys(change).map((name) => `${name} = ?`).join(', ')} WHERE id = ?`)
        .run(...Object.values(change), changed);
    });
    expect(await recall({ category: 'note', limit: 2 })).toEqual([kept]);
    // The text search asks for the vector first, the similarity step after it picked its candidates.
    expect(reads).toBe(2);
  });
});

describe('stored tags that are not JSON count as no tags in the similarity step, and the memory beside them is returned', () => {
  it.each(['before the candidates are picked', 'after the candidates were picked'])('%s', async (when) => {
    const green = tagged('green');
    // As above: the text search has no place left for the other two.
    copies(add({ columns: { status: 'archived', ...green } }), 3);
    const changed = add({ columns: { ...LESS_SIMILAR, ...green } });
    const kept = add({ columns: { ...LESS_SIMILAR, ...green } });
    const change = (): void => { db().prepare("UPDATE memories SET tags = 'green' WHERE id = ?").run(changed); };
    let reads = 0;
    if (when.startsWith('before')) change();
    s.whenQueryVectorIsRead(() => {
      reads += 1;
      if (reads === 2 && when.startsWith('after')) change();
    });
    expect(await recall({ tags: ['green'], limit: 2 })).toEqual([kept]);
    expect(reads).toBe(2);
  });
});

describe('recallWithEmbeddings', () => {
  const filters = { query: QUERY, project: s.PROJECT, category: 'todo' as const };

  it.each([['with a source', CALLER], ['without a source', undefined]])('filters apply to both steps, %s', async (_label, source) => {
    const fits = add({ category: 'todo' });
    add();
    expect(s.ids(await s.store.recallWithEmbeddings(QUERY, { source, filters }))).toEqual([fits]);
    expect(s.ids(await s.store.recallWithEmbeddings(QUERY, { source, filters, existingResults: [] }))).toEqual([fits]);
    // The words of the stored memories: here the text search finds both.
    expect(s.ids(await s.store.recallWithEmbeddings('lantern porch', { source, filters }))).toEqual([fits]);
  });

  /** One memory for each filter that the similarity step does not apply by itself, and one of another project. */
  const addOfEachKind = (): number[] => {
    const found = [
      add(), add({ category: 'todo' }), add({ columns: { type: 'episodic' } }), add({ columns: DECAYED }),
      add({ columns: DECAYED_SINCE }), add({ columns: { status: 'archived' } }), add({ columns: { status: 'suppressed' } }),
      add({ project: OTHER_PROJECT, columns: { scope: 'global' } }),
    ];
    add({ project: OTHER_PROJECT });
    return found;
  };

  it.each([['with a source', CALLER], ['without a source', undefined]])('without filters only the project narrows the similarity step, %s', async (_label, source) => {
    const found = addOfEachKind();
    const recalled = await s.store.recallWithEmbeddings(QUERY, { project: s.PROJECT, source, existingResults: [] });
    expect(s.ids(recalled).sort((a, b) => a - b)).toEqual(found);
  });

  it('the same for recall without a source', async () => {
    // A category that no memory has, so that the text search returns none.
    const found = addOfEachKind();
    expect((await recall({ source: undefined, category: 'error' })).sort((a, b) => a - b)).toEqual(found);
  });
});
